"""Independent auditor verifying generated bundles against files on disk.

This module intentionally avoids importing `analysis`, `graphs`, or `render`
so its checks serve as an independent ground-truth oracle against the repository on disk.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

_SECRET_FILENAMES = frozenset({".env", "id_dsa", "id_ecdsa", "id_ed25519", "id_rsa"})
_SECRET_SUFFIXES = frozenset({".key", ".p12", ".pem", ".pfx"})
_SAFE_ENV_SUFFIXES = (".example", ".sample", ".template")

_MAP_ENTRY_RE = re.compile(r"^- (?P<path>.+?):(?P<symbol>[^\s]+) L(?P<start>\d+)-(?P<end>\d+)(?:\s|$)")
_PREFLAG_ENTRY_RE = re.compile(r"^- (?P<path>.+?):(?P<symbol>[^\s]+) L(?P<line>\d+): (?P<msg>.+)$")
_DISTILL_INLINE_RE = re.compile(r"^\s*# \[distill\] ")
_BLOCK_BOUNDARY_PREFIXES = (
    "# FILE: ",
    "# SUBSYSTEM: ",
    "# Midpoint",
    "# Supplemental Files",
    "# Skipped Supplemental Files",
    "# Closing Index",
)


@dataclass(slots=True)
class AuditReport:
    mode: str
    files_checked: int
    symbols_checked: int
    issues: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues


def audit_bundle(
    bundle_text: str,
    repo_root: Path,
) -> AuditReport:
    """Independently verify bundle fidelity, map spans, pre-flag lines, headers, and safety."""
    resolved_root = repo_root.resolve()
    issues: list[str] = []
    lines = bundle_text.splitlines()

    if not lines or lines[0] != "# Distillrepo Review Bundle":
        issues.append("Bundle missing '# Distillrepo Review Bundle' header.")
        return AuditReport(mode="unknown", files_checked=0, symbols_checked=0, issues=issues)

    mode = _extract_bundle_mode(lines)
    _check_section_uniqueness(lines, issues)

    file_blocks = _parse_python_file_blocks(lines)
    _check_midpoint_placement(lines, len(file_blocks), issues)

    # Verify map consistency across # Repo Map, # Midpoint, and # Closing Index
    repo_map = _extract_map_section(lines, "# Repo Map")
    closing_map = _extract_map_section(lines, "# Closing Index")
    if repo_map != closing_map:
        issues.append(
            f"# Repo Map ({len(repo_map)} entries) and # Closing Index ({len(closing_map)} entries) disagree."
        )
    if len(file_blocks) >= 2:
        midpoint_map = _extract_map_section(lines, "# Midpoint")
        if repo_map != midpoint_map:
            issues.append(
                f"# Repo Map ({len(repo_map)} entries) and # Midpoint ({len(midpoint_map)} entries) disagree."
            )

    ast_cache: dict[str, dict[str, set[tuple[int, int]]]] = {}
    symbols_checked = _verify_map_against_disk(repo_map, resolved_root, ast_cache, issues)
    reported_syntax_errors = _verify_pre_flags(lines, resolved_root, issues)
    _verify_file_blocks(file_blocks, resolved_root, reported_syntax_errors, issues)
    _verify_import_symmetry(file_blocks, issues)

    return AuditReport(
        mode=mode,
        files_checked=len(file_blocks),
        symbols_checked=symbols_checked,
        issues=issues,
    )


def _extract_bundle_mode(lines: list[str]) -> str:
    for line in lines[:5]:
        match = re.search(r"\| Mode: ([^\s|]+)", line)
        if match:
            return match.group(1)
    return "unknown"


def _check_section_uniqueness(lines: list[str], issues: list[str]) -> None:
    for header in ("# Repo Map", "# Hotspots [HEURISTIC]", "# Cycles [OBSERVED]", "# Closing Index", "# Review Notes"):
        count = sum(1 for line in lines if line == header)
        if count != 1:
            issues.append(f"Expected exactly 1 '{header}' section, found {count}.")


def _check_midpoint_placement(lines: list[str], num_file_blocks: int, issues: list[str]) -> None:
    midpoint_indices = [idx for idx, line in enumerate(lines) if line == "# Midpoint"]
    if num_file_blocks < 2:
        if midpoint_indices:
            issues.append(f"Unexpected # Midpoint for bundle with {num_file_blocks} file(s).")
        return
    if len(midpoint_indices) != 1:
        issues.append(f"Expected 1 # Midpoint for {num_file_blocks}-file bundle, found {len(midpoint_indices)}.")
        return
    source_start = next((idx for idx, line in enumerate(lines) if line == "# Source"), 0)
    sup_start = next(
        (idx for idx, line in enumerate(lines) if line in {"# Supplemental Files", "# Skipped Supplemental Files", "# Closing Index"}),
        len(lines),
    )
    file_indices = [idx for idx in range(source_start, sup_start) if lines[idx].startswith("# FILE: ")]
    mid = midpoint_indices[0]
    if file_indices and not (file_indices[0] < mid < file_indices[-1]):
        issues.append("# Midpoint is not placed strictly between the first and last file blocks.")


def _extract_map_section(lines: list[str], header: str) -> set[tuple[str, str, int, int]]:
    entries: set[tuple[str, str, int, int]] = set()
    try:
        start = lines.index(header) + 1
    except ValueError:
        return entries
    for line in lines[start:]:
        if line.startswith("# "):
            if line.startswith("# Compact ") or line.startswith("# Same ") or line.startswith("# The "):
                continue
            break
        if not line.strip() or line == "- none":
            if not line.strip() and entries:
                break
            continue
        match = _MAP_ENTRY_RE.match(line)
        if match:
            entries.add((match.group("path"), match.group("symbol"), int(match.group("start")), int(match.group("end"))))
    return entries


def _verify_map_against_disk(
    entries: set[tuple[str, str, int, int]],
    repo_root: Path,
    ast_cache: dict[str, dict[str, set[tuple[int, int]]]],
    issues: list[str],
) -> int:
    checked = 0
    for rel_path, symbol, start, end in sorted(entries):
        checked += 1
        disk_symbols = ast_cache.get(rel_path)
        if disk_symbols is None:
            file_path = (repo_root / rel_path).resolve()
            if not _is_safe_path(file_path, repo_root):
                issues.append(f"Repo Map path outside root or missing: {rel_path}")
                ast_cache[rel_path] = {}
                continue
            disk_symbols = _extract_disk_symbols(file_path)
            ast_cache[rel_path] = disk_symbols
        expected_spans = disk_symbols.get(symbol)
        if not expected_spans:
            issues.append(f"Repo Map symbol not found on disk: {rel_path}:{symbol} L{start}-{end}")
        elif (start, end) not in expected_spans:
            rendered_spans = ", ".join(f"L{s}-{e}" for s, e in sorted(expected_spans))
            issues.append(
                f"Repo Map span mismatch for {rel_path}:{symbol}: bundle L{start}-{end} vs disk {rendered_spans}"
            )
    return checked


def _extract_disk_symbols(path: Path) -> dict[str, set[tuple[int, int]]]:
    source = _read_disk_text(path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source, filename=str(path))
    spans: dict[str, set[tuple[int, int]]] = {}

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.stack: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            qname = ".".join([*self.stack, node.name])
            spans.setdefault(qname, set()).add((node.lineno, getattr(node, "end_lineno", None) or node.lineno))
            self.stack.append(node.name)
            self._visit_body(node.body)
            self.stack.pop()

        def _visit_body(self, stmts: list[ast.stmt]) -> None:
            for child in stmts:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self.visit(child)
                elif isinstance(child, ast.If):
                    self._visit_body(child.body)
                    self._visit_body(child.orelse)

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._record(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._record(node)

        def _record(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            qname = ".".join([*self.stack, node.name])
            spans.setdefault(qname, set()).add((node.lineno, getattr(node, "end_lineno", None) or node.lineno))

    _Visitor().visit(tree)
    return spans


@dataclass(slots=True)
class _ParsedFileBlock:
    relative_path: str
    module_path: str
    mode: str
    imports: list[str]
    imported_by: list[str]
    body_lines: list[str]


def _parse_python_file_blocks(lines: list[str]) -> list[_ParsedFileBlock]:
    try:
        start_idx = lines.index("# Source") + 1
    except ValueError:
        return []
    end_idx = next(
        (
            idx
            for idx in range(start_idx, len(lines))
            if lines[idx] in {"# Supplemental Files", "# Skipped Supplemental Files", "# Closing Index"}
        ),
        len(lines),
    )
    blocks: list[_ParsedFileBlock] = []
    idx = start_idx
    while idx < end_idx:
        if not lines[idx].startswith("# FILE: "):
            idx += 1
            continue
        rel_path = lines[idx][len("# FILE: ") :].strip()
        block_end = idx + 1
        while block_end < end_idx and not any(lines[block_end].startswith(prefix) for prefix in _BLOCK_BOUNDARY_PREFIXES):
            block_end += 1
        block_lines = lines[idx:block_end]
        # Header ends at first empty line
        try:
            blank = block_lines.index("")
            header_lines = block_lines[:blank]
            body_lines = block_lines[blank + 1 :]
        except ValueError:
            header_lines = block_lines
            body_lines = []
        module_path = ""
        mode = ""
        imports: list[str] = []
        imported_by: list[str] = []
        for hline in header_lines:
            if hline.startswith("# MODULE: "):
                module_path = hline[len("# MODULE: ") :].strip()
            elif hline.startswith("# MODE: "):
                mode = hline[len("# MODE: ") :].strip()
            elif hline.startswith("# IMPORTS: "):
                raw = hline[len("# IMPORTS: ") :].strip()
                imports = [] if raw == "none" else [item.strip() for item in raw.split(",") if item.strip()]
            elif hline.startswith("# IMPORTED BY: "):
                raw = hline[len("# IMPORTED BY: ") :].strip()
                imported_by = [] if raw == "none" else [item.strip() for item in raw.split(",") if item.strip()]
        blocks.append(_ParsedFileBlock(rel_path, module_path, mode, imports, imported_by, body_lines))
        idx = block_end
    return blocks


def _verify_pre_flags(lines: list[str], repo_root: Path, issues: list[str]) -> set[str]:
    """Verify that every pre-flag references a real file and valid line number on disk."""
    reported_syntax_errors: set[str] = set()
    try:
        start = lines.index("# Static Pre-Flags [OBSERVED]") + 1
    except ValueError:
        return reported_syntax_errors
    line_counts: dict[str, int] = {}
    for line in lines[start:]:
        if line.startswith("# "):
            break
        if not line.strip():
            break
        match = _PREFLAG_ENTRY_RE.match(line)
        if not match:
            continue
        rel_path = match.group("path")
        lineno = int(match.group("line"))
        msg = match.group("msg")
        if msg.startswith("SyntaxError:"):
            reported_syntax_errors.add(rel_path)
        count = line_counts.get(rel_path)
        if count is None:
            file_path = (repo_root / rel_path).resolve()
            if not _is_safe_path(file_path, repo_root):
                issues.append(f"Pre-flag path outside root or missing: {rel_path}")
                line_counts[rel_path] = -1
                continue
            count = len(_read_disk_text(file_path).splitlines())
            line_counts[rel_path] = count
        if count >= 0 and not (1 <= lineno <= max(1, count)):
            issues.append(f"Pre-flag line out of range for {rel_path}: L{lineno} (file has {count} lines)")
    return reported_syntax_errors


def _read_disk_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        import tokenize

        with tokenize.open(path) as handle:
            return handle.read()


def _verify_file_blocks(
    blocks: list[_ParsedFileBlock],
    repo_root: Path,
    reported_syntax_errors: set[str],
    issues: list[str],
) -> None:
    for block in blocks:
        if not block.module_path:
            issues.append(f"Missing # MODULE header for {block.relative_path}")
        if not block.mode:
            issues.append(f"Missing # MODE header for {block.relative_path}")
        disk_path = repo_root / block.relative_path
        if _is_secret_path(disk_path):
            issues.append(f"Sensitive file leaked into bundle: {block.relative_path}")
            continue
        if not _is_safe_path(disk_path.resolve(), repo_root):
            issues.append(f"Bundled file missing or outside repo root: {block.relative_path}")
            continue
        disk_source = _read_disk_text(disk_path)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                ast.parse(disk_source, filename=str(disk_path))
        except SyntaxError:
            if block.relative_path not in reported_syntax_errors:
                issues.append(f"SyntaxError in {block.relative_path} was not surfaced in # Static Pre-Flags.")
        if block.mode != "full":
            continue
        actual = [line for line in block.body_lines if not _DISTILL_INLINE_RE.match(line)]
        expected = disk_source.splitlines()
        while actual and actual[-1] == "":
            actual.pop()
        while expected and expected[-1] == "":
            expected.pop()
        if actual != expected:
            issues.append(
                f"Source mismatch in full mode for {block.relative_path}: "
                f"{len(actual)} lines in bundle vs {len(expected)} lines on disk."
            )


def _verify_import_symmetry(blocks: list[_ParsedFileBlock], issues: list[str]) -> None:
    by_module = {block.module_path: block for block in blocks}
    for module_path, block in by_module.items():
        for dep in block.imports:
            if dep in by_module and module_path not in by_module[dep].imported_by:
                issues.append(f"Asymmetric import headers: {module_path} imports {dep}, but {dep} lacks {module_path} in IMPORTED BY.")
        for importer in block.imported_by:
            if importer in by_module and module_path not in by_module[importer].imports:
                issues.append(f"Asymmetric import headers: {module_path} lists {importer} in IMPORTED BY, but {importer} does not import {module_path}.")


def _is_safe_path(resolved_path: Path, repo_root: Path) -> bool:
    if not resolved_path.is_file():
        return False
    try:
        resolved_path.relative_to(repo_root)
        return True
    except ValueError:
        return False


def _is_secret_path(path: Path) -> bool:
    lower = path.name.lower()
    if lower in _SECRET_FILENAMES:
        return True
    if lower.startswith(".env.") and not lower.endswith(_SAFE_ENV_SUFFIXES):
        return True
    return path.suffix.lower() in _SECRET_SUFFIXES
