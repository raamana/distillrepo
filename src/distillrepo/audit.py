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

_MAP_ENTRY_RE = re.compile(r"^- (?P<path>.+?):(?P<symbol>[^\s]+)(?:\s|$)")
_PREFLAG_ENTRY_RE = re.compile(r"^- (?P<path>.+?):(?P<symbol>[^\s]+) (?P<lines>L\d+|\(\d+x: [^)]+\)): (?P<msg>.+)$")
_LINE_NUM_RE = re.compile(r"L(\d+)")
_HIERARCHY_ENTRY_RE = re.compile(r"^- (?P<path>.+?):(?P<cls>[^\s(]+)\(")
_ARCH_CLASS_RE = re.compile(r"^class (?P<name>[^\s(:]+)\(")
_ARCH_DEF_RE = re.compile(r"^\s*(?:async\s+)?def (?P<name>[^\s(:]+)\(")
_DISTILL_INLINE_RE = re.compile(r"^\s*# \[distill\] ")
_BLOCK_BOUNDARY_PREFIXES = (
    "# FILE: ",
    "# SUBSYSTEM: ",
    "# Midpoint",
    "# Supplemental Files",
    "# Skipped Supplemental Files",
    "# Closing Index",
    "# Observations [HEURISTIC]",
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
    compact = _is_compact_bundle(lines)
    _check_section_uniqueness(lines, mode, issues)

    file_blocks = _parse_python_file_blocks(lines)
    ast_cache: dict[str, set[str]] = {}
    symbols_checked = 0

    if mode == "architecture":
        symbols_checked += _verify_class_hierarchy(lines, resolved_root, ast_cache, issues)
        reported_syntax_errors = _verify_pre_flags(lines, resolved_root, issues, header="# Parse Errors [STATIC]")
        symbols_checked += _verify_file_blocks(
            file_blocks, resolved_root, reported_syntax_errors, issues, compact=False, ast_cache=ast_cache
        )
    else:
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
        symbols_checked = _verify_map_against_disk(repo_map, resolved_root, ast_cache, issues)
        reported_syntax_errors = _verify_pre_flags(lines, resolved_root, issues)
        _verify_file_blocks(
            file_blocks, resolved_root, reported_syntax_errors, issues, compact=compact, ast_cache=ast_cache
        )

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


def _is_compact_bundle(lines: list[str]) -> bool:
    for line in lines[:15]:
        if line.startswith("# Source fidelity: "):
            return "compact" in line[len("# Source fidelity: ") :].lower()
    return False


def _check_section_uniqueness(lines: list[str], mode: str, issues: list[str]) -> None:
    if mode == "architecture":
        required = ("# Hotspots [HEURISTIC]", "# Cycles [OBSERVED]", "# Review Notes")
        forbidden = ("# Repo Map", "# Midpoint", "# Closing Index")
        for header in forbidden:
            if any(line == header for line in lines):
                issues.append(f"Unexpected redundant section '{header}' in architecture mode.")
    else:
        required = ("# Repo Map", "# Hotspots [HEURISTIC]", "# Cycles [OBSERVED]", "# Closing Index", "# Review Notes")
    for header in required:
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


def _extract_map_section(lines: list[str], header: str) -> set[tuple[str, str]]:
    entries: set[tuple[str, str]] = set()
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
            entries.add((match.group("path"), match.group("symbol")))
    return entries


def _verify_map_against_disk(
    entries: set[tuple[str, str]],
    repo_root: Path,
    ast_cache: dict[str, set[str]],
    issues: list[str],
) -> int:
    checked = 0
    for rel_path, symbol in sorted(entries):
        checked += 1
        disk_symbols = ast_cache.get(rel_path)
        if disk_symbols is None:
            file_path = (repo_root / rel_path).resolve()
            if not _is_safe_path(file_path, repo_root):
                issues.append(f"Repo Map path outside root or missing: {rel_path}")
                ast_cache[rel_path] = set()
                continue
            disk_symbols = _extract_disk_symbols(file_path)
            ast_cache[rel_path] = disk_symbols
        if symbol not in disk_symbols:
            issues.append(f"Repo Map symbol not found on disk: {rel_path}:{symbol}")
    return checked


def _extract_disk_symbols(path: Path) -> set[str]:
    source = _read_disk_text(path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source, filename=str(path))
    symbols: set[str] = set()

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.stack: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            qname = ".".join([*self.stack, node.name])
            symbols.add(qname)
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
            symbols.add(qname)

    _Visitor().visit(tree)
    return symbols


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
            if lines[idx] in {
                "# Supplemental Files",
                "# Skipped Supplemental Files",
                "# Closing Index",
                "# Observations [HEURISTIC]",
            }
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


def _verify_class_hierarchy(
    lines: list[str],
    repo_root: Path,
    ast_cache: dict[str, set[str]],
    issues: list[str],
) -> int:
    try:
        start = lines.index("# Class Hierarchy [OBSERVED]") + 1
    except ValueError:
        return 0
    checked = 0
    for line in lines[start:]:
        if line.startswith("# ") or not line.strip():
            break
        match = _HIERARCHY_ENTRY_RE.match(line)
        if not match:
            continue
        checked += 1
        rel_path = match.group("path")
        cls_name = match.group("cls")
        disk_symbols = ast_cache.get(rel_path)
        if disk_symbols is None:
            file_path = (repo_root / rel_path).resolve()
            if not _is_safe_path(file_path, repo_root):
                issues.append(f"Class Hierarchy path outside root or missing: {rel_path}")
                ast_cache[rel_path] = set()
                continue
            disk_symbols = _extract_disk_symbols(file_path)
            ast_cache[rel_path] = disk_symbols
        if cls_name not in disk_symbols:
            issues.append(f"Class Hierarchy symbol not found on disk: {rel_path}:{cls_name}")
    return checked


def _verify_pre_flags(
    lines: list[str],
    repo_root: Path,
    issues: list[str],
    *,
    header: str = "# Static Pre-Flags [STATIC]",
) -> set[str]:
    """Verify that every pre-flag references a real file and valid line number(s) on disk."""
    reported_syntax_errors: set[str] = set()
    try:
        start = lines.index(header) + 1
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
        line_nums = [int(n) for n in _LINE_NUM_RE.findall(match.group("lines"))]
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
        if count >= 0:
            for lineno in line_nums:
                if not (1 <= lineno <= max(1, count)):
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
    *,
    compact: bool = False,
    ast_cache: dict[str, set[str]] | None = None,
) -> int:
    symbols_verified = 0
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
        disk_tree: ast.AST | None = None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                disk_tree = ast.parse(disk_source, filename=str(disk_path))
        except SyntaxError:
            if block.relative_path not in reported_syntax_errors:
                issues.append(f"SyntaxError in {block.relative_path} was not surfaced in # Static Pre-Flags.")
        if block.mode != "full":
            if disk_tree is not None and block.mode in {"summary", "signature"}:
                symbols_verified += _verify_architecture_block(block, disk_path, ast_cache, issues)
            continue
        actual = [line for line in block.body_lines if not _DISTILL_INLINE_RE.match(line)]
        if compact and disk_tree is not None:
            _verify_ast_equivalence(disk_tree, actual, block.relative_path, issues)
            continue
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
    return symbols_verified


def _verify_architecture_block(
    block: _ParsedFileBlock,
    disk_path: Path,
    ast_cache: dict[str, set[str]] | None,
    issues: list[str],
) -> int:
    disk_symbols = ast_cache.get(block.relative_path) if ast_cache is not None else None
    if disk_symbols is None:
        disk_symbols = _extract_disk_symbols(disk_path)
        if ast_cache is not None:
            ast_cache[block.relative_path] = disk_symbols
    bundle_symbols: set[str] = set()
    for line in block.body_lines:
        cls_match = _ARCH_CLASS_RE.match(line)
        if cls_match:
            bundle_symbols.add(cls_match.group("name"))
            continue
        def_match = _ARCH_DEF_RE.match(line)
        if def_match:
            bundle_symbols.add(def_match.group("name"))
    extra = sorted(bundle_symbols - disk_symbols)
    missing = sorted(disk_symbols - bundle_symbols)
    if extra:
        issues.append(
            f"Architecture block lists symbol(s) not on disk for {block.relative_path}: {', '.join(extra[:5])}"
        )
    if missing:
        issues.append(
            f"Architecture block omitted disk symbol(s) for {block.relative_path}: {', '.join(missing[:5])}"
        )
    return len(bundle_symbols)


def _verify_ast_equivalence(
    disk_tree: ast.AST,
    actual_lines: list[str],
    rel_path: str,
    issues: list[str],
) -> None:
    bundle_source = "\n".join(actual_lines)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            bundle_tree = ast.parse(bundle_source, filename=rel_path)
    except SyntaxError as exc:
        issues.append(f"SyntaxError in compacted bundle for {rel_path}: {exc.msg}")
        return
    if not _ast_nodes_equivalent(disk_tree, bundle_tree):
        issues.append(f"AST mismatch in compact full mode for {rel_path}: bundled code is not equivalent to disk.")


def _starts_with_docstring(body: list[ast.stmt]) -> bool:
    if not body:
        return False
    first = body[0]
    return isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and type(first.value.value) is str


def _bodies_equivalent(disk_body: list[ast.stmt], bundle_body: list[ast.stmt], *, is_module: bool) -> bool:
    disk_has_doc = _starts_with_docstring(disk_body)
    bundle_has_doc = _starts_with_docstring(bundle_body)
    if bundle_has_doc and not disk_has_doc:
        return False
    disk_stmts = disk_body[1:] if disk_has_doc else disk_body
    bundle_stmts = bundle_body[1:] if bundle_has_doc else bundle_body
    if not is_module and disk_has_doc and not disk_stmts:
        if not bundle_stmts:
            return True
        if len(bundle_stmts) == 1 and isinstance(bundle_stmts[0], ast.Pass):
            return True
        return False
    if len(disk_stmts) != len(bundle_stmts):
        return False
    return all(_ast_nodes_equivalent(d, b) for d, b in zip(disk_stmts, bundle_stmts))


def _is_pure_constant_ast(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)) and isinstance(node.operand, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_pure_constant_ast(elt) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            key is not None and _is_pure_constant_ast(key) and _is_pure_constant_ast(val)
            for key, val in zip(node.keys, node.values)
        )
    return False


def _folded_dict_equivalent(disk_node: ast.Dict, bundle_node: ast.Dict) -> bool:
    if len(bundle_node.keys) != 4:
        return False
    sentinel_key = bundle_node.keys[2]
    sentinel_val = bundle_node.values[2]
    if not (
        isinstance(sentinel_key, ast.Constant)
        and type(sentinel_key.value) is str
        and sentinel_key.value == "__distill_omitted__"
        and isinstance(sentinel_val, ast.Constant)
        and type(sentinel_val.value) is int
        and sentinel_val.value > 0
    ):
        return False
    if len(disk_node.keys) != 3 + sentinel_val.value:
        return False
    if not _is_pure_constant_ast(disk_node):
        return False
    for d_idx, b_idx in ((0, 0), (1, 1), (-1, 3)):
        if not _ast_values_equivalent(disk_node.keys[d_idx], bundle_node.keys[b_idx]):
            return False
        if not _ast_values_equivalent(disk_node.values[d_idx], bundle_node.values[b_idx]):
            return False
    return True


def _folded_seq_equivalent(
    disk_node: ast.List | ast.Tuple | ast.Set,
    bundle_node: ast.List | ast.Tuple | ast.Set,
) -> bool:
    if len(bundle_node.elts) != 4:
        return False
    sentinel = bundle_node.elts[2]
    if not (
        isinstance(sentinel, ast.Constant)
        and type(sentinel.value) is str
        and sentinel.value.startswith("__distill_omitted__:")
    ):
        return False
    suffix = sentinel.value.split(":", 1)[1]
    if not suffix.isdigit():
        return False
    omitted = int(suffix)
    if omitted <= 0 or len(disk_node.elts) != 3 + omitted:
        return False
    if not _is_pure_constant_ast(disk_node):
        return False
    for d_idx, b_idx in ((0, 0), (1, 1), (-1, 3)):
        if not _ast_nodes_equivalent(disk_node.elts[d_idx], bundle_node.elts[b_idx]):
            return False
    return True


def _ast_nodes_equivalent(disk_node: ast.AST, bundle_node: ast.AST) -> bool:
    if type(disk_node) is not type(bundle_node):
        return False
    if isinstance(disk_node, ast.Dict) and isinstance(bundle_node, ast.Dict):
        if _folded_dict_equivalent(disk_node, bundle_node):
            return True
    elif isinstance(disk_node, (ast.List, ast.Tuple, ast.Set)) and isinstance(bundle_node, (ast.List, ast.Tuple, ast.Set)):
        if _folded_seq_equivalent(disk_node, bundle_node):
            return True
    has_doc_body = isinstance(disk_node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    for field_name in disk_node._fields:
        d_val = getattr(disk_node, field_name)
        b_val = getattr(bundle_node, field_name)
        if has_doc_body and field_name == "body":
            if not _bodies_equivalent(d_val, b_val, is_module=isinstance(disk_node, ast.Module)):
                return False
            continue
        if not _ast_values_equivalent(d_val, b_val):
            return False
    return True


def _ast_values_equivalent(disk_val: object, bundle_val: object) -> bool:
    if isinstance(disk_val, ast.AST) and isinstance(bundle_val, ast.AST):
        return _ast_nodes_equivalent(disk_val, bundle_val)
    if isinstance(disk_val, list) and isinstance(bundle_val, list):
        return len(disk_val) == len(bundle_val) and all(
            _ast_values_equivalent(d, b) for d, b in zip(disk_val, bundle_val)
        )
    return type(disk_val) is type(bundle_val) and disk_val == bundle_val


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
