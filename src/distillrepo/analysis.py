from __future__ import annotations

import ast
import importlib.util
import io
import re
import sys
import tokenize
import warnings
from pathlib import Path

from .models import CallSite, Config, FileInfo, FunctionInfo, ParamSpec


def analyze_files(paths: list[Path], config: Config) -> dict[str, FileInfo]:
    files: dict[str, FileInfo] = {}
    for path in paths:
        file_info = _analyze_file(path, config)
        module_path = file_info.module_path
        if module_path in files:
            module_path = f"{module_path}@{file_info.relative_path}"
            file_info.module_path = module_path
            for function in file_info.functions.values():
                function.module_path = module_path
        files[module_path] = file_info

    known_modules = set(files)
    known_top_levels = {m.split(".")[0] for m in known_modules} | {config.package_name.split(".")[0]}
    stdlib_names = getattr(sys, "stdlib_module_names", frozenset()) | {"__future__"}
    for file_info in files.values():
        normalized: set[str] = set()
        external: set[str] = set()
        for target in file_info.imports:
            module = _normalize_to_known_module(target, known_modules)
            if module is not None:
                normalized.add(module)
            else:
                top = target.split(".", 1)[0]
                if top and top.isidentifier() and top not in stdlib_names and top not in known_top_levels:
                    external.add(top)
        file_info.imports = sorted(normalized)
        file_info.external_imports = sorted(external)
    assign_cross_file_references(files)
    assign_override_notes(files)
    return files


def _read_python_source(path: Path) -> tuple[str, str | None]:
    try:
        return path.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        try:
            with tokenize.open(path) as handle:
                return handle.read(), None
        except (OSError, SyntaxError, UnicodeDecodeError) as error:
            return "", f"Encoding error: {error}"
    except OSError as error:
        return "", f"Read error: {error}"


def _analyze_file(path: Path, config: Config) -> FileInfo:
    source, read_error = _read_python_source(path)
    resolved_path = path.resolve()
    root = config.package_root.resolve()
    try:
        rel = resolved_path.relative_to(root)
    except ValueError:
        rel = Path(path.name)
    module_path = module_path_for_config(rel, config)
    file_info = FileInfo(
        path=resolved_path,
        relative_path=rel.as_posix(),
        module_path=module_path,
        source=source,
        lines=len(source.splitlines()),
        sloc=count_sloc(source),
        module_docstring=None,
        is_package=(path.name == "__init__.py"),
    )
    if read_error is not None:
        file_info.parse_error = read_error
        file_info.maintainability_index = 0.0
        return file_info

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=str(path))
    except SyntaxError as error:
        file_info.parse_error = str(error)
        file_info.estimated_tokens = estimate_tokens(source)
        file_info.maintainability_index = 0.0
        return file_info

    file_info.module_docstring = ast.get_docstring(tree)
    file_info.referenced_names = referenced_names(tree)
    file_info.boundaries = _collect_boundaries(tree)
    visitor = ModuleAnalyzer(file_info)
    visitor.visit(tree)
    compute_basic_metrics(file_info)
    file_info.estimated_tokens = estimate_tokens(source)
    return file_info


class ModuleAnalyzer(ast.NodeVisitor):
    def __init__(self, file_info: FileInfo) -> None:
        self.file_info = file_info
        self.module_path = file_info.module_path
        self.source_lines = file_info.source.splitlines()
        self.class_stack: list[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            target = alias.name
            self.file_info.imports.append(target)
            local_name = alias.asname or alias.name.split(".")[0]
            self.file_info.import_bindings[local_name] = target

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base_module = resolve_import_from(
            self.module_path, node.level, node.module, is_package=self.file_info.is_package
        )
        if base_module:
            self.file_info.imports.append(base_module)
        for alias in node.names:
            if alias.name == "*":
                continue
            if base_module:
                symbol_target = f"{base_module}.{alias.name}"
                self.file_info.import_bindings[alias.asname or alias.name] = symbol_target
                self.file_info.imports.append(symbol_target)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        qualified = ".".join([*self.class_stack, node.name])
        self.file_info.classes.append(qualified)
        self.file_info.class_bases[qualified] = [safe_unparse(base) for base in node.bases]
        self.file_info.class_fields[qualified] = _extract_class_fields(node)
        self.file_info.class_spans[qualified] = (
            node.lineno,
            getattr(node, "end_lineno", None) or node.lineno,
        )
        self.class_stack.append(node.name)
        self._visit_class_body(node.body)
        self.class_stack.pop()

    def _visit_class_body(self, statements: list[ast.stmt]) -> None:
        for child in statements:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.visit(child)
            elif isinstance(child, ast.If):
                self._visit_class_body(child.body)
                self._visit_class_body(child.orelse)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._record_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._record_function(node)

    def _record_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        class_name = ".".join(self.class_stack) if self.class_stack else None
        qualified_name = f"{class_name}.{node.name}" if class_name else node.name
        decorator_lineno = min((d.lineno for d in node.decorator_list), default=node.lineno)
        decorators = [safe_unparse(item) for item in node.decorator_list]
        function = FunctionInfo(
            name=node.name,
            qualified_name=qualified_name,
            file_path=self.file_info.path,
            module_path=self.module_path,
            lineno=node.lineno,
            end_lineno=getattr(node, "end_lineno", None) or node.lineno,
            is_method=class_name is not None,
            class_name=class_name,
            docstring=ast.get_docstring(node),
            decorator_lineno=decorator_lineno,
            decorators=decorators,
            is_async=isinstance(node, ast.AsyncFunctionDef),
            signature_text=render_signature(node, class_name),
            param_spec=_build_param_spec(node, class_name is not None, decorators),
        )
        collector = FunctionCallCollector(self.source_lines)
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            collector.visit(child)
        function.call_sites = collector.calls
        function.raw_calls = [call.raw_name for call in collector.calls]
        function.cyclomatic_complexity = estimate_complexity(node)
        _attach_function_facts(function, node)
        self.file_info.functions[qualified_name] = function


class FunctionCallCollector(ast.NodeVisitor):
    def __init__(self, source_lines: list[str] | None = None) -> None:
        self.calls: list[CallSite] = []
        self.source_lines = source_lines or []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_Call(self, node: ast.Call) -> None:
        expr = node.func
        target_lineno = getattr(expr, "lineno", node.lineno)
        raw_col = getattr(expr, "col_offset", node.col_offset)
        if isinstance(expr, ast.Attribute) and expr.end_lineno is not None and expr.end_col_offset is not None:
            target_lineno = expr.end_lineno
            end_char = self._byte_col_to_char_col(target_lineno, expr.end_col_offset)
            target_col_offset = max(0, end_char - len(expr.attr))
        else:
            target_col_offset = self._byte_col_to_char_col(target_lineno, raw_col)
        has_starargs = any(isinstance(arg, ast.Starred) for arg in node.args)
        num_pos_args = sum(1 for arg in node.args if not isinstance(arg, ast.Starred))
        keyword_names = tuple(kw.arg for kw in node.keywords if kw.arg is not None)
        has_kwargs = any(kw.arg is None for kw in node.keywords)
        self.calls.append(
            CallSite(
                raw_name=call_name(expr),
                lineno=getattr(expr, "lineno", node.lineno),
                col_offset=getattr(expr, "col_offset", node.col_offset),
                target_lineno=target_lineno,
                target_col_offset=target_col_offset,
                num_pos_args=num_pos_args,
                has_starargs=has_starargs,
                keyword_names=keyword_names,
                has_kwargs=has_kwargs,
            )
        )
        self.generic_visit(node)

    def _byte_col_to_char_col(self, lineno: int, byte_offset: int) -> int:
        if 1 <= lineno <= len(self.source_lines):
            raw = self.source_lines[lineno - 1].encode("utf-8")
            return len(raw[:byte_offset].decode("utf-8", errors="ignore"))
        return byte_offset


def module_path_for_file(relative_path: Path, package_name: str) -> str:
    parts = list(relative_path.parts)
    if parts[-1] == "__init__.py":
        module_parts = parts[:-1]
    else:
        module_parts = parts[:-1] + [relative_path.stem]
    if package_name:
        return ".".join([package_name, *module_parts]).rstrip(".")
    joined = ".".join(module_parts).rstrip(".")
    return joined or "__init__"


def module_path_for_config(relative_path: Path, config: Config) -> str:
    module_root = (config.module_root or config.package_root).resolve()
    analysis_root = config.package_root.resolve()
    module_root_relative = _relative_to(module_root, analysis_root)
    if module_root_relative is not None:
        module_relative = _relative_to(relative_path, module_root_relative)
        if module_relative is not None:
            return module_path_for_file(module_relative, config.package_name)
    return module_path_for_file(relative_path, "")


def _relative_to(path: Path, root: Path) -> Path | None:
    if root == Path("."):
        return path
    try:
        return path.relative_to(root)
    except ValueError:
        return None


def normalize_source_whitespace(lines: list[str], max_blank_run: int = 2) -> str:
    normalized: list[str] = []
    blank_run = 0
    for line in lines:
        stripped_line = line.rstrip()
        if stripped_line:
            normalized.append(stripped_line)
            blank_run = 0
            continue
        blank_run += 1
        if blank_run <= max_blank_run:
            normalized.append("")

    while normalized and not normalized[-1]:
        normalized.pop()
    return "\n".join(normalized) + ("\n" if normalized else "")


_KEEP_COMMENT_RE = re.compile(
    r"(?i)(type:\s*ignore|noqa|pragma:\s*no\s*cover|pylint:|pyright:|ruff:|fmt:|mypy:"
    r"|\b(?:TODO|FIXME|HACK|XXX|BUG|WARNING|INVARIANT|SAFETY)\b)"
)
_CODING_COOKIE_RE = re.compile(r"coding[:=]\s*[-\w.]+")
_SENTENCE_RE = re.compile(r"^(.+?[.!?])(?:\s|$)")
_BIG_TABLE_MIN_ITEMS = 40
_BIG_TABLE_MIN_CHARS = 1000


def compact_python_source(source: str) -> tuple[list[str], dict[int, int]]:
    """Return AST-equivalent compacted Python lines and an orig_lineno -> new_index map.

    Compaction preserves 100% of executable statements while:
    - collapsing multi-line docstrings to their first complete sentence (or dropping if none)
    - stripping boilerplate/license comments while keeping directives (type: ignore, noqa, TODO, FIXME, ...)
    - folding giant pure-constant data literals (>=40 entries, >=1KB) with an explicit omitted-count sentinel
    - collapsing excess blank lines outside multi-line string literals
    """
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = source.splitlines()
    identity_map = {lineno: lineno - 1 for lineno in range(1, len(raw_lines) + 1)}
    if not source.strip():
        return raw_lines or [""], identity_map
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
    except SyntaxError:
        return raw_lines or [""], identity_map

    lines_with_ends = source.splitlines(keepends=True)
    line_starts: list[int] = [0]
    for line in lines_with_ends:
        line_starts.append(line_starts[-1] + len(line))

    def ast_pos(lineno: int, byte_col: int) -> int:
        line = lines_with_ends[lineno - 1]
        char_col = len(line.encode("utf-8")[:byte_col].decode("utf-8", errors="ignore"))
        return line_starts[lineno - 1] + char_col

    def tok_pos(lineno: int, char_col: int) -> int:
        return line_starts[lineno - 1] + char_col

    edits: list[tuple[int, int, str]] = []
    _collect_docstring_edits(tree, source, lines_with_ends, line_starts, ast_pos, edits)
    _collect_big_table_edits(tree, source, lines_with_ends, ast_pos, edits)
    _collect_comment_edits(source, line_starts, tok_pos, edits)

    # Sort by start ascending, longer spans first; drop any edit nested inside an earlier edit
    edits.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    non_overlapping: list[tuple[int, int, str]] = []
    last_end = -1
    for start, end, repl in edits:
        if start < last_end:
            continue
        non_overlapping.append((start, end, repl))
        last_end = end

    # Apply edits forward while tracking original line numbers
    chunks: list[tuple[int, str]] = []
    cursor = 0
    orig_line = 1
    for start, end, repl in non_overlapping:
        if start > cursor:
            seg = source[cursor:start]
            chunks.append((orig_line, seg))
            orig_line += seg.count("\n")
        if repl:
            chunks.append((orig_line, repl))
        orig_line += source[start:end].count("\n")
        cursor = end
    if cursor < len(source):
        chunks.append((orig_line, source[cursor:]))

    # Split rebuilt text into (orig_lineno, line_text) pairs
    rebuilt_lines: list[tuple[int, str]] = []
    cur_text = ""
    cur_orig = 1
    for chunk_orig, text in chunks:
        if not cur_text:
            cur_orig = chunk_orig
        parts = text.split("\n")
        cur_text += parts[0]
        if len(parts) > 1:
            rebuilt_lines.append((cur_orig, cur_text))
            line_cursor = chunk_orig + 1
            for mid in parts[1:-1]:
                rebuilt_lines.append((line_cursor, mid))
                line_cursor += 1
            cur_text = parts[-1]
            cur_orig = line_cursor
    if cur_text:
        rebuilt_lines.append((cur_orig, cur_text))

    rebuilt_text = "\n".join(text for _, text in rebuilt_lines)
    string_lines = _multiline_string_lines(rebuilt_text)

    final_lines: list[str] = []
    line_map: dict[int, int] = {}
    blank_run = 0
    for idx, (orig_no, text) in enumerate(rebuilt_lines, start=1):
        in_str = idx in string_lines
        if in_str:
            blank_run = 0
            line_map.setdefault(orig_no, len(final_lines))
            final_lines.append(text)
            continue
        stripped = text.rstrip()
        if not stripped:
            blank_run += 1
            if blank_run <= 1 and final_lines:
                final_lines.append("")
            continue
        blank_run = 0
        line_map.setdefault(orig_no, len(final_lines))
        final_lines.append(stripped)
    while final_lines and not final_lines[-1]:
        final_lines.pop()
    if not final_lines:
        return [""], {}

    # Fail-safe syntax verification before returning compacted output
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            ast.parse("\n".join(final_lines))
    except SyntaxError:
        return raw_lines or [""], identity_map
    return final_lines, line_map


def _first_complete_sentence(doc: str) -> str | None:
    para_lines: list[str] = []
    for raw in doc.strip().splitlines():
        stripped = raw.strip()
        if not stripped:
            if para_lines:
                break
            continue
        para_lines.append(stripped)
    if not para_lines:
        return None
    paragraph = " ".join(" ".join(para_lines).split())
    match = _SENTENCE_RE.match(paragraph)
    if not match:
        return None
    sentence = match.group(1).strip()
    if len(sentence) < 4 or len(sentence) > 140 or sentence.endswith("..."):
        return None
    return sentence


def _format_docstring_literal(text: str) -> str:
    if '"""' not in text and "\\" not in text and not text.endswith('"') and "\n" not in text:
        return f'"""{text}"""'
    return repr(text)


def _collect_docstring_edits(
    tree: ast.AST,
    source: str,
    lines_with_ends: list[str],
    line_starts: list[int],
    ast_pos,
    edits: list[tuple[int, int, str]],
) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.body:
            continue
        first = node.body[0]
        if not (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str)):
            continue
        if first.end_lineno is None or first.end_col_offset is None:
            continue
        doc_value = first.value.value
        # Keep already-concise single-line docstrings untouched
        if first.lineno == first.end_lineno and len(doc_value.strip()) <= 140 and "\n" not in doc_value:
            continue
        # Don't touch inline single-line definitions like `def f(): """doc"""`
        if not isinstance(node, ast.Module) and first.lineno == node.lineno:
            continue
        start = ast_pos(first.lineno, first.col_offset)
        end = ast_pos(first.end_lineno, first.end_col_offset)
        summary = _first_complete_sentence(doc_value)
        if summary is not None:
            edits.append((start, end, _format_docstring_literal(summary)))
            continue
        # Drop docstring cleanly if no complete 1-line sentence
        if len(node.body) == 1 and not isinstance(node, ast.Module):
            edits.append((start, end, "pass"))
            continue
        # Never delete body[0] if body[1] is also a string literal, which would promote body[1] to __doc__
        if (
            len(node.body) >= 2
            and isinstance(node.body[1], ast.Expr)
            and isinstance(node.body[1].value, ast.Constant)
            and isinstance(node.body[1].value.value, str)
        ):
            continue
        # Only remove full line span when nothing else shares the start/end lines
        prefix = source[line_starts[first.lineno - 1] : start]
        line_end = line_starts[first.end_lineno]
        suffix = source[end:line_end]
        if not prefix.strip() and not suffix.strip():
            edits.append((line_starts[first.lineno - 1], line_end, ""))


def _is_pure_constant_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)) and isinstance(node.operand, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_pure_constant_literal(elt) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            key is not None and _is_pure_constant_literal(key) and _is_pure_constant_literal(val)
            for key, val in zip(node.keys, node.values)
        )
    return False


def _collect_big_table_edits(
    node: ast.AST,
    source: str,
    lines_with_ends: list[str],
    ast_pos,
    edits: list[tuple[int, int, str]],
) -> None:
    if isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        n_items = len(node.keys) if isinstance(node, ast.Dict) else len(node.elts)
        if n_items >= _BIG_TABLE_MIN_ITEMS and node.end_lineno is not None and node.end_col_offset is not None:
            start = ast_pos(node.lineno, node.col_offset)
            end = ast_pos(node.end_lineno, node.end_col_offset)
            if (end - start) >= _BIG_TABLE_MIN_CHARS and _is_pure_constant_literal(node):
                repl = _render_folded_container(node, source, lines_with_ends, ast_pos)
                if repl is not None:
                    edits.append((start, end, repl))
                    return
    for child in ast.iter_child_nodes(node):
        _collect_big_table_edits(child, source, lines_with_ends, ast_pos, edits)


def _render_folded_container(
    node: ast.Dict | ast.List | ast.Tuple | ast.Set,
    source: str,
    lines_with_ends: list[str],
    ast_pos,
) -> str | None:
    line = lines_with_ends[node.lineno - 1]
    indent = line[: len(line) - len(line.lstrip(" \t"))]
    inner = indent + "    "

    def seg(child: ast.AST) -> str:
        assert child.end_lineno is not None and child.end_col_offset is not None
        return source[ast_pos(child.lineno, child.col_offset) : ast_pos(child.end_lineno, child.end_col_offset)]

    if isinstance(node, ast.Dict):
        omitted = len(node.keys) - 3
        pairs = [
            (node.keys[0], node.values[0]),
            (node.keys[1], node.values[1]),
            (node.keys[-1], node.values[-1]),
        ]
        if any(k is None for k, _ in pairs):
            return None
        e0 = f"{seg(pairs[0][0])}: {seg(pairs[0][1])}"
        e1 = f"{seg(pairs[1][0])}: {seg(pairs[1][1])}"
        e_last = f"{seg(pairs[2][0])}: {seg(pairs[2][1])}"
        return f"{{\n{inner}{e0},\n{inner}{e1},\n{inner}\"__distill_omitted__\": {omitted},\n{inner}{e_last},\n{indent}}}"

    omitted = len(node.elts) - 3
    e0, e1, e_last = seg(node.elts[0]), seg(node.elts[1]), seg(node.elts[-1])
    open_ch, close_ch = ("[", "]") if isinstance(node, ast.List) else ("(", ")") if isinstance(node, ast.Tuple) else ("{", "}")
    return f"{open_ch}\n{inner}{e0},\n{inner}{e1},\n{inner}\"__distill_omitted__:{omitted}\",\n{inner}{e_last},\n{indent}{close_ch}"


def _collect_comment_edits(
    source: str,
    line_starts: list[int],
    tok_pos,
    edits: list[tuple[int, int, str]],
) -> None:
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError):
        return
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        lineno = tok.start[0]
        if lineno == 1 and tok.string.startswith("#!"):
            continue
        if lineno <= 2 and _CODING_COOKIE_RE.search(tok.string):
            continue
        if _KEEP_COMMENT_RE.search(tok.string):
            continue
        start = tok_pos(tok.start[0], tok.start[1])
        end = tok_pos(tok.end[0], tok.end[1])
        line_start = line_starts[lineno - 1]
        while start > line_start and source[start - 1] in " \t":
            start -= 1
        if start == line_start:
            # Comment-only line: remove through end of line
            if end < len(source) and source[end] == "\r":
                end += 1
            if end < len(source) and source[end] == "\n":
                end += 1
        edits.append((start, end, ""))


def _multiline_string_lines(text: str) -> set[int]:
    covered: set[int] = set()
    fstring_start = getattr(tokenize, "FSTRING_START", None)
    fstring_end = getattr(tokenize, "FSTRING_END", None)
    fstring_depth = 0
    fstring_begin_line = 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.STRING and tok.start[0] != tok.end[0]:
                covered.update(range(tok.start[0], tok.end[0] + 1))
            elif fstring_start is not None and tok.type == fstring_start:
                if fstring_depth == 0:
                    fstring_begin_line = tok.start[0]
                fstring_depth += 1
            elif fstring_end is not None and tok.type == fstring_end and fstring_depth > 0:
                fstring_depth -= 1
                if fstring_depth == 0 and tok.end[0] != fstring_begin_line:
                    covered.update(range(fstring_begin_line, tok.end[0] + 1))
    except (tokenize.TokenError, IndentationError):
        pass
    return covered


def count_sloc(source: str) -> int:
    total = 0
    for line in source.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            total += 1
    return total


def resolve_import_from(
    module_path: str, level: int, module: str | None, *, is_package: bool = False
) -> str | None:
    if level == 0:
        return module
    if is_package or module_path.endswith("__init__"):
        package_context = module_path.removesuffix(".__init__")
    elif "." in module_path:
        package_context = module_path.rsplit(".", 1)[0]
    else:
        package_context = ""
    suffix = module or ""
    relative_name = "." * level + suffix
    try:
        return importlib.util.resolve_name(relative_name, package_context)
    except (ImportError, ValueError):
        return None


def _normalize_to_known_module(target: str, known_modules: set[str]) -> str | None:
    candidate = target
    while candidate:
        if candidate in known_modules:
            return candidate
        if "." not in candidate:
            break
        candidate = candidate.rsplit(".", 1)[0]
    return None


_SCHEMA_BASE_HINTS = frozenset(
    {"Enum", "IntEnum", "StrEnum", "Flag", "Model", "BaseModel", "Base", "DeclarativeBase", "SQLModel", "NamedTuple", "TypedDict"}
)
_SCHEMA_CALL_HINTS = frozenset(
    {"Column", "mapped_column", "Field", "relationship", "ForeignKey", "CharField", "IntegerField", "BooleanField", "TextField", "DateTimeField", "UUIDField"}
)


def _extract_class_fields(node: ast.ClassDef) -> list[str]:
    base_tails = {safe_unparse(base).split("[", 1)[0].rsplit(".", 1)[-1] for base in node.bases}
    is_schema_class = bool(base_tails & _SCHEMA_BASE_HINTS)
    fields: list[str] = []
    for stmt in node.body:
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            if name.startswith("__") and name.endswith("__"):
                continue
            ann = safe_unparse(stmt.annotation)
            if len(ann) > 56:
                ann = ann[:53].rstrip() + "..."
            fields.append(f"{name}: {ann}")
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name.startswith("_"):
                continue
            if is_schema_class:
                fields.append(name)
            elif isinstance(stmt.value, ast.Call):
                call_tail = call_name(stmt.value.func).rsplit(".", 1)[-1]
                if call_tail in _SCHEMA_CALL_HINTS:
                    fields.append(f"{name} = {call_tail}(...)")
    return fields


def call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{call_name(node.value)}.{node.attr}"
    return safe_unparse(node)


def safe_unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return node.__class__.__name__


def render_signature(node: ast.FunctionDef | ast.AsyncFunctionDef, class_name: str | None) -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    try:
        args_text = ast.unparse(node.args)
    except Exception:
        args_text = "..."
    return_annotation = ""
    if node.returns is not None:
        return_annotation = f" -> {safe_unparse(node.returns)}"
    name = node.name if class_name is None else f"{class_name}.{node.name}"
    return f"{prefix} {name}({args_text}){return_annotation}"


def estimate_complexity(node: ast.AST) -> int:
    complexity = 1
    branch_nodes = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.IfExp,
        ast.match_case,
        ast.comprehension,
    )

    def walk(current: ast.AST) -> None:
        nonlocal complexity
        for child in ast.iter_child_nodes(current):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.BoolOp):
                complexity += max(1, len(child.values) - 1)
            elif isinstance(child, branch_nodes):
                complexity += 1
            walk(child)

    walk(node)
    return complexity


def compute_basic_metrics(file_info: FileInfo) -> None:
    complexities = [function.cyclomatic_complexity for function in file_info.functions.values()]
    if complexities:
        file_info.max_complexity = max(complexities)
        for function in file_info.functions.values():
            if function.cyclomatic_complexity == file_info.max_complexity:
                file_info.max_complexity_func = function.qualified_name
                break
    size_penalty = min(file_info.sloc / 300, 35)
    complexity_penalty = min(file_info.max_complexity * 2.5, 45)
    file_info.maintainability_index = max(0.0, round(100 - size_penalty - complexity_penalty, 1))


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, len(text) // 4)


LONG_FUNCTION_LINES = 40


def referenced_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            names.add(node.attr)
    return names


def assign_cross_file_references(files: dict[str, FileInfo]) -> None:
    """Count other files that mention a definition's name, at most once per file."""
    owners: dict[str, list[tuple[str, str, str]]] = {}
    for module_path, file_info in files.items():
        for function in file_info.functions.values():
            owners.setdefault(function.name, []).append((module_path, "func", function.qualified_name))
        for qualified in file_info.class_spans:
            owners.setdefault(qualified.split(".")[-1], []).append((module_path, "class", qualified))
    counts: dict[tuple[str, str, str], int] = {}
    for module_path, file_info in files.items():
        for name in file_info.referenced_names:
            for owner, kind, key in owners.get(name, []):
                if owner == module_path:
                    continue
                counts[(owner, kind, key)] = counts.get((owner, kind, key), 0) + 1
    for module_path, file_info in files.items():
        for function in file_info.functions.values():
            function.cross_file_refs = counts.get((module_path, "func", function.qualified_name), 0)
        for qualified in file_info.class_spans:
            file_info.class_ref_counts[qualified] = counts.get((module_path, "class", qualified), 0)


def assign_override_notes(files: dict[str, FileInfo]) -> None:
    """Mark methods that override a method on an imported or same-file base class."""
    methods_by_class: dict[str, list[tuple[str, str, dict[str, tuple[int, int]]]]] = {}
    for module_path, file_info in files.items():
        for qualified in file_info.class_spans:
            simple = qualified.split(".")[-1]
            method_spans = {
                function.name: (function.lineno, function.end_lineno)
                for function in file_info.functions.values()
                if function.class_name == qualified
            }
            methods_by_class.setdefault(simple, []).append((module_path, qualified, method_spans))
    for file_info in files.values():
        imported_modules = set(file_info.imports)
        for qualified in file_info.class_spans:
            simple = qualified.split(".")[-1]
            for base_expr in file_info.class_bases.get(qualified, []):
                base_name = _base_simple_name(base_expr)
                if not base_name or base_name == simple:
                    continue
                candidates = methods_by_class.get(base_name, [])
                scoped = [
                    entry
                    for entry in candidates
                    if entry[0] == file_info.module_path or entry[0] in imported_modules
                ]
                for owner_module, owner_qualified, method_spans in scoped:
                    if owner_module == file_info.module_path and owner_qualified == qualified:
                        continue
                    for function in file_info.functions.values():
                        if function.class_name != qualified or function.name not in method_spans:
                            continue
                        note = f"{owner_module}:{owner_qualified}.{function.name}"
                        if note not in function.overrides:
                            function.overrides.append(note)


def _base_simple_name(expression: str) -> str:
    stripped = expression.split("[", 1)[0].split("(", 1)[0].strip()
    return stripped.split(".")[-1]


def _attach_function_facts(function: FunctionInfo, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    collector = _FunctionFactCollector()
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        collector.visit(child)
    function.raises = collector.raises
    function.handlers = collector.handlers
    function.swallowed_handlers = collector.swallowed_handlers
    function.pre_flags = [
        *_mutable_default_flags(node),
        *_loop_closure_flags(node),
        *_async_blocking_flags(function),
    ]
    function.declared_globals = collector.declared_globals
    function.declared_nonlocals = collector.declared_nonlocals
    if (function.end_lineno - function.lineno + 1) >= LONG_FUNCTION_LINES:
        function.unread_notes = _unread_branch_notes(node)


class _FunctionFactCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.raises: list[str] = []
        self.handlers: list[str] = []
        self.swallowed_handlers: list[str] = []
        self.declared_globals: list[str] = []
        self.declared_nonlocals: list[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_Raise(self, node: ast.Raise) -> None:
        if node.exc is None:
            label = "bare"
        elif isinstance(node.exc, ast.Call):
            label = safe_unparse(node.exc.func) or "raise"
        else:
            label = safe_unparse(node.exc) or "raise"
        if label not in self.raises:
            self.raises.append(label)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        label = safe_unparse(node.type) if node.type is not None else "bare"
        if label not in self.handlers:
            self.handlers.append(label)
        if node.type is None:
            note = f"L{node.lineno}: bare except"
            if note not in self.swallowed_handlers:
                self.swallowed_handlers.append(note)
        elif _is_swallowed_handler_body(node.body):
            note = f"L{node.lineno}: except {label} swallowed"
            if note not in self.swallowed_handlers:
                self.swallowed_handlers.append(note)
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            if name not in self.declared_globals:
                self.declared_globals.append(name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        for name in node.names:
            if name not in self.declared_nonlocals:
                self.declared_nonlocals.append(name)


def _is_swallowed_handler_body(statements: list[ast.stmt]) -> bool:
    if not statements:
        return True
    for stmt in statements:
        if isinstance(stmt, (ast.Pass, ast.Continue)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        return False
    return True


def _unread_branch_notes(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    params = _parameter_names(node)
    if not params:
        return []
    notes: list[str] = []
    _collect_unread(node.body, params, notes)
    return notes


def _parameter_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names = {arg.arg for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]}
    if node.args.vararg is not None:
        names.add(node.args.vararg.arg)
    if node.args.kwarg is not None:
        names.add(node.args.kwarg.arg)
    names.discard("self")
    names.discard("cls")
    return names


def _collect_unread(statements: list[ast.stmt], params: set[str], notes: list[str]) -> None:
    for stmt in statements:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.If):
            _note_if_unread(stmt, params, notes)
            current: ast.If | None = stmt
            while current is not None:
                _collect_unread(current.body, params, notes)
                if len(current.orelse) == 1 and isinstance(current.orelse[0], ast.If):
                    current = current.orelse[0]
                else:
                    _collect_unread(current.orelse, params, notes)
                    current = None
            continue
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                _collect_unread([child], params, notes)


def _note_if_unread(node: ast.If, params: set[str], notes: list[str]) -> None:
    branches: list[tuple[int, str, set[str], set[str]]] = []
    current = node
    kind = "if"
    while True:
        loaded = _loaded_names(current.body) | _loaded_in(current.test)
        assigned = _assigned_in_statements(current.body)
        branches.append((current.lineno, kind, loaded, assigned))
        if len(current.orelse) == 1 and isinstance(current.orelse[0], ast.If):
            current = current.orelse[0]
            kind = "elif"
            continue
        if current.orelse:
            branches.append(
                (current.orelse[0].lineno, "else", _loaded_names(current.orelse), _assigned_in_statements(current.orelse))
            )
        break
    if len(branches) < 2:
        return
    used_somewhere = set.union(*(loaded for _, _, loaded, _ in branches)) & params
    if not used_somewhere:
        return
    for lineno, kind, loaded, assigned in branches:
        for name in sorted(used_somewhere - loaded - assigned):
            note = f"{name} unread on the {kind} at L{lineno}"
            if note not in notes:
                notes.append(note)


def _loaded_names(statements: list[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for stmt in statements:
        names.update(_loaded_in(stmt))
    return names


def _loaded_in(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
            names.add(child.id)
    return names


def _assigned_in_statements(statements: list[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for stmt in statements:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                names.add(child.id)
    return names


def _build_param_spec(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    is_method: bool,
    decorators: list[str],
) -> ParamSpec:
    simple_decs = {dec.split("(", 1)[0].split(".")[-1] for dec in decorators}
    is_staticmethod = "staticmethod" in simple_decs
    is_classmethod = "classmethod" in simple_decs
    is_property = bool(simple_decs & {"property", "cached_property"})
    all_pos = [*node.args.posonlyargs, *node.args.args]
    if is_method and not is_staticmethod and all_pos:
        all_pos = all_pos[1:]
    num_pos = len(all_pos)
    num_defaults = min(len(node.args.defaults), num_pos)
    min_pos = num_pos - num_defaults
    max_pos = None if node.args.vararg is not None else num_pos
    kwonly_names = frozenset(arg.arg for arg in node.args.kwonlyargs)
    required_kwonly = frozenset(
        arg.arg for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults) if default is None
    )
    return ParamSpec(
        min_pos=min_pos,
        max_pos=max_pos,
        pos_names=tuple(arg.arg for arg in all_pos),
        kwonly_names=kwonly_names,
        required_kwonly=required_kwonly,
        has_kwarg=node.args.kwarg is not None,
        is_method=is_method,
        is_staticmethod=is_staticmethod,
        is_classmethod=is_classmethod,
        is_property=is_property,
    )


_ASYNC_BLOCKING_CALLS = frozenset(
    {
        "time.sleep",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "urllib.request.urlopen",
        "os.system",
        "os.popen",
    }
)


def _async_blocking_flags(function: FunctionInfo) -> list[str]:
    if not function.is_async:
        return []
    flags: list[str] = []
    seen: set[tuple[int, str]] = set()
    for site in function.call_sites:
        name = site.raw_name
        if name in _ASYNC_BLOCKING_CALLS or name.startswith("requests."):
            key = (site.lineno, name)
            if key not in seen:
                seen.add(key)
                flags.append(f"L{site.lineno}: blocking call '{name}' inside async def")
    return flags


def _mutable_default_flags(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    flags: list[str] = []
    defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
    for default in defaults:
        if isinstance(default, (ast.List, ast.Dict, ast.Set)):
            flags.append(f"L{node.lineno}: mutable default argument ({safe_unparse(default)})")
        elif (
            isinstance(default, ast.Call)
            and isinstance(default.func, ast.Name)
            and default.func.id in {"list", "dict", "set"}
            and not default.args
            and not default.keywords
        ):
            flags.append(f"L{node.lineno}: mutable default argument ({default.func.id}())")
    return flags


def _loop_closure_flags(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    flags: list[str] = []
    seen: set[tuple[int, str]] = set()

    def walk(stmts: list[ast.stmt], loop_vars: set[str]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if loop_vars:
                    _check_closure_capture(stmt, loop_vars, seen, flags)
                continue
            if isinstance(stmt, ast.ClassDef):
                continue
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                target_vars = {
                    child.id
                    for child in ast.walk(stmt.target)
                    if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
                }
                walk(stmt.body, loop_vars | target_vars)
                walk(stmt.orelse, loop_vars)
                continue
            if loop_vars:
                for child in ast.walk(stmt):
                    if isinstance(child, ast.Lambda):
                        _check_closure_capture(child, loop_vars, seen, flags)
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    walk([child], loop_vars)

    walk(node.body, set())
    return flags


def _check_closure_capture(
    closure: ast.Lambda | ast.FunctionDef | ast.AsyncFunctionDef,
    loop_vars: set[str],
    seen: set[tuple[int, str]],
    flags: list[str],
) -> None:
    bound = {arg.arg for arg in [*closure.args.posonlyargs, *closure.args.args, *closure.args.kwonlyargs]}
    if closure.args.vararg is not None:
        bound.add(closure.args.vararg.arg)
    if closure.args.kwarg is not None:
        bound.add(closure.args.kwarg.arg)
    body_nodes = [closure.body] if isinstance(closure, ast.Lambda) else closure.body
    loaded = _loaded_names(body_nodes) if isinstance(body_nodes, list) else _loaded_in(body_nodes)
    for var in sorted((loaded & loop_vars) - bound):
        key = (closure.lineno, var)
        if key not in seen:
            seen.add(key)
            flags.append(f"L{closure.lineno}: late-binding closure over loop variable '{var}'")


_ROUTE_DECORATORS = frozenset({"route", "get", "post", "put", "delete", "patch", "websocket", "api_view"})
_EXEC_CALLS = frozenset({"eval", "exec", "compile"})
_FILE_WRITE_ATTRS = frozenset({"write_text", "write_bytes", "unlink", "rmdir"})


def _collect_boundaries(tree: ast.AST) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int, str]] = set()

    def record(category: str, lineno: int, label: str) -> None:
        item = (category, lineno, label)
        if item not in seen:
            seen.add(item)
            found.append(item)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                dec_name = call_name(dec.func) if isinstance(dec, ast.Call) else call_name(dec)
                tail = dec_name.rsplit(".", 1)[-1]
                if tail in _ROUTE_DECORATORS or dec_name in {"click.command", "click.group"}:
                    record("entry", dec.lineno, f"@{dec_name}")
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            full = call_name(node)
            if full == "os.environ":
                record("env", node.lineno, full)
        elif isinstance(node, ast.Call):
            name = call_name(node.func)
            tail = name.rsplit(".", 1)[-1]
            if name in _EXEC_CALLS or name.startswith("subprocess.") or name in {"os.system", "os.popen"}:
                record("exec", node.lineno, name)
            elif name == "os.getenv":
                record("env", node.lineno, name)
            elif name in {"argparse.ArgumentParser", "ArgumentParser", "typer.Typer"}:
                record("entry", node.lineno, name)
            elif name.startswith(("requests.", "httpx.", "urllib.request.")) or name == "aiohttp.ClientSession":
                record("http", node.lineno, name)
            elif name in {"sqlite3.connect", "create_engine", "psycopg.connect", "psycopg2.connect", "pymysql.connect"} or (
                tail == "execute" and any(part in name.lower() for part in ("cursor", "conn", "session", "db", "sql"))
            ):
                record("db", node.lineno, name)
            elif name in {"pickle.load", "pickle.loads", "yaml.load", "yaml.unsafe_load", "marshal.load", "marshal.loads"}:
                record("deserialize", node.lineno, name)
            elif tail in _FILE_WRITE_ATTRS or name in {"shutil.rmtree", "os.remove", "os.unlink"}:
                record("file-write", node.lineno, name)
    found.sort(key=lambda item: (item[0], item[1], item[2]))
    return found


_PASSTHROUGH_DECORATORS = frozenset(
    {"staticmethod", "classmethod", "abstractmethod", "final", "override", "lru_cache", "cache"}
)


def assign_arity_flags(files: dict[str, FileInfo]) -> None:
    """Flag deterministic argument/keyword mismatches for high-confidence resolved calls."""
    high_conf_kinds = {"jedi", "self-method", "same-module", "import-binding"}
    for file_info in files.values():
        for function in file_info.functions.values():
            by_raw: dict[str, list[tuple[str, str]]] = {}
            for rc in function.resolved_calls:
                if rc.resolution_kind not in high_conf_kinds:
                    continue
                if rc.target_module_path and rc.target_qualified_name:
                    by_raw.setdefault(rc.source_raw_name, []).append((rc.target_module_path, rc.target_qualified_name))
            for site in function.call_sites:
                if site.has_starargs or site.has_kwargs:
                    continue
                targets = by_raw.get(site.raw_name)
                if not targets or len(targets) != 1:
                    continue
                target_mod, target_qname = targets[0]
                target_file = files.get(target_mod)
                if target_file is None:
                    continue
                target_fn = target_file.functions.get(target_qname)
                if target_fn is None or target_fn.param_spec is None:
                    continue
                spec = target_fn.param_spec
                if spec.is_property:
                    continue
                # Skip targets with signature-mutating decorators (e.g., @click.group, @test)
                dec_tails = {dec.split("(", 1)[0].split(".")[-1] for dec in target_fn.decorators}
                if dec_tails - _PASSTHROUGH_DECORATORS:
                    continue
                # Skip explicit unbound Class.method(self, ...) or mod.Class.__init__(self, ...) calls
                if spec.is_method and not spec.is_staticmethod and not spec.is_classmethod:
                    if site.raw_name.endswith(".__init__"):
                        continue
                    parts = site.raw_name.split(".")
                    if len(parts) >= 2 and any(part[:1].isupper() for part in parts[:-1]):
                        continue
                reason = _check_call_arity(site, spec)
                if reason is not None:
                    note = f"L{site.lineno}: call {site.raw_name} -> {target_qname}: {reason} [heuristic resolution]"
                    if note not in function.pre_flags:
                        function.pre_flags.append(note)


def _check_call_arity(site: CallSite, spec: ParamSpec) -> str | None:
    if spec.max_pos is not None and site.num_pos_args > spec.max_pos:
        return f"too many positional args ({site.num_pos_args} > {spec.max_pos})"
    pos_provided = set(spec.pos_names[: site.num_pos_args])
    valid_kw = set(spec.pos_names) | set(spec.kwonly_names)
    for kw in site.keyword_names:
        if kw in pos_provided:
            return f"duplicate argument '{kw}'"
        if not spec.has_kwarg and kw not in valid_kw:
            return f"unexpected keyword '{kw}'"
    missing_kwonly = sorted(spec.required_kwonly - set(site.keyword_names))
    if missing_kwonly:
        return f"missing required keyword-only arg(s): {', '.join(missing_kwonly)}"
    required_pos = set(spec.pos_names[: spec.min_pos])
    missing_pos = sorted(required_pos - pos_provided - set(site.keyword_names))
    if missing_pos:
        return f"missing required arg(s): {', '.join(missing_pos)}"
    return None
