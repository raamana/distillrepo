from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path

from .models import CallSite, Config, FileInfo, FunctionInfo


def analyze_files(paths: list[Path], config: Config) -> dict[str, FileInfo]:
    files: dict[str, FileInfo] = {}
    for path in paths:
        file_info = _analyze_file(path, config)
        files[file_info.module_path] = file_info

    known_modules = set(files)
    for file_info in files.values():
        normalized: set[str] = set()
        for target in file_info.imports:
            module = _normalize_to_known_module(target, known_modules)
            if module is not None:
                normalized.add(module)
        file_info.imports = sorted(normalized)
    assign_cross_file_references(files)
    assign_override_notes(files)
    return files


def _analyze_file(path: Path, config: Config) -> FileInfo:
    source = path.read_text(encoding="utf-8")
    cleaned_source = clean_source(source, config.header_strip_pattern)
    rel = path.resolve().relative_to(config.package_root.resolve())
    module_path = module_path_for_config(rel, config)
    file_info = FileInfo(
        path=path.resolve(),
        relative_path=rel.as_posix(),
        module_path=module_path,
        source=source,
        cleaned_source=cleaned_source,
        lines=len(source.splitlines()),
        sloc=count_sloc(source),
        module_docstring=None,
    )

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as error:
        file_info.parse_error = str(error)
        file_info.estimated_tokens = estimate_tokens(cleaned_source)
        file_info.maintainability_index = 0.0
        return file_info

    file_info.module_docstring = ast.get_docstring(tree)
    file_info.referenced_names = referenced_names(tree)
    visitor = ModuleAnalyzer(file_info)
    visitor.visit(tree)
    compute_basic_metrics(file_info)
    file_info.estimated_tokens = estimate_tokens(cleaned_source)
    return file_info


class ModuleAnalyzer(ast.NodeVisitor):
    def __init__(self, file_info: FileInfo) -> None:
        self.file_info = file_info
        self.module_path = file_info.module_path
        self.class_stack: list[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            target = alias.name
            self.file_info.imports.append(target)
            local_name = alias.asname or alias.name.split(".")[0]
            self.file_info.import_bindings[local_name] = target

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base_module = resolve_import_from(self.module_path, node.level, node.module)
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
        self.file_info.classes.append(node.name)
        self.file_info.class_bases[node.name] = [safe_unparse(base) for base in node.bases]
        self.file_info.class_spans[qualified] = (node.lineno, getattr(node, "end_lineno", node.lineno) or node.lineno)
        self.class_stack.append(node.name)
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.visit(child)
        self.class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._record_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._record_function(node)

    def _record_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        class_name = self.class_stack[-1] if self.class_stack else None
        qualified_name = f"{class_name}.{node.name}" if class_name else node.name
        function = FunctionInfo(
            name=node.name,
            qualified_name=qualified_name,
            file_path=self.file_info.path,
            module_path=self.module_path,
            lineno=node.lineno,
            end_lineno=getattr(node, "end_lineno", node.lineno),
            is_method=class_name is not None,
            class_name=class_name,
            docstring=ast.get_docstring(node),
            decorators=[safe_unparse(item) for item in node.decorator_list],
            is_async=isinstance(node, ast.AsyncFunctionDef),
            signature_text=render_signature(node, class_name),
        )
        collector = FunctionCallCollector()
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            collector.visit(child)
        function.call_sites = collector.calls
        function.raw_calls = [call.raw_name for call in collector.calls]
        function.cyclomatic_complexity = estimate_complexity(node)
        _attach_function_facts(function, node)
        self.file_info.functions[qualified_name] = function


class FunctionCallCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.calls: list[CallSite] = []

    def visit_Call(self, node: ast.Call) -> None:
        expr = node.func
        self.calls.append(
            CallSite(
                raw_name=call_name(expr),
                lineno=getattr(expr, "lineno", node.lineno),
                col_offset=getattr(expr, "col_offset", node.col_offset),
                end_lineno=getattr(expr, "end_lineno", getattr(node, "end_lineno", None)),
                end_col_offset=getattr(expr, "end_col_offset", getattr(node, "end_col_offset", None)),
                expr_text=safe_unparse(expr),
            )
        )
        self.generic_visit(node)


def module_path_for_file(relative_path: Path, package_name: str) -> str:
    parts = list(relative_path.parts)
    if parts[-1] == "__init__.py":
        module_parts = parts[:-1]
    else:
        module_parts = parts[:-1] + [relative_path.stem]
    if package_name:
        return ".".join([package_name, *module_parts]).rstrip(".")
    return ".".join(module_parts).rstrip(".")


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


def clean_source(source: str, header_pattern: str) -> str:
    pattern = re.compile(header_pattern)
    lines = source.splitlines()
    index = 0
    while index < len(lines) and pattern.match(lines[index]):
        index += 1
    while index < len(lines) and not lines[index].strip():
        index += 1
    return normalize_source_whitespace(lines[index:])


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


def count_sloc(source: str) -> int:
    total = 0
    for line in source.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            total += 1
    return total


def resolve_import_from(module_path: str, level: int, module: str | None) -> str | None:
    if level == 0:
        return module
    package_context = module_path if module_path.endswith("__init__") else module_path.rsplit(".", 1)[0]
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
        ast.With,
        ast.AsyncWith,
        ast.Try,
        ast.ExceptHandler,
        ast.BoolOp,
        ast.IfExp,
        ast.Match,
        ast.comprehension,
    )
    for child in ast.walk(node):
        if isinstance(child, branch_nodes):
            complexity += 1
    return complexity


def compute_basic_metrics(file_info: FileInfo) -> None:
    complexities = [function.cyclomatic_complexity for function in file_info.functions.values()]
    if complexities:
        file_info.avg_complexity = sum(complexities) / len(complexities)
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
_DYNAMIC_NAMES = {"eval", "exec", "getattr", "setattr", "hasattr", "__import__", "import_module"}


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
    """Mark methods that share a name with a method on a same-named base class."""
    methods_by_class: dict[str, list[tuple[str, str, int, int, set[str]]]] = {}
    for module_path, file_info in files.items():
        for qualified, (start, end) in file_info.class_spans.items():
            simple = qualified.split(".")[-1]
            method_names = {function.name for function in file_info.functions.values() if function.class_name == simple}
            methods_by_class.setdefault(simple, []).append((module_path, qualified, start, end, method_names))
    for file_info in files.values():
        for qualified in file_info.class_spans:
            simple = qualified.split(".")[-1]
            for base_expr in file_info.class_bases.get(simple, []):
                base_name = _base_simple_name(base_expr)
                if not base_name or base_name == simple:
                    continue
                for owner_module, owner_qualified, start, end, method_names in methods_by_class.get(base_name, []):
                    if owner_module == file_info.module_path and owner_qualified == qualified:
                        continue
                    for function in file_info.functions.values():
                        if function.class_name != simple or function.name not in method_names:
                            continue
                        note = f"{owner_module}:{owner_qualified}.{function.name} L{start}-{end}"
                        if note not in function.overrides:
                            function.overrides.append(note)


def _base_simple_name(expression: str) -> str:
    stripped = expression.split("[", 1)[0].split("(", 1)[0].strip()
    return stripped.split(".")[-1]


def _attach_function_facts(function: FunctionInfo, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    collector = _FunctionFactCollector()
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        collector.visit(child)
    function.raises = collector.raises
    function.handlers = collector.handlers
    function.dynamic_uses = collector.dynamic_uses
    function.declared_globals = collector.declared_globals
    function.declared_nonlocals = collector.declared_nonlocals
    if (function.end_lineno - function.lineno + 1) >= LONG_FUNCTION_LINES:
        function.branches = collector.branches
        function.unread_notes = _unread_branch_notes(node)


class _FunctionFactCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.raises: list[str] = []
        self.handlers: list[str] = []
        self.dynamic_uses: list[str] = []
        self.declared_globals: list[str] = []
        self.declared_nonlocals: list[str] = []
        self.branches: list[tuple[int, str, str]] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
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
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            if name not in self.declared_globals:
                self.declared_globals.append(name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        for name in node.names:
            if name not in self.declared_nonlocals:
                self.declared_nonlocals.append(name)

    def visit_Call(self, node: ast.Call) -> None:
        label = call_name(node.func)
        root = label.split(".", 1)[-1]
        if root in _DYNAMIC_NAMES or label.startswith("importlib"):
            if label not in self.dynamic_uses:
                self.dynamic_uses.append(label)
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        self._walk_if(node, "if")

    def visit_Match(self, node: ast.Match) -> None:
        for case in node.cases:
            pattern = safe_unparse(case.pattern)
            if pattern and pattern not in {item[2] for item in self.branches}:
                self.branches.append((case.pattern.lineno, "case", pattern))
            for stmt in case.body:
                self.visit(stmt)

    def _walk_if(self, node: ast.If, kind: str) -> None:
        test = safe_unparse(node.test)
        self.branches.append((node.lineno, kind, test))
        for stmt in node.body:
            self.visit(stmt)
        if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            self._walk_if(node.orelse[0], "elif")
            return
        if node.orelse:
            self.branches.append((node.orelse[0].lineno, "else", ""))
            for stmt in node.orelse:
                self.visit(stmt)


def _unread_branch_notes(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    assigned = _parameter_names(node)
    notes: list[str] = []
    _collect_unread(node.body, assigned, notes)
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


def _collect_unread(statements: list[ast.stmt], assigned: set[str], notes: list[str]) -> None:
    for stmt in statements:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(stmt, ast.If):
            _note_if_unread(stmt, assigned, notes)
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                _collect_unread([child], assigned, notes)
        assigned.update(_assigned_names(stmt))


def _note_if_unread(node: ast.If, assigned: set[str], notes: list[str]) -> None:
    branches: list[tuple[int, str, set[str]]] = []
    current = node
    kind = "if"
    while True:
        branches.append((current.lineno, kind, _loaded_names(current.body) | _loaded_in(current.test)))
        if len(current.orelse) == 1 and isinstance(current.orelse[0], ast.If):
            current = current.orelse[0]
            kind = "elif"
            continue
        if current.orelse:
            branches.append((current.orelse[0].lineno, "else", _loaded_names(current.orelse)))
        break
    if not branches:
        return
    used_somewhere = set.union(*(names for _, _, names in branches)) & assigned
    for lineno, kind, names in branches:
        for name in sorted(used_somewhere - names):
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


def _assigned_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    targets: list[ast.AST] = []
    if isinstance(node, ast.Assign):
        targets.extend(node.targets)
    elif isinstance(node, ast.AnnAssign) and node.target is not None:
        targets.append(node.target)
    elif isinstance(node, ast.AugAssign):
        targets.append(node.target)
    elif isinstance(node, (ast.For, ast.AsyncFor)):
        targets.append(node.target)
    for target in targets:
        if isinstance(target, ast.Name):
            names.add(target.id)
    return names
