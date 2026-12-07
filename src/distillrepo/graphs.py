from __future__ import annotations

from collections import deque

from .models import FileInfo, FunctionInfo

_PURE_BUILTINS = frozenset(
    {
        "abs",
        "all",
        "any",
        "ascii",
        "bin",
        "bool",
        "bytes",
        "callable",
        "chr",
        "dict",
        "dir",
        "divmod",
        "enumerate",
        "filter",
        "float",
        "format",
        "frozenset",
        "hash",
        "hex",
        "id",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "len",
        "list",
        "map",
        "max",
        "min",
        "next",
        "object",
        "oct",
        "ord",
        "pow",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "slice",
        "sorted",
        "str",
        "sum",
        "super",
        "tuple",
        "type",
        "vars",
        "zip",
    }
)
_PURE_CONTAINER_METHODS = frozenset(
    {
        "append",
        "capitalize",
        "count",
        "decode",
        "discard",
        "encode",
        "endswith",
        "extend",
        "find",
        "index",
        "insert",
        "isalnum",
        "isalpha",
        "isdigit",
        "islower",
        "isspace",
        "isupper",
        "items",
        "join",
        "keys",
        "lower",
        "lstrip",
        "partition",
        "removeprefix",
        "removesuffix",
        "replace",
        "rfind",
        "rpartition",
        "rsplit",
        "rstrip",
        "setdefault",
        "sort",
        "split",
        "splitlines",
        "startswith",
        "strip",
        "title",
        "upper",
        "values",
    }
)
_MAX_CALL_GRAPH_LINES = 500


def build_import_graph(files: dict[str, FileInfo]) -> dict[str, list[str]]:
    graph: dict[str, list[str]] = {}
    for module_path, file_info in files.items():
        graph[module_path] = sorted(dict.fromkeys(file_info.imports))
    for module_path, deps in graph.items():
        for dep in deps:
            if dep in files:
                files[dep].imported_by.append(module_path)
    for file_info in files.values():
        file_info.imported_by.sort()
        file_info.fan_in = len(file_info.imported_by)
        file_info.fan_out = len(file_info.imports)
    return graph


def detect_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    index = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    cycles: list[list[str]] = []

    def strong_connect(node: str) -> None:
        nonlocal index
        indices[node] = index
        lowlinks[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for neighbor in graph.get(node, []):
            if neighbor not in indices:
                strong_connect(neighbor)
                lowlinks[node] = min(lowlinks[node], lowlinks[neighbor])
            elif neighbor in on_stack:
                lowlinks[node] = min(lowlinks[node], indices[neighbor])
        if lowlinks[node] == indices[node]:
            component: list[str] = []
            while stack:
                popped = stack.pop()
                on_stack.remove(popped)
                component.append(popped)
                if popped == node:
                    break
            component.sort()
            if len(component) > 1:
                cycles.append(component)

    for node in sorted(graph):
        if node not in indices:
            strong_connect(node)
    cycles.sort()
    return cycles


def compute_reachability(
    files: dict[str, FileInfo], graph: dict[str, list[str]], root_modules: list[str]
) -> tuple[int, int, dict[str, int]]:
    for file_info in files.values():
        file_info.depth_from_entry = -1
        file_info.reached_by_roots = []
    roots = [module for module in root_modules if module in files]
    if not roots:
        return 0, len(files), {}
    root_reachability: dict[str, int] = {}
    visited_any: set[str] = set()
    for root in roots:
        queue: deque[tuple[str, int]] = deque([(root, 0)])
        visited = {root}
        root_reachability[root] = 0
        while queue:
            node, depth = queue.popleft()
            file_info = files[node]
            if root not in file_info.reached_by_roots:
                file_info.reached_by_roots.append(root)
            if file_info.depth_from_entry < 0 or depth < file_info.depth_from_entry:
                file_info.depth_from_entry = depth
            if node not in visited_any:
                visited_any.add(node)
            root_reachability[root] += 1
            for neighbor in graph.get(node, []):
                if neighbor in visited:
                    continue
                visited.add(neighbor)
                queue.append((neighbor, depth + 1))
    for file_info in files.values():
        file_info.reached_by_roots.sort()
    reachable = len(visited_any)
    return reachable, len(files) - reachable, root_reachability


def order_modules(files: dict[str, FileInfo], graph: dict[str, list[str]]) -> list[str]:
    reverse: dict[str, set[str]] = {node: set() for node in graph}
    indegree: dict[str, int] = {node: 0 for node in graph}
    for node, deps in graph.items():
        for dep in deps:
            reverse.setdefault(dep, set()).add(node)
            indegree[node] += 1
    ready = sorted((node for node, count in indegree.items() if count == 0), key=lambda item: (-files[item].importance_score, item))
    ordered: list[str] = []
    while ready:
        node = ready.pop(0)
        ordered.append(node)
        for dependent in sorted(reverse.get(node, [])):
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                ready.append(dependent)
        ready.sort(key=lambda item: (-files[item].importance_score, item))
    remainder = sorted((node for node in graph if node not in ordered), key=lambda item: (-files[item].importance_score, item))
    ordered.extend(remainder)
    return ordered


def render_import_tree(
    graph: dict[str, list[str]],
    files: dict[str, FileInfo],
    entry_module: str,
    visited: set[str] | None = None,
) -> list[str]:
    if entry_module not in graph:
        return [f"- missing entry module: {entry_module}"]
    lines: list[str] = []
    seen = visited if visited is not None else set()

    def walk(node: str, depth: int, path: set[str]) -> None:
        file_info = files[node]
        prefix = "  " * depth
        suffix = f" [sloc={file_info.sloc}, max_cc={file_info.max_complexity}]"
        if node in path:
            lines.append(f"{prefix}- {node} (cycle)")
            return
        if node in seen and depth > 0:
            lines.append(f"{prefix}- {node} (see above){suffix}")
            return
        seen.add(node)
        lines.append(f"{prefix}- {node}{suffix}")
        next_path = set(path)
        next_path.add(node)
        for child in graph.get(node, []):
            walk(child, depth + 1, next_path)

    walk(entry_module, 0, set())
    return lines


def render_import_forest(graph: dict[str, list[str]], files: dict[str, FileInfo], root_modules: list[str]) -> list[str]:
    unique_roots = sorted({module for module in root_modules if module in files})
    if not unique_roots:
        return ["- missing root modules"]
    # Expand topological roots (fan_in == 0) first, sharing visited across trees so each module expands once.
    ordered_roots = sorted(unique_roots, key=lambda module: (files[module].fan_in > 0, module))
    visited: set[str] = set()
    lines: list[str] = []
    for root in ordered_roots:
        if root in visited:
            continue
        if lines:
            lines.append("")
        lines.extend(render_import_tree(graph, files, root, visited=visited))
    return lines


_PREFERRED_ENTRY_NAMES = frozenset({"main", "cli", "run", "app", "serve", "start", "handler", "analyze", "bundle", "write_outputs"})


def subsystem_name(file_info: FileInfo, package_name: str) -> str:
    base_module = file_info.module_path.split("@", 1)[0]
    parts = [part for part in base_module.split(".") if part]
    if not file_info.is_package and len(parts) > 1:
        package_parts = parts[:-1]
    elif file_info.is_package:
        package_parts = parts
    else:
        package_parts = []
    if not package_parts:
        return package_name
    return ".".join(package_parts[:2])


def render_subsystem_dependencies(
    files: dict[str, FileInfo], import_graph: dict[str, list[str]], package_name: str
) -> list[str]:
    sub_graph: dict[str, set[str]] = {}
    for module_path, file_info in files.items():
        src_sub = subsystem_name(file_info, package_name)
        sub_graph.setdefault(src_sub, set())
        for dep in import_graph.get(module_path, []):
            dep_file = files.get(dep)
            if dep_file is None:
                continue
            dst_sub = subsystem_name(dep_file, package_name)
            if dst_sub != src_sub:
                sub_graph[src_sub].add(dst_sub)
    if len(sub_graph) < 2:
        return []
    ordered_graph = {sub: sorted(deps) for sub, deps in sorted(sub_graph.items())}
    lines = [
        f"- {sub} -> {', '.join(deps) if deps else '(leaf)'}"
        for sub, deps in ordered_graph.items()
    ]
    for cycle in detect_cycles(ordered_graph):
        lines.append(f"- cycle: {' -> '.join(cycle)}")
    return lines


def infer_entry_functions(files: dict[str, FileInfo], limit: int = 5) -> list[tuple[str, str]]:
    """Pick top entry candidates when no single entry function was specified."""
    incoming: dict[tuple[str, str], int] = {}
    outgoing: dict[tuple[str, str], int] = {}
    for file_info in files.values():
        for function in file_info.functions.values():
            key = (file_info.module_path, function.qualified_name)
            internal_calls = [
                rc
                for rc in function.resolved_calls
                if rc.target_module_path and rc.target_module_path in files and rc.target_qualified_name
            ]
            outgoing[key] = len(internal_calls)
            for rc in internal_calls:
                target = (rc.target_module_path or "", rc.target_qualified_name or "")
                incoming[target] = incoming.get(target, 0) + 1
    candidates: list[tuple[int, int, int, str, str]] = []
    for (mod, qname), out_count in outgoing.items():
        if out_count == 0:
            continue
        fn = files[mod].functions[qname]
        if fn.name.startswith("_"):
            continue
        preferred = 1 if fn.name in _PREFERRED_ENTRY_NAMES else 0
        is_root = 1 if incoming.get((mod, qname), 0) == 0 else 0
        candidates.append((preferred, is_root, out_count, mod, qname))
    candidates.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3], item[4]))
    return [(mod, qname) for _, _, _, mod, qname in candidates[:limit]]


def render_call_forest(
    files: dict[str, FileInfo],
    entries: list[tuple[str, str]],
    max_depth: int | None,
) -> list[str]:
    if not entries:
        return []
    expanded: set[tuple[str, str]] = set()
    lines: list[str] = []
    line_limit = None if max_depth is None else _MAX_CALL_GRAPH_LINES
    for mod, qname in entries:
        if (mod, qname) in expanded:
            continue
        if lines:
            lines.append("")
        lines.extend(render_call_graph(files, mod, qname, max_depth, expanded=expanded))
        if line_limit is not None and len(lines) >= line_limit:
            break
    return lines


def render_call_graph(
    files: dict[str, FileInfo],
    entry_module: str,
    entry_function: str,
    max_depth: int | None,
    expanded: set[tuple[str, str]] | None = None,
) -> list[str]:
    if entry_module not in files:
        return [f"- missing entry module: {entry_module}"]
    entry = resolve_entry_function(files, entry_module, entry_function)
    if entry is None:
        return [f"- missing entry function: {entry_function} in {entry_module}"]

    lines: list[str] = []
    seen_expanded = expanded if expanded is not None else set()
    line_limit = None if max_depth is None else _MAX_CALL_GRAPH_LINES
    truncated = False

    def walk(
        module_path: str,
        qualified_name: str,
        depth: int,
        path_set: set[tuple[str, str]],
    ) -> None:
        nonlocal truncated
        if line_limit is not None and len(lines) >= line_limit:
            truncated = True
            return
        node_key = (module_path, qualified_name)
        prefix = "  " * depth
        marker = f"{module_path}:{qualified_name}"
        if node_key in path_set:
            lines.append(f"{prefix}- {marker} (cycle)")
            return
        if node_key in seen_expanded and depth > 0:
            lines.append(f"{prefix}- {marker} (see above)")
            return
        lines.append(f"{prefix}- {marker}")
        if max_depth is not None and depth >= max_depth:
            return
        function = files[module_path].functions.get(qualified_name)
        if function is None:
            return
        seen_expanded.add(node_key)
        next_path_set = set(path_set)
        next_path_set.add(node_key)
        child_prefix = "  " * (depth + 1)
        for resolved in function.resolved_calls:
            if line_limit is not None and len(lines) >= line_limit:
                truncated = True
                return
            if resolved.target_module_path and resolved.target_module_path in files and resolved.target_qualified_name:
                walk(
                    resolved.target_module_path,
                    resolved.target_qualified_name,
                    depth + 1,
                    next_path_set,
                )
            elif not _is_trivial_unresolved(resolved.source_raw_name):
                lines.append(f"{child_prefix}- {resolved.source_raw_name} ({resolved.resolution_kind})")

    walk(entry.module_path, entry.qualified_name, 0, set())
    if truncated:
        lines.append(f"- ... call graph truncated at {line_limit} lines")
    return lines


def _is_trivial_unresolved(raw_name: str) -> bool:
    if "." not in raw_name:
        return raw_name in _PURE_BUILTINS
    attr = raw_name.rsplit(".", 1)[-1]
    return attr in _PURE_CONTAINER_METHODS


def resolve_entry_function(
    files: dict[str, FileInfo], entry_module: str, entry_function: str | None
) -> FunctionInfo | None:
    if not entry_module or not entry_function:
        return None
    current_module = entry_module
    current_name = entry_function
    visited: set[tuple[str, str]] = set()
    for _ in range(8):
        if (current_module, current_name) in visited:
            return None
        visited.add((current_module, current_name))
        file_info = files.get(current_module)
        if file_info is None:
            return None
        found = _locate_entry_function(file_info, current_name)
        if found is not None:
            return found
        bound = file_info.import_bindings.get(current_name)
        if not bound or bound in files or "." not in bound:
            return None
        target_module, _, target_attr = bound.rpartition(".")
        if target_module not in files or not target_attr:
            return None
        current_module = target_module
        current_name = target_attr
    return None


def _locate_entry_function(file_info: FileInfo, entry_function: str) -> FunctionInfo | None:
    if entry_function in file_info.functions:
        return file_info.functions[entry_function]
    matches = [function for function in file_info.functions.values() if function.name == entry_function]
    matches.sort(key=lambda item: item.qualified_name)
    return matches[0] if matches else None


_SOURCE_CATEGORIES = frozenset({"entry", "env"})
_SINK_CATEGORIES = frozenset({"exec", "db", "deserialize", "file-write", "http"})


def _collect_boundary_functions(
    files: dict[str, FileInfo], entry_module: str, entry_function: str | None
) -> dict[tuple[str, str], set[str]]:
    fn_cats: dict[tuple[str, str], set[str]] = {}
    for mod, file_info in files.items():
        if not file_info.boundaries:
            continue
        ordered_fns = sorted(file_info.functions.values(), key=lambda fn: (fn.lineno, fn.qualified_name))
        for cat, lineno, _ in file_info.boundaries:
            for fn in ordered_fns:
                start = fn.decorator_lineno if fn.decorator_lineno is not None else fn.lineno
                if start <= lineno <= fn.end_lineno:
                    fn_cats.setdefault((mod, fn.qualified_name), set()).add(cat)
                    break
    if entry_module and entry_function:
        resolved_entry = resolve_entry_function(files, entry_module, entry_function)
        if resolved_entry is not None:
            fn_cats.setdefault((resolved_entry.module_path, resolved_entry.qualified_name), set()).add("entry")
    return fn_cats


def render_source_to_sink_paths(
    files: dict[str, FileInfo],
    entry_module: str = "",
    entry_function: str | None = None,
    max_depth: int = 5,
    limit: int = 20,
) -> list[str]:
    """Trace deterministic call-graph paths from entry/env sources to sensitive sinks."""
    fn_cats = _collect_boundary_functions(files, entry_module, entry_function)
    sources = sorted(key for key, cats in fn_cats.items() if cats & _SOURCE_CATEGORIES)
    sinks = {key for key, cats in fn_cats.items() if cats & _SINK_CATEGORIES}
    if not sources or not sinks:
        return []

    lines: list[str] = []
    seen_pairs: set[tuple[tuple[str, str], tuple[str, str]]] = set()
    for src in sources:
        src_tags = ",".join(sorted(fn_cats[src] & _SOURCE_CATEGORIES))
        queue: list[tuple[tuple[str, str], list[tuple[str, str]]]] = [(src, [src])]
        visited: set[tuple[str, str]] = {src}
        while queue and len(lines) < limit:
            curr, path = queue.pop(0)
            if curr in sinks and (len(path) > 1 or (fn_cats[curr] & {"exec", "deserialize", "db"})):
                pair = (src, curr)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    sink_tags = ",".join(sorted(fn_cats[curr] & _SINK_CATEGORIES))
                    chain = " -> ".join(f"{files[m].relative_path}:{q}" for m, q in path)
                    lines.append(f"- [{src_tags}] {chain} [{sink_tags}]")
                    if len(lines) >= limit:
                        break
            if len(path) - 1 >= max_depth:
                continue
            fn = files[curr[0]].functions.get(curr[1])
            if fn is None:
                continue
            for rc in fn.resolved_calls:
                if rc.target_module_path and rc.target_module_path in files and rc.target_qualified_name:
                    nxt = (rc.target_module_path, rc.target_qualified_name)
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((nxt, [*path, nxt]))
    return lines
