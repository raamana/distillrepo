from __future__ import annotations

from typing import Any

from .models import CallSite, Config, FileInfo, FunctionInfo, ResolvedCall


def resolve_calls(files: dict[str, FileInfo], config: Config) -> list[str]:
    warnings: list[str] = []
    jedi = _load_jedi(config)
    project = None
    script_by_path: dict[str, object] = {}
    if jedi is not None:
        try:
            project_root = (config.module_root or config.package_root).resolve().parent
            project = jedi.Project(path=str(project_root))
        except Exception as exc:
            project = None
            warnings.append(
                f"Jedi project initialization failed; using heuristic call resolution only ({exc.__class__.__name__})."
            )
    for file_info in files.values():
        script = None
        if jedi is not None and project is not None:
            cache_key = str(file_info.path)
            script = script_by_path.get(cache_key)
            if script is None:
                try:
                    script = jedi.Script(code=file_info.source, path=cache_key, project=project)
                except Exception:
                    script = None
                if script is not None:
                    script_by_path[cache_key] = script
        for function in file_info.functions.values():
            resolved: list[ResolvedCall] = []
            seen: set[tuple[str | None, str | None, str]] = set()
            for call_site in function.call_sites:
                result = None
                if script is not None:
                    result = _resolve_with_jedi(script, call_site, files)
                if result is None:
                    result = _resolve_heuristic(files, file_info, function.class_name, call_site.raw_name)
                key = (result.target_module_path, result.target_qualified_name, result.resolution_kind)
                if key in seen:
                    continue
                seen.add(key)
                resolved.append(result)
            function.resolved_calls = resolved
    if config.use_jedi and jedi is None:
        warnings.append("Jedi unavailable; using heuristic call resolution only.")
    return warnings


def _load_jedi(config: Config) -> Any:
    if not config.use_jedi:
        return None
    try:
        import jedi  # type: ignore
    except ImportError:
        return None
    return jedi


def _resolve_with_jedi(
    script: object, call_site: CallSite, files: dict[str, FileInfo]
) -> ResolvedCall | None:
    lineno = call_site.target_lineno if call_site.target_lineno is not None else call_site.lineno
    col_offset = (
        call_site.target_col_offset if call_site.target_col_offset is not None else call_site.col_offset
    )
    try:
        goto = getattr(script, "goto", None)
        if goto is None:
            return None
        names = goto(line=lineno, column=col_offset, follow_imports=True)
    except Exception:
        return None
    for name in names:
        name_type = getattr(name, "type", None)
        if name_type not in {"function", "class"}:
            continue
        module_path = getattr(name, "module_name", None)
        if not module_path or module_path not in files:
            continue
        target_file = files[module_path]
        raw_full_name = getattr(name, "full_name", None) or getattr(name, "name", None)
        if not isinstance(raw_full_name, str):
            continue
        qualified_name = _normalize_jedi_qualified_name(module_path, raw_full_name, target_file, name_type)
        if qualified_name is None:
            continue
        return ResolvedCall(
            source_raw_name=call_site.raw_name,
            target_module_path=module_path,
            target_qualified_name=qualified_name,
            resolution_kind="jedi",
            confidence=0.95,
        )
    return None


def _normalize_jedi_qualified_name(
    module_path: str, full_name: str, target_file: FileInfo, name_type: str
) -> str | None:
    prefix = f"{module_path}."
    candidate = full_name[len(prefix) :] if full_name.startswith(prefix) else full_name
    if candidate in target_file.functions:
        return candidate
    if name_type == "class":
        init_name = f"{candidate}.__init__"
        if init_name in target_file.functions:
            return init_name
    return None


def _resolve_heuristic(
    files: dict[str, FileInfo], file_info: FileInfo, class_name: str | None, raw_name: str
) -> ResolvedCall:
    if raw_name.startswith("self.") and class_name:
        method_name = raw_name.split(".", 1)[1]
        target_qname = f"{class_name}.{method_name}"
        if target_qname in file_info.functions:
            return ResolvedCall(raw_name, file_info.module_path, target_qname, "self-method", 0.8)

    if "." in raw_name:
        left, right = raw_name.split(".", 1)
        bound = file_info.import_bindings.get(left)
        if bound:
            target_module = _closest_module(files, bound)
            if target_module:
                resolved_qname = _find_target_qualified_name(files, target_module, right)
                if resolved_qname is not None:
                    return ResolvedCall(raw_name, target_module, resolved_qname, "import-binding", 0.72)

    bound = file_info.import_bindings.get(raw_name)
    if bound:
        target_module = _closest_module(files, bound)
        if target_module:
            target_name = bound.rsplit(".", 1)[-1]
            resolved_qname = _find_target_qualified_name(files, target_module, target_name)
            if resolved_qname is not None:
                return ResolvedCall(raw_name, target_module, resolved_qname, "import-binding", 0.7)

    if raw_name in file_info.functions:
        return ResolvedCall(raw_name, file_info.module_path, raw_name, "same-module", 0.68)

    candidate = _find_function_by_simple_name(files, raw_name)
    if candidate is not None:
        return ResolvedCall(raw_name, candidate.module_path, candidate.qualified_name, "same-name-heuristic", 0.42)

    return ResolvedCall(raw_name, None, None, "unresolved", 0.0)


def _closest_module(files: dict[str, FileInfo], target: str) -> str | None:
    candidate = target
    while candidate:
        if candidate in files:
            return candidate
        if "." not in candidate:
            break
        candidate = candidate.rsplit(".", 1)[0]
    return None


def _find_target_qualified_name(files: dict[str, FileInfo], module_path: str, simple_name: str) -> str | None:
    file_info = files.get(module_path)
    if file_info is None:
        return None
    if simple_name in file_info.functions:
        return simple_name
    init_name = f"{simple_name}.__init__"
    if init_name in file_info.functions:
        return init_name
    for qualified_name, function in file_info.functions.items():
        if function.name == simple_name or qualified_name.endswith(f".{simple_name}"):
            return qualified_name
    return None


def _find_function_by_simple_name(files: dict[str, FileInfo], simple_name: str) -> FunctionInfo | None:
    if "." in simple_name:
        return None
    candidates: list[FunctionInfo] = []
    for file_info in files.values():
        for function in file_info.functions.values():
            if function.name == simple_name:
                candidates.append(function)
    if len(candidates) == 1:
        return candidates[0]
    return None
