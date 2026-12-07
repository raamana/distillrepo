from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .models import Config, FileInfo, Finding, UnusedCandidate


_MAX_RADON_MI_CHARS = 100_000


def apply_radon_metrics(files: dict[str, FileInfo], config: Config) -> list[str]:
    if not config.use_radon:
        return []
    try:
        from radon.complexity import cc_visit
        from radon.metrics import mi_visit
    except ImportError:
        return ["Radon unavailable; using internal complexity heuristic."]

    for file_info in files.values():
        if file_info.parse_error or not file_info.functions:
            continue
        try:
            blocks = cc_visit(file_info.source)
        except Exception:
            continue
        complexity_by_name: dict[str, int] = {}
        for block in blocks:
            if getattr(block, "classname", None):
                qualified_name = f"{block.classname}.{block.name}"
            else:
                qualified_name = block.name
            complexity_by_name[qualified_name] = int(block.complexity)
        for qualified_name, function in file_info.functions.items():
            if qualified_name in complexity_by_name:
                function.cyclomatic_complexity = complexity_by_name[qualified_name]
        if len(file_info.source) <= _MAX_RADON_MI_CHARS:
            try:
                file_info.maintainability_index = round(float(mi_visit(file_info.source, multi=True)), 1)
            except Exception:
                pass
        _recompute_file_metrics(file_info)
    return []


def detect_unused_candidates(files: dict[str, FileInfo], config: Config) -> tuple[list[UnusedCandidate], list[str]]:
    if not getattr(config, "use_vulture", True):
        return [], []
    try:
        from vulture import Vulture
    except ImportError:
        return [], ["Vulture unavailable; skipping unused-code candidates."]

    vulture = Vulture(verbose=False)
    valid_paths = [str(file_info.path) for file_info in files.values() if not file_info.parse_error]
    if not valid_paths:
        return [], []
    try:
        vulture.scavenge(valid_paths)
        raw_items = vulture.get_unused_code()
    except Exception:
        return [], ["Vulture failed; skipping unused-code candidates."]

    path_to_module = {str(file_info.path): file_info.module_path for file_info in files.values()}
    results: list[UnusedCandidate] = []
    for item in raw_items:
        path = str(getattr(item, "filename", ""))
        candidate = UnusedCandidate(
            name=getattr(item, "name", ""),
            typ=getattr(item, "typ", ""),
            path=path,
            first_lineno=int(getattr(item, "first_lineno", 0) or 0),
            last_lineno=getattr(item, "last_lineno", None),
            size=getattr(item, "size", None),
            confidence=getattr(item, "confidence", None),
            message=getattr(item, "message", None),
            module_path=path_to_module.get(path),
        )
        if candidate.module_path and candidate.typ in {"function", "method"}:
            candidate.qualified_name, candidate.symbol_id = _match_symbol(files[candidate.module_path], candidate.name, candidate.first_lineno)
        if _keep_unused_candidate(candidate):
            results.append(candidate)
    results.sort(key=lambda item: (-(item.confidence or 0), item.path, item.first_lineno, item.name))
    return results, []


def _recompute_file_metrics(file_info: FileInfo) -> None:
    complexities = [function.cyclomatic_complexity for function in file_info.functions.values()]
    if complexities:
        file_info.max_complexity = max(complexities)
        for function in sorted(file_info.functions.values(), key=lambda item: (item.lineno, item.qualified_name)):
            if function.cyclomatic_complexity == file_info.max_complexity:
                file_info.max_complexity_func = function.qualified_name
                break


def _match_symbol(file_info: FileInfo, name: str, lineno: int) -> tuple[str | None, str | None]:
    for function in sorted(file_info.functions.values(), key=lambda item: abs(item.lineno - lineno)):
        if function.name == name or function.qualified_name.endswith(f".{name}"):
            qualified_name = function.qualified_name
            return qualified_name, f"symbol:{function.module_path}.{qualified_name}"
    return None, None


_RUFF_SELECT = "F,B,PLE,S,BLE,TRY002,TRY003,TRY201,TRY300,TRY301,TRY400,TRY401,ASYNC"
# Skip rules already surfaced deterministically in # Static Pre-Flags [OBSERVED]
_RUFF_IGNORE = "B006,B023"
_SUBPROCESS_TIMEOUT_SECONDS = 60
_TOOL_BATCH_SIZE = 200


def _batched_paths(files: dict[str, FileInfo]) -> list[list[str]]:
    ordered = [str(file_info.path) for file_info in sorted(files.values(), key=lambda item: item.relative_path)]
    return [ordered[idx : idx + _TOOL_BATCH_SIZE] for idx in range(0, len(ordered), _TOOL_BATCH_SIZE)]


def apply_ruff(files: dict[str, FileInfo], config: Config) -> list[str]:
    if not config.use_ruff or not files:
        return []
    binary = shutil.which("ruff")
    if binary is None:
        return ["Ruff unavailable; rule findings were not added."]
    by_path = {_resolved(file_info.path): file_info for file_info in files.values()}
    for batch in _batched_paths(files):
        try:
            completed = subprocess.run(
                [
                    binary,
                    "check",
                    "--output-format",
                    "json",
                    "--select",
                    _RUFF_SELECT,
                    "--ignore",
                    _RUFF_IGNORE,
                    "--exit-zero",
                    *batch,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=_SUBPROCESS_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            return [f"Ruff timed out after {_SUBPROCESS_TIMEOUT_SECONDS}s; rule findings were not added."]
        if completed.returncode not in {0, 1}:
            return [f"Ruff failed ({completed.returncode}); rule findings were not added."]
        if not completed.stdout.strip():
            continue
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return ["Ruff returned unreadable JSON; rule findings were not added."]
        for item in payload if isinstance(payload, list) else []:
            path = _resolved(Path(str(item.get("filename", ""))))
            file_info = by_path.get(path)
            if file_info is None:
                continue
            location = item.get("location") or {}
            line = int(location.get("row") or 1)
            rule = str(item.get("code") or "")
            text = str(item.get("message") or "").strip()
            file_info.findings.append(
                Finding(
                    path=file_info.relative_path,
                    line=line,
                    symbol=_symbol_at_line(file_info, line),
                    analyzer="ruff",
                    rule=rule,
                    text=text,
                    evidence="STATIC",
                )
            )
    for file_info in files.values():
        file_info.findings.sort(key=lambda item: (item.line, item.rule, item.text))
    return []


def apply_typecheck(files: dict[str, FileInfo], config: Config) -> tuple[list[str], str]:
    if not config.use_pyright or not files:
        return [], ""
    binary = (
        shutil.which("ty")
        or shutil.which("pyrefly")
        or shutil.which("basedpyright")
        or shutil.which("pyright")
    )
    if binary is None:
        return [], "Type checker not installed (optional: install ty, pyrefly, or basedpyright)."
    tool_name = Path(binary).name
    if tool_name == "ty":
        return _run_typechecker_batches(binary, ["check", "--output-format", "gitlab"], files, _extract_ty_items)
    if tool_name == "pyrefly":
        return _run_typechecker_batches(binary, ["check", "--output-format", "json"], files, _extract_pyrefly_items)
    return _run_typechecker_batches(binary, ["--outputjson"], files, _extract_pyright_items)


apply_pyright = apply_typecheck


def _extract_ty_items(payload: object) -> list[tuple[str, int, str, str, bool]]:
    items: list[tuple[str, int, str, str, bool]] = []
    for item in payload if isinstance(payload, list) else []:
        loc = item.get("location") or {}
        rule = str(item.get("check_name") or "diagnostic")
        message = str(item.get("description") or "").strip()
        is_missing_import = "unresolved-import" in rule or ("import" in message.lower() and "could not" in message.lower())
        line = int((loc.get("lines") or {}).get("begin") or 1)
        items.append((str(loc.get("path") or ""), line, rule, message, is_missing_import))
    return items


def _extract_pyrefly_items(payload: object) -> list[tuple[str, int, str, str, bool]]:
    errors = payload.get("errors") if isinstance(payload, dict) else []
    items: list[tuple[str, int, str, str, bool]] = []
    for item in errors if isinstance(errors, list) else []:
        rule = str(item.get("name") or "diagnostic")
        message = str(item.get("description") or item.get("concise_description") or "").strip()
        is_missing_import = "missing-import" in rule or ("import" in message.lower() and "could not" in message.lower())
        items.append((str(item.get("path") or ""), int(item.get("line") or 1), rule, message, is_missing_import))
    return items


def _extract_pyright_items(payload: object) -> list[tuple[str, int, str, str, bool]]:
    diagnostics = payload.get("generalDiagnostics") if isinstance(payload, dict) else []
    items: list[tuple[str, int, str, str, bool]] = []
    for item in diagnostics if isinstance(diagnostics, list) else []:
        message = str(item.get("message") or "").strip()
        is_missing_import = "import" in message.lower() and "could not" in message.lower()
        start = (item.get("range") or {}).get("start") or {}
        line = int(start.get("line") or 0) + 1
        rule = str(item.get("rule") or item.get("severity") or "diagnostic")
        items.append((str(item.get("file") or ""), line, rule, message, is_missing_import))
    return items


def _run_typechecker_batches(
    binary: str,
    base_args: list[str],
    files: dict[str, FileInfo],
    extract_fn,
) -> tuple[list[str], str]:
    tool_name = Path(binary).name
    by_path = {_resolved(file_info.path): file_info for file_info in files.values()}
    matched_diagnostics = 0
    missing_imports = 0
    for batch in _batched_paths(files):
        try:
            completed = subprocess.run(
                [binary, *base_args, *batch],
                capture_output=True,
                text=True,
                check=False,
                timeout=_SUBPROCESS_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            return [f"{tool_name} timed out after {_SUBPROCESS_TIMEOUT_SECONDS}s; type diagnostics were not added."], ""
        if not completed.stdout.strip():
            continue
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return [f"{tool_name} returned unreadable JSON; type diagnostics were not added."], ""
        for raw_path, line, rule, message, is_missing_import in extract_fn(payload):
            file_info = by_path.get(_resolved(Path(raw_path)))
            if file_info is None:
                continue
            matched_diagnostics += 1
            if is_missing_import:
                missing_imports += 1
            file_info.findings.append(
                Finding(
                    path=file_info.relative_path,
                    line=line,
                    symbol=_symbol_at_line(file_info, line),
                    analyzer=tool_name,
                    rule=rule,
                    text=message,
                    evidence="STATIC",
                )
            )
    for file_info in files.values():
        file_info.findings.sort(key=lambda item: (item.analyzer, item.line, item.rule, item.text))
    version = _tool_version(binary)
    note = (
        f"Semantic index: {tool_name} {version}. "
        f"Diagnostics: {matched_diagnostics}. Missing-import diagnostics: {missing_imports}. "
        "Reference counts remain name-based."
    )
    return [], note


def _resolved(path: Path) -> str:
    try:
        return str(path.resolve())
    except OSError:
        return str(path)


def _symbol_at_line(file_info: FileInfo, line: int) -> str:
    for function in file_info.functions.values():
        start = function.decorator_lineno if function.decorator_lineno is not None else function.lineno
        if start <= line <= function.end_lineno:
            return function.qualified_name
    for qualified, (start, end) in file_info.class_spans.items():
        if start <= line <= end:
            return qualified
    return ""


def _tool_version(binary: str) -> str:
    try:
        completed = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, check=False, timeout=10
        )
    except subprocess.TimeoutExpired:
        return "unknown"
    text = (completed.stdout or completed.stderr).strip().splitlines()
    return text[0] if text else "unknown"


def _keep_unused_candidate(candidate: UnusedCandidate) -> bool:
    if candidate.typ not in {"function", "method", "class", "property"}:
        return False
    return (candidate.confidence or 0) >= 60
