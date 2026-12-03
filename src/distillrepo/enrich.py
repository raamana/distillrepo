from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .models import Config, FileInfo, Finding, UnusedCandidate


def apply_radon_metrics(files: dict[str, FileInfo], config: Config) -> list[str]:
    if not config.use_radon:
        return []
    try:
        from radon.complexity import cc_visit
        from radon.metrics import mi_visit
    except ImportError:
        return ["Radon unavailable; using internal complexity heuristic."]

    for file_info in files.values():
        if file_info.parse_error:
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
            else:
                fallback = next(
                    (
                        complexity
                        for name, complexity in complexity_by_name.items()
                        if name.endswith(f".{function.name}") or name == function.name
                    ),
                    None,
                )
                if fallback is not None:
                    function.cyclomatic_complexity = fallback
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
    try:
        vulture.scavenge([str(file_info.path) for file_info in files.values()])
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
        file_info.avg_complexity = sum(complexities) / len(complexities)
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


_RUFF_SELECT = "F,B,S,BLE,TRY002,TRY003,TRY201,TRY300,TRY301,TRY400,TRY401,ASYNC"


def apply_ruff(files: dict[str, FileInfo], config: Config) -> list[str]:
    if not config.use_ruff:
        return []
    binary = shutil.which("ruff")
    if binary is None:
        return ["Ruff unavailable; rule findings were not added."]
    completed = subprocess.run(
        [
            binary,
            "check",
            "--output-format",
            "json",
            "--select",
            _RUFF_SELECT,
            "--exit-zero",
            str(config.package_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode not in {0, 1} or not completed.stdout.strip():
        if completed.returncode not in {0, 1}:
            return [f"Ruff failed ({completed.returncode}); rule findings were not added."]
        return []
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return ["Ruff returned unreadable JSON; rule findings were not added."]
    by_path = {_resolved(file_info.path): file_info for file_info in files.values()}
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


def apply_pyright(files: dict[str, FileInfo], config: Config) -> tuple[list[str], str]:
    if not config.use_pyright:
        return [], ""
    binary = shutil.which("basedpyright") or shutil.which("pyright")
    if binary is None:
        return ["Pyright unavailable; semantic diagnostics were not added. Reference counts stay name-based."], ""
    completed = subprocess.run(
        [binary, "--outputjson", str(config.package_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    raw = completed.stdout.strip() or completed.stderr.strip()
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return [f"{Path(binary).name} returned unreadable JSON; semantic diagnostics were not added."], ""
    diagnostics = payload.get("generalDiagnostics") or []
    by_path = {_resolved(file_info.path): file_info for file_info in files.values()}
    missing_imports = 0
    for item in diagnostics:
        message = str(item.get("message") or "").strip()
        if "import" in message.lower() and "could not" in message.lower():
            missing_imports += 1
        path = _resolved(Path(str(item.get("file") or "")))
        file_info = by_path.get(path)
        if file_info is None:
            continue
        start = (item.get("range") or {}).get("start") or {}
        line = int(start.get("line") or 0) + 1
        rule = str(item.get("rule") or item.get("severity") or "diagnostic")
        file_info.findings.append(
            Finding(
                path=file_info.relative_path,
                line=line,
                symbol=_symbol_at_line(file_info, line),
                analyzer=Path(binary).name,
                rule=rule,
                text=message,
                evidence="STATIC",
            )
        )
    for file_info in files.values():
        file_info.findings.sort(key=lambda item: (item.analyzer, item.line, item.rule, item.text))
    version = _tool_version(binary)
    note = (
        f"Semantic index: {Path(binary).name} {version}. "
        f"Diagnostics: {len(diagnostics)}. Missing-import diagnostics: {missing_imports}. "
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
        if function.lineno <= line <= function.end_lineno:
            return function.qualified_name
    for qualified, (start, end) in file_info.class_spans.items():
        if start <= line <= end:
            return qualified
    return ""


def _tool_version(binary: str) -> str:
    completed = subprocess.run([binary, "--version"], capture_output=True, text=True, check=False)
    text = (completed.stdout or completed.stderr).strip().splitlines()
    return text[0] if text else "unknown"


def _keep_unused_candidate(candidate: UnusedCandidate) -> bool:
    if candidate.typ not in {"function", "method", "class", "property"}:
        return False
    return (candidate.confidence or 0) >= 60
