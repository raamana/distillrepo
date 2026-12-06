from __future__ import annotations

import re
from pathlib import Path

from .analysis import LONG_FUNCTION_LINES, clean_source_with_map, estimate_tokens, module_path_for_config
from .models import AnalysisResult, FileInfo, FunctionInfo, SupplementalFile


def render_bundle(result: AnalysisResult) -> str:
    if result.config.review_mode == "plain_concat":
        rendered = _render_plain_concat_bundle(result)
        result.original_tokens = _original_tokens(result)
        result.bundle_tokens = estimate_tokens(rendered)
        return rendered
    if result.config.review_mode in {"concat", "full"}:
        ordered_files = [result.files[module_path] for module_path in result.ordered_modules]
        concat_body = result.config.review_mode == "concat"
        callers = _callers_by_function(result)
    else:
        callers = _callers_by_function(result)
        ordered_files = _apply_budgets(result, callers)
        concat_body = False
    rendered = _render_review_layout(result, ordered_files, concat_body, callers)
    result.original_tokens = _original_tokens(result)
    result.bundle_tokens = estimate_tokens(rendered)
    return rendered


def _render_plain_concat_bundle(result: AnalysisResult) -> str:
    ordered_files = [result.files[module_path] for module_path in result.ordered_modules]
    chunks: list[str] = []
    for file_info in ordered_files:
        if file_info.inclusion_mode == "excluded":
            continue
        compact_source = "\n".join(_concat_source(file_info.cleaned_source)).strip()
        if compact_source:
            chunks.append(compact_source)
    for file_info in result.supplemental_files:
        compact_source = "\n".join(_concat_source(file_info.text)).strip()
        if compact_source:
            chunks.append(compact_source)
    if not chunks:
        return ""
    return "\n".join(chunks).rstrip() + "\n"


def _apply_budgets(
    result: AnalysisResult, callers: dict[tuple[str, str], list[str]]
) -> list[FileInfo]:
    ordered = [result.files[module_path] for module_path in result.ordered_modules]
    remaining_chars = result.config.max_chars
    remaining_lines = result.config.max_lines
    remaining_tokens = result.config.max_tokens
    remaining_files = result.config.max_files
    for file_info in ordered:
        if file_info.inclusion_mode == "excluded":
            continue
        candidate = _rich_file_block(
            file_info, callers, concat_body=False, preserve_source=False, header_strip_pattern=result.config.header_strip_pattern
        )
        body_text = "\n".join(candidate)
        current_tokens = estimate_tokens(body_text)
        current_lines = len(candidate)
        current_chars = len(body_text)
        while file_info.inclusion_mode in {"full", "summary"} and _exceeds(
            remaining_chars, current_chars, remaining_lines, current_lines, remaining_tokens, current_tokens, remaining_files
        ):
            file_info.inclusion_mode = "summary" if file_info.inclusion_mode == "full" else "signature"
            candidate = _rich_file_block(
                file_info, callers, concat_body=False, preserve_source=False, header_strip_pattern=result.config.header_strip_pattern
            )
            body_text = "\n".join(candidate)
            current_tokens = estimate_tokens(body_text)
            current_lines = len(candidate)
            current_chars = len(body_text)
        if _exceeds(remaining_chars, current_chars, remaining_lines, current_lines, remaining_tokens, current_tokens, remaining_files):
            file_info.inclusion_mode = "excluded"
            continue
        if remaining_chars is not None:
            remaining_chars -= current_chars
        if remaining_lines is not None:
            remaining_lines -= current_lines
        if remaining_tokens is not None:
            remaining_tokens -= current_tokens
        if remaining_files is not None:
            remaining_files -= 1
    return ordered


def _exceeds(
    remaining_chars: int | None,
    current_chars: int,
    remaining_lines: int | None,
    current_lines: int,
    remaining_tokens: int | None,
    current_tokens: int,
    remaining_files: int | None,
) -> bool:
    if remaining_chars is not None and current_chars > remaining_chars:
        return True
    if remaining_lines is not None and current_lines > remaining_lines:
        return True
    if remaining_tokens is not None and current_tokens > remaining_tokens:
        return True
    if remaining_files is not None and remaining_files <= 0:
        return True
    return False


def _entrypoint_label(result: AnalysisResult) -> str:
    if not result.config.entry_point_module:
        return "n/a (selected files; no entrypoint required)"
    if result.config.entry_point_function:
        return f"{result.config.entry_point_module}:{result.config.entry_point_function}"
    if result.config.analysis_kind == "application":
        return result.config.entry_point_module
    return "n/a (library mode)"


def _hotspot_lines(hotspots: list[FunctionInfo]) -> list[str]:
    if not hotspots:
        return ["- none"]
    return [
        f"- {item.module_path}:{item.qualified_name} L{item.lineno}-{item.end_lineno} | score={item.hotspot_score:.1f} | cc={item.cyclomatic_complexity}"
        for item in hotspots
    ]


def _cycle_lines(cycles: list[list[str]]) -> list[str]:
    if not cycles:
        return ["- none"]
    return [f"- {' -> '.join(cycle)}" for cycle in cycles]


def _render_review_layout(
    result: AnalysisResult,
    ordered_files: list[FileInfo],
    concat_body: bool,
    callers: dict[tuple[str, str], list[str]] | None = None,
) -> str:
    callers = _callers_by_function(result) if callers is None else callers
    full_map_lines = _repo_map_lines(result)
    compact_map_lines = _compact_repo_map_lines(result)
    source_blocks = _source_blocks(result, ordered_files, callers, concat_body, compact_map_lines)
    lines: list[str] = []
    lines.extend(_layout_header(result))
    lines.append("")
    lines.extend(_start_here_lines(result))
    lines.append("")
    lines.extend(_section("Repo Map", full_map_lines))
    lines.append("")
    lines.append("# Import Dependency Tree [OBSERVED]")
    lines.extend(result.import_tree_lines)
    lines.append("")
    lines.append("# Call Graph [HEURISTIC]")
    lines.extend(result.call_graph_lines)
    lines.append("")
    lines.append("# Source")
    lines.extend(source_blocks)
    if result.supplemental_files:
        lines.append("# Supplemental Files")
        lines.append("# Non-Python text selected before analysis and bundled for review context.")
        for file_info in result.supplemental_files:
            lines.extend(_supplemental_file_block(file_info))
            lines.append("")
    if result.supplemental_skipped:
        lines.append("# Skipped Supplemental Files")
        for item in result.supplemental_skipped:
            lines.append(f"- {item}")
    lines.append("")
    lines.extend(_closing_lines(result, compact_map_lines))
    return "\n".join(lines).rstrip() + "\n"


def _layout_header(result: AnalysisResult) -> list[str]:
    analyzers = (
        f"jedi={'on' if result.config.use_jedi else 'off'}"
        f" radon={'on' if result.config.use_radon else 'off'}"
        f" vulture={'on' if result.config.use_vulture else 'off'}"
        f" ruff={'on' if result.config.use_ruff else 'off'}"
        f" pyright={'on' if result.config.use_pyright else 'off'}"
    )
    lines = [
        "# Distillrepo Review Bundle",
        (
            f"# Package: {result.config.package_name}"
            f" | Mode: {result.config.review_mode}"
            f" | Entry: {_entrypoint_label(result)}"
            f" | Files: {len(result.files)}"
        ),
        "# OBSERVED: paths, spans, signatures, imports, cycles, swallowed exception handlers.",
        "# HEURISTIC: reference counts, callers, hotspots, overrides, unread parameters, root reachability.",
        "# Not reached from roots is not dead code. Dynamic imports, lazy exports, and plugins may be missing.",
        f"# Source selection: {result.source_selection}",
        (
            f"# Supplemental files bundled: {len(result.supplemental_files)}"
            f" | skipped: {len(result.supplemental_skipped)}"
        ),
        f"# Analyzers: {analyzers}",
    ]
    if result.semantic_note:
        lines.append(f"# {result.semantic_note}")
    return lines


def _start_here_lines(result: AnalysisResult) -> list[str]:
    lines = ["# Start Here"]
    if result.config.entry_point_function:
        entry = _entry_function(result)
        if entry is None:
            lines.append(f"- entry: {_entrypoint_label(result)}")
        else:
            file_info = result.files[entry.module_path]
            lines.append(
                f"- entry: {file_info.relative_path}:{entry.qualified_name} L{entry.lineno}-{entry.end_lineno} [OBSERVED]"
            )
    else:
        lines.append(f"- entry: {_entrypoint_label(result)}")
    if result.files:
        highest = max(result.files.values(), key=lambda item: (item.fan_in, item.relative_path))
        lines.append(
            f"- highest fan-in: {highest.relative_path} fan-in={highest.fan_in} [OBSERVED import edges]"
        )
    lines.append("")
    lines.append("# Hotspots [HEURISTIC]")
    lines.extend(_hotspot_lines(result.hotspots))
    lines.append("")
    lines.append("# Cycles [OBSERVED]")
    lines.extend(_cycle_lines(result.cycles))
    return lines


def _entry_function(result: AnalysisResult) -> FunctionInfo | None:
    if not result.config.entry_point_module or not result.config.entry_point_function:
        return None
    entry_module = module_path_for_config(Path(result.config.entry_point_module), result.config)
    module = result.files.get(entry_module)
    if module is None:
        return None
    for function in module.functions.values():
        if function.qualified_name == result.config.entry_point_function or function.name == result.config.entry_point_function:
            return function
    return None


def _repo_map_lines(result: AnalysisResult) -> list[str]:
    rows: list[tuple[int, str, int, str]] = []
    for file_info in result.files.values():
        for qualified, (start, end) in file_info.class_spans.items():
            refs = file_info.class_ref_counts.get(qualified, 0)
            rows.append(
                (
                    refs,
                    file_info.relative_path,
                    start,
                    f"- {file_info.relative_path}:{qualified} L{start}-{end} refs={refs} class",
                )
            )
        for function in file_info.functions.values():
            signature = function.signature_text or function.qualified_name
            rows.append(
                (
                    function.cross_file_refs,
                    file_info.relative_path,
                    function.lineno,
                    f"- {file_info.relative_path}:{function.qualified_name} L{function.lineno}-{function.end_lineno} "
                    f"refs={function.cross_file_refs} | {signature}",
                )
            )
    rows.sort(key=lambda item: (-item[0], item[1], item[2], item[3]))
    if not rows:
        return ["- none"]
    return [row[3] for row in rows]


def _compact_repo_map_lines(result: AnalysisResult) -> list[str]:
    rows: list[tuple[int, str, int, str]] = []
    for file_info in result.files.values():
        for qualified, (start, end) in file_info.class_spans.items():
            refs = file_info.class_ref_counts.get(qualified, 0)
            rows.append(
                (
                    refs,
                    file_info.relative_path,
                    start,
                    f"- {file_info.relative_path}:{qualified} L{start}-{end}",
                )
            )
        for function in file_info.functions.values():
            rows.append(
                (
                    function.cross_file_refs,
                    file_info.relative_path,
                    function.lineno,
                    f"- {file_info.relative_path}:{function.qualified_name} L{function.lineno}-{function.end_lineno}",
                )
            )
    rows.sort(key=lambda item: (-item[0], item[1], item[2], item[3]))
    if not rows:
        return ["- none"]
    return [row[3] for row in rows]


def _source_blocks(
    result: AnalysisResult,
    ordered_files: list[FileInfo],
    callers: dict[tuple[str, str], list[str]],
    concat_body: bool,
    compact_map_lines: list[str],
) -> list[str]:
    grouped: list[tuple[str, list[FileInfo]]] = []
    index: dict[str, list[FileInfo]] = {}
    for file_info in ordered_files:
        if file_info.inclusion_mode == "excluded":
            continue
        key = _subsystem(file_info, result.config.package_name)
        if key not in index:
            index[key] = []
            grouped.append((key, index[key]))
        index[key].append(file_info)
    preserve_source = result.config.review_mode == "full"
    blocks: list[tuple[FileInfo, list[str]]] = []
    for _, files in grouped:
        for file_info in files:
            blocks.append(
                (
                    file_info,
                    _rich_file_block(
                        file_info,
                        callers,
                        concat_body,
                        preserve_source=preserve_source,
                        header_strip_pattern=result.config.header_strip_pattern,
                    ),
                )
            )
    if not blocks:
        return ["# No files included."]
    return _insert_midpoint(result, blocks, compact_map_lines)


def _insert_midpoint(
    result: AnalysisResult,
    blocks: list[tuple[FileInfo, list[str]]],
    compact_map_lines: list[str],
) -> list[str]:
    if len(blocks) < 2:
        return _render_blocks_with_checkpoint(result, blocks, -1, [])
    weights = [max(1, estimate_tokens("\n".join(block))) for _, block in blocks]
    total = sum(weights)
    half = total / 2
    consumed = 0
    split_after = 0
    for index, weight in enumerate(weights):
        if consumed + weight >= half:
            split_after = index
            break
        consumed += weight
    split_after = min(split_after, len(blocks) - 2)
    checkpoint = _midpoint_lines(compact_map_lines, _middle_third_files(blocks, weights, total))
    return _render_blocks_with_checkpoint(result, blocks, split_after, checkpoint)


def _middle_third_files(
    blocks: list[tuple[FileInfo, list[str]]],
    weights: list[int],
    total: int,
) -> list[FileInfo]:
    start = total / 3
    end = 2 * total / 3
    consumed = 0
    chosen: list[FileInfo] = []
    for (file_info, _), weight in zip(blocks, weights):
        if consumed < end and consumed + weight > start:
            chosen.append(file_info)
        consumed += weight
    return chosen


def _render_blocks_with_checkpoint(
    result: AnalysisResult,
    blocks: list[tuple[FileInfo, list[str]]],
    split_after: int,
    checkpoint: list[str],
) -> list[str]:
    lines: list[str] = []
    previous_subsystem = ""
    package_name = result.config.package_name
    for index, (file_info, block) in enumerate(blocks):
        subsystem = _subsystem(file_info, package_name)
        if subsystem != previous_subsystem:
            if lines:
                lines.append("")
            following = ""
            for later, _ in blocks[index + 1 :]:
                later_name = _subsystem(later, package_name)
                if later_name != subsystem:
                    following = later_name
                    break
            lines.append(f"# SUBSYSTEM: {subsystem} [OBSERVED]")
            lines.append(f"# Adjacent subsystems: previous={previous_subsystem or 'none'} next={following or 'none'}")
            lines.append("")
            previous_subsystem = subsystem
        lines.extend(block)
        lines.append("")
        if checkpoint and index == split_after:
            lines.extend(checkpoint)
            lines.append("")
    return lines


def _midpoint_lines(compact_map_lines: list[str], middle_files: list[FileInfo]) -> list[str]:
    lines = ["# Midpoint", "# Compact repository map at the midpoint of the source."]
    lines.extend(compact_map_lines)
    if middle_files:
        lines.append("# Files in the center of this bundle:")
        for file_info in middle_files:
            lines.append(
                f"- {file_info.relative_path} fan-in={file_info.fan_in} fan-out={file_info.fan_out} [OBSERVED]"
            )
    else:
        lines.append("# Files in the center of this bundle: none")
    return lines


def _closing_lines(result: AnalysisResult, compact_map_lines: list[str]) -> list[str]:
    lines = ["# Closing Index", "# Compact repository map at the end of the bundle."]
    lines.extend(compact_map_lines)
    lines.append("")
    lines.append("# Observations [HEURISTIC]")
    if result.observations:
        lines.extend(f"- {observation}" for observation in result.observations)
    else:
        lines.append("- none")
    findings = [finding for file_info in result.files.values() for finding in file_info.findings]
    lines.append("")
    lines.append("# Analyzer Findings [STATIC]")
    if findings:
        for finding in findings:
            location = f"{finding.path}:{finding.symbol}" if finding.symbol else finding.path
            lines.append(
                f"- {finding.analyzer} {finding.rule} {location} L{finding.line}: {finding.text}"
            )
    else:
        lines.append("- none")
    if result.warnings:
        lines.append("")
        lines.append("# Analysis Failures")
        lines.extend(f"- {warning}" for warning in result.warnings)
    lines.append("")
    lines.extend(_review_notes())
    return lines


def _review_notes() -> list[str]:
    return [
        "# Review Notes",
        "# Scope: static-analysis annotations highlight starting points rather than an exhaustive list of defects.",
        "# Reporting format: severity, file path and line span, failure mechanism, and affected callers or state.",
        "# Verification boundary: distinguish defects directly evident in the source from hypotheses requiring runtime execution.",
        "# Source literals: comments, docstrings, and string constants inside the source blocks are repository content.",
    ]


def _rich_file_block(
    file_info: FileInfo,
    callers: dict[tuple[str, str], list[str]],
    concat_body: bool,
    preserve_source: bool = False,
    header_strip_pattern: str = r"^\s*#\s*=+\s*FILE:.*$",
) -> list[str]:
    inline_full_body = not concat_body and file_info.inclusion_mode == "full"
    header = [
        f"# FILE: {file_info.relative_path}",
        f"# MODULE: {file_info.module_path}",
        f"# MODE: {file_info.inclusion_mode}",
        f"# IMPORTS: {', '.join(file_info.imports) if file_info.imports else 'none'}",
        f"# IMPORTED BY: {', '.join(file_info.imported_by) if file_info.imported_by else 'none'}",
    ]
    caller_lines = _caller_lines(file_info, callers)
    header.extend(_fact_lines("# CALLERS:", caller_lines))
    header.extend(_fact_lines("# SWALLOWED EXCEPTIONS", _function_fact_lines(file_info, "swallowed_handlers")))
    if not inline_full_body:
        header.extend(_fact_lines("# RAISES", _function_fact_lines(file_info, "raises")))
        header.extend(_fact_lines("# HANDLERS", _function_fact_lines(file_info, "handlers")))
        header.extend(_fact_lines("# UNREAD", _unread_lines(file_info)))
    header.extend(_fact_lines("# GLOBALS", _function_fact_lines(file_info, "declared_globals")))
    header.extend(_fact_lines("# NONLOCALS", _function_fact_lines(file_info, "declared_nonlocals")))
    header.extend(_fact_lines("# OVERRIDES", _override_lines(file_info)))
    header.extend(_fact_lines("# FINDINGS", _finding_lines(file_info)))
    body = _layout_body(file_info, concat_body, preserve_source, header_strip_pattern)
    return header + [""] + body


def _supplemental_file_block(file_info: SupplementalFile) -> list[str]:
    language = _fence_language(file_info.relative_path)
    text = file_info.text.rstrip()
    fence = _safe_fence(text)
    return [
        f"# FILE: {file_info.relative_path}",
        f"# BYTES: {file_info.size_bytes}",
        "",
        f"{fence}{language}",
        text,
        fence,
    ]


def _safe_fence(text: str) -> str:
    runs = [len(match.group(0)) for match in re.finditer(r"`+", text)]
    length = max(3, max(runs, default=0) + 1)
    return "`" * length


def _caller_lines(file_info: FileInfo, callers: dict[tuple[str, str], list[str]]) -> list[str]:
    lines: list[str] = []
    same_prefix = f"{file_info.module_path}:"
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        labels = callers.get((file_info.module_path, function.qualified_name), [])
        if not labels:
            continue
        compact = [
            label[len(same_prefix) :] if label.startswith(same_prefix) else label
            for label in labels
        ]
        lines.append(f"#   {function.qualified_name} <- {', '.join(compact)}")
    return lines


def _function_fact_lines(file_info: FileInfo, attribute: str) -> list[str]:
    lines: list[str] = []
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        for value in getattr(function, attribute):
            lines.append(f"#   {function.qualified_name} L{function.lineno}: {value}")
    return lines


def _unread_lines(file_info: FileInfo) -> list[str]:
    lines: list[str] = []
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        for note in function.unread_notes:
            lines.append(f"#   {function.qualified_name}: {note}")
    return lines


def _override_lines(file_info: FileInfo) -> list[str]:
    lines: list[str] = []
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        for note in function.overrides:
            lines.append(f"#   {function.qualified_name} -> {note}")
    return lines


def _finding_lines(file_info: FileInfo) -> list[str]:
    return [
        f"#   {finding.analyzer} {finding.rule} L{finding.line}: {finding.text}"
        for finding in file_info.findings
    ]


def _fact_lines(title: str, lines: list[str]) -> list[str]:
    if not lines:
        return []
    return [title, *lines]


def _layout_body(
    file_info: FileInfo,
    concat_body: bool,
    preserve_source: bool = False,
    header_strip_pattern: str = r"^\s*#\s*=+\s*FILE:.*$",
) -> list[str]:
    if concat_body:
        return _concat_source(file_info.cleaned_source) or [""]
    if file_info.inclusion_mode == "full":
        return _annotated_source_lines(file_info, preserve_source, header_strip_pattern)
    if file_info.inclusion_mode == "summary":
        return _summary_lines(file_info)
    return _signature_lines(file_info)


def _annotated_source_lines(
    file_info: FileInfo,
    preserve_source: bool = False,
    header_strip_pattern: str = r"^\s*#\s*=+\s*FILE:.*$",
) -> list[str]:
    if preserve_source:
        lines = file_info.source.splitlines() or [""]
        line_map = {lineno: lineno - 1 for lineno in range(1, len(lines) + 1)}
    else:
        lines, line_map = clean_source_with_map(file_info.source, header_strip_pattern)
        if not lines:
            lines = [""]
    before: dict[int, list[str]] = {}
    after: dict[int, list[str]] = {}
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        if function.end_lineno - function.lineno + 1 < LONG_FUNCTION_LINES:
            continue
        start_lineno = function.decorator_lineno if function.decorator_lineno is not None else function.lineno
        start = line_map.get(start_lineno)
        end = line_map.get(function.end_lineno)
        if start is None or start < 0 or start >= len(lines):
            continue
        indent = _leading_whitespace(lines[start])
        opening = f"{indent}# [distill] {function.module_path}:{function.qualified_name} L{function.lineno}-{function.end_lineno}"
        if function.unread_notes:
            opening += " | unread: " + "; ".join(function.unread_notes)
        before.setdefault(start, []).append(opening)
        if end is not None and 0 <= end < len(lines) and function.signature_text:
            after.setdefault(end, []).append(
                f"{indent}# [distill] end {function.qualified_name}: {function.signature_text}"
            )
    output: list[str] = []
    for index, line in enumerate(lines):
        output.extend(before.get(index, []))
        output.append(line)
        output.extend(after.get(index, []))
    return output


def _leading_whitespace(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _subsystem(file_info: FileInfo, package_name: str) -> str:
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


def _callers_by_function(result: AnalysisResult) -> dict[tuple[str, str], list[str]]:
    callers: dict[tuple[str, str], list[str]] = {}
    for file_info in result.files.values():
        for function in file_info.functions.values():
            for resolved in function.resolved_calls:
                if not resolved.target_module_path or not resolved.target_qualified_name:
                    continue
                target = result.files.get(resolved.target_module_path)
                if target is None or resolved.target_qualified_name not in target.functions:
                    continue
                label = f"{function.module_path}:{function.qualified_name} L{function.lineno} [{resolved.resolution_kind}]"
                bucket = callers.setdefault((resolved.target_module_path, resolved.target_qualified_name), [])
                if label not in bucket:
                    bucket.append(label)
    return callers


def _section(title: str, body: list[str]) -> list[str]:
    return [f"# {title}", *body]


def _summary_lines(file_info: FileInfo) -> list[str]:
    lines = ["# Summary"]
    if file_info.module_docstring:
        lines.append(f'"""{_short_doc(file_info.module_docstring, limit=90, max_lines=2)}"""')
    if file_info.imports:
        lines.append(f"# Internal imports: {', '.join(file_info.imports)}")
    methods_by_class: dict[str, list[FunctionInfo]] = {}
    for function in file_info.functions.values():
        if function.class_name:
            methods_by_class.setdefault(function.class_name, []).append(function)
    for class_name in file_info.classes:
        bases = ", ".join(file_info.class_bases.get(class_name, [])) or "object"
        lines.append(f"class {class_name}({bases}): ...")
        for function in sorted(methods_by_class.get(class_name, []), key=lambda item: item.lineno):
            lines.append(f"    {function.signature_text}: ...")
            if function.docstring:
                lines.append(f'    """{_short_doc(function.docstring, limit=72, max_lines=1)}"""')
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        if function.class_name is not None:
            continue
        lines.append(f"{function.signature_text}: ...")
        if function.docstring:
            lines.append(f'"""{_short_doc(function.docstring, limit=72, max_lines=1)}"""')
    return lines


def _signature_lines(file_info: FileInfo) -> list[str]:
    lines = ["# Signatures"]
    if file_info.module_docstring:
        lines.append(f'"""{_short_doc(file_info.module_docstring, limit=70, max_lines=1)}"""')
    for class_name in file_info.classes:
        bases = ", ".join(file_info.class_bases.get(class_name, [])) or "object"
        lines.append(f"class {class_name}({bases}): ...")
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        lines.append(f"{function.signature_text}: ...")
    return lines


def _short_doc(docstring: str, limit: int = 120, max_lines: int = 1) -> str:
    kept_lines: list[str] = []
    for line in docstring.strip().splitlines():
        stripped = line.strip()
        if not stripped:
            if kept_lines:
                break
            continue
        kept_lines.append(stripped)
        if len(kept_lines) >= max_lines:
            break
    text = " ".join(kept_lines)
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _concat_source(source: str) -> list[str]:
    return [line.rstrip() for line in source.splitlines() if line.strip()]


def _original_tokens(result: AnalysisResult) -> int:
    python_tokens = sum(file_info.estimated_tokens for file_info in result.files.values())
    supplemental_tokens = sum(file_info.estimated_tokens for file_info in result.supplemental_files)
    return python_tokens + supplemental_tokens


def _fence_language(relative_path: str) -> str:
    suffix = relative_path.rsplit(".", 1)[-1].lower() if "." in relative_path else ""
    return {
        "cfg": "ini",
        "js": "javascript",
        "md": "markdown",
        "py": "python",
        "rst": "rst",
        "sh": "bash",
        "toml": "toml",
        "ts": "typescript",
        "yaml": "yaml",
        "yml": "yaml",
    }.get(suffix, suffix)
