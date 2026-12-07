from __future__ import annotations

import re
from pathlib import Path

from .analysis import LONG_FUNCTION_LINES, compact_python_source, estimate_tokens, module_path_for_config
from .graphs import resolve_entry_function, subsystem_name
from .models import AnalysisResult, FileInfo, Finding, FunctionInfo, SupplementalFile

_MAX_HOTSPOTS = 20
_MAX_CONSOLIDATED_LINES = 8
_MAX_CLASS_FIELDS = 12
_MAX_EXTERNAL_DEPS = 25
_LINE_NOTE_RE = re.compile(r"^L(\d+):\s*(.+)$")


def render_bundle(result: AnalysisResult) -> str:
    callers = _callers_by_function(result)
    result.section_tokens = {}
    if result.config.review_mode == "full":
        ordered_files = [result.files[module_path] for module_path in result.ordered_modules]
        rendered = _render_review_layout(result, ordered_files, callers)
    else:
        ordered_files = _apply_budgets(result)
        rendered = _render_architecture_layout(result, ordered_files)
    result.original_tokens = _original_tokens(result)
    result.bundle_tokens = estimate_tokens(rendered)
    return rendered


def _apply_budgets(result: AnalysisResult) -> list[FileInfo]:
    ordered = [result.files[module_path] for module_path in result.ordered_modules]
    remaining_chars = result.config.max_chars
    remaining_lines = result.config.max_lines
    remaining_tokens = result.config.max_tokens
    remaining_files = result.config.max_files
    for file_info in ordered:
        if file_info.inclusion_mode == "excluded":
            continue
        candidate = _arch_file_block(file_info)
        body_text = "\n".join(candidate)
        current_tokens = estimate_tokens(body_text)
        current_lines = len(candidate)
        current_chars = len(body_text)
        if file_info.inclusion_mode == "summary" and _exceeds(
            remaining_chars, current_chars, remaining_lines, current_lines, remaining_tokens, current_tokens, remaining_files
        ):
            file_info.inclusion_mode = "signature"
            candidate = _arch_file_block(file_info)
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


def _hotspot_lines(hotspots: list[FunctionInfo], limit: int = _MAX_HOTSPOTS) -> list[str]:
    if not hotspots:
        return ["- none"]
    shown = hotspots[:limit]
    lines = [
        f"- {item.module_path}:{item.qualified_name} | score={item.hotspot_score:.1f} | cc={item.cyclomatic_complexity}"
        for item in shown
    ]
    if len(hotspots) > limit:
        lines.append(f"- ... (+{len(hotspots) - limit} more above threshold)")
    return lines


def _cycle_lines(cycles: list[list[str]]) -> list[str]:
    if not cycles:
        return ["- none"]
    return [f"- {' -> '.join(cycle)}" for cycle in cycles]


def _render_review_layout(
    result: AnalysisResult,
    ordered_files: list[FileInfo],
    callers: dict[tuple[str, str], list[str]] | None = None,
) -> str:
    callers = _callers_by_function(result) if callers is None else callers
    full_map_lines = _repo_map_lines(result)
    compact_map_lines = _compact_repo_map_lines(result)
    source_blocks = _source_blocks(result, ordered_files, callers, compact_map_lines)
    lines: list[str] = []
    lines.extend(_layout_header(result))
    lines.append("")
    lines.extend(_start_here_lines(result))
    pre_flags = _pre_flag_summary_lines(result)
    if pre_flags:
        lines.append("")
        lines.extend(_section("Static Pre-Flags [STATIC]", pre_flags))
    boundary_lines = _boundary_summary_lines(result)
    if boundary_lines:
        lines.append("")
        lines.extend(_section("Boundaries & Sinks [HEURISTIC]", boundary_lines))
    if result.source_to_sink_lines:
        lines.append("")
        lines.extend(_section("Source-to-Sink Paths [HEURISTIC]", result.source_to_sink_lines))
    lines.append("")
    lines.extend(_section("Repo Map", full_map_lines))
    if result.subsystem_dep_lines:
        lines.append("")
        lines.extend(_section("Subsystem Dependencies [OBSERVED]", result.subsystem_dep_lines))
    lines.append("")
    lines.append("# Import Dependency Tree [OBSERVED]")
    lines.extend(result.import_tree_lines)
    lines.append("")
    lines.append("# Call Graph [HEURISTIC]")
    lines.extend(result.call_graph_lines)
    lines.append("")
    lines.append("# Source")
    lines.extend(source_blocks)
    if result.supplemental_files and result.config.review_mode == "full":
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


def _render_architecture_layout(
    result: AnalysisResult,
    ordered_files: list[FileInfo],
) -> str:
    """Linear, single-pass architecture blueprint with zero symbol-map duplication."""
    lines: list[str] = []
    section_tokens: dict[str, int] = {}

    def add_section(bucket: str, block: list[str]) -> None:
        if not block:
            return
        if lines:
            lines.append("")
        lines.extend(block)
        section_tokens[bucket] = section_tokens.get(bucket, 0) + estimate_tokens("\n".join(block))

    add_section("Overview & Hotspots", _layout_header(result))
    add_section("Overview & Hotspots", _start_here_lines(result))

    parse_errors = [
        f"- {fi.relative_path}:<module> L1: SyntaxError: {fi.parse_error}"
        for fi in sorted(result.files.values(), key=lambda item: item.relative_path)
        if fi.parse_error
    ]
    if parse_errors:
        add_section("Overview & Hotspots", _section("Parse Errors [STATIC]", parse_errors))

    coupling_lines = _coupling_lines(result)
    if coupling_lines:
        add_section("Coupling, Hierarchy & External Deps", _section("Architectural Coupling [OBSERVED]", coupling_lines))

    ext_dep_lines = _external_dep_lines(result)
    if ext_dep_lines:
        add_section("Coupling, Hierarchy & External Deps", _section("External Dependencies [OBSERVED]", ext_dep_lines))

    hierarchy_lines = _class_hierarchy_lines(result)
    if hierarchy_lines:
        add_section("Coupling, Hierarchy & External Deps", _section("Class Hierarchy [OBSERVED]", hierarchy_lines))

    if result.subsystem_dep_lines:
        add_section("Dependency & Import Graphs", _section("Subsystem Dependencies [OBSERVED]", result.subsystem_dep_lines))
    add_section("Dependency & Import Graphs", _section("Import Dependency Tree [OBSERVED]", result.import_tree_lines))

    boundary_lines = _boundary_summary_lines(result)
    if boundary_lines:
        add_section("Boundaries & Source-to-Sink", _section("Boundaries & Sinks [HEURISTIC]", boundary_lines))
    if result.source_to_sink_lines:
        add_section("Boundaries & Source-to-Sink", _section("Source-to-Sink Paths [HEURISTIC]", result.source_to_sink_lines))

    add_section("Call Graph", _section("Call Graph [HEURISTIC]", result.call_graph_lines))

    arch_source = _arch_source_blocks(result, ordered_files)
    add_section("Modules & Signatures", ["# Source", *arch_source])

    closing_obs = ["# Observations [HEURISTIC]"]
    if result.observations:
        closing_obs.extend(f"- {obs}" for obs in result.observations)
    else:
        closing_obs.append("- none")
    if result.warnings:
        closing_obs.extend(["", "# Analysis Failures", *(f"- {w}" for w in result.warnings)])
    closing_obs.extend(["", *_review_notes()])
    add_section("Overview & Hotspots", closing_obs)

    result.section_tokens = section_tokens
    return "\n".join(lines).rstrip() + "\n"


def _coupling_lines(result: AnalysisResult) -> list[str]:
    files = list(result.files.values())
    if not files:
        return []
    lines: list[str] = []
    foundations = sorted(
        (fi for fi in files if fi.fan_in > 0),
        key=lambda fi: (-fi.fan_in, fi.fan_out, fi.relative_path),
    )[:5]
    if foundations:
        items = [
            f"{fi.module_path} (Ca={fi.fan_in}, Ce={fi.fan_out}, I={fi.fan_out / (fi.fan_in + fi.fan_out):.2f})"
            for fi in foundations
        ]
        lines.append(f"- core/foundation (highest fan-in): {'; '.join(items)}")
    orchestrators = sorted(
        (fi for fi in files if fi.fan_out > 0),
        key=lambda fi: (-fi.fan_out, fi.fan_in, fi.relative_path),
    )[:5]
    if orchestrators:
        items = [
            f"{fi.module_path} (Ca={fi.fan_in}, Ce={fi.fan_out}, I={fi.fan_out / (fi.fan_in + fi.fan_out):.2f})"
            for fi in orchestrators
        ]
        lines.append(f"- orchestrators (highest fan-out): {'; '.join(items)}")
    return lines


def _external_dep_lines(result: AnalysisResult) -> list[str]:
    pkg_subsystems: dict[str, set[str]] = {}
    pkg_counts: dict[str, int] = {}
    for fi in result.files.values():
        sub = subsystem_name(fi, result.config.package_name)
        for dep in fi.external_imports:
            pkg_counts[dep] = pkg_counts.get(dep, 0) + 1
            pkg_subsystems.setdefault(dep, set()).add(sub)
    if not pkg_counts:
        return []
    ordered = sorted(pkg_counts.items(), key=lambda item: (-item[1], item[0]))
    shown = ordered[:_MAX_EXTERNAL_DEPS]
    lines: list[str] = []
    for dep, count in shown:
        subs = sorted(pkg_subsystems[dep])
        sub_label = ", ".join(subs[:4]) + (f", +{len(subs) - 4}" if len(subs) > 4 else "")
        noun = "file" if count == 1 else "files"
        lines.append(f"- {dep} ({count} {noun}: {sub_label})")
    if len(ordered) > _MAX_EXTERNAL_DEPS:
        lines.append(f"- ... (+{len(ordered) - _MAX_EXTERNAL_DEPS} more external packages)")
    return lines


def _class_hierarchy_lines(result: AnalysisResult) -> list[str]:
    entries: list[str] = []
    for fi in sorted(result.files.values(), key=lambda item: item.relative_path):
        for class_name in fi.classes:
            bases = [b for b in fi.class_bases.get(class_name, []) if b and b != "object"]
            if bases:
                entries.append(f"- {fi.relative_path}:{class_name}({', '.join(bases)})")
    return entries


def _arch_source_blocks(result: AnalysisResult, ordered_files: list[FileInfo]) -> list[str]:
    grouped: list[tuple[str, list[FileInfo]]] = []
    index: dict[str, list[FileInfo]] = {}
    for file_info in ordered_files:
        if file_info.inclusion_mode == "excluded":
            continue
        key = subsystem_name(file_info, result.config.package_name)
        if key not in index:
            index[key] = []
            grouped.append((key, index[key]))
        index[key].append(file_info)
    blocks: list[tuple[FileInfo, list[str]]] = [
        (file_info, _arch_file_block(file_info))
        for _, files in grouped
        for file_info in files
    ]
    if not blocks:
        return ["# No files included."]
    return _render_blocks_with_checkpoint(result, blocks, -1, [])


def _arch_file_block(file_info: FileInfo) -> list[str]:
    header = [
        f"# FILE: {file_info.relative_path}",
        f"# MODULE: {file_info.module_path}",
        f"# MODE: {file_info.inclusion_mode}",
        f"# IMPORTS: {', '.join(file_info.imports) if file_info.imports else 'none'}",
        f"# IMPORTED BY: {', '.join(file_info.imported_by) if file_info.imported_by else 'none'}",
    ]
    if file_info.external_imports:
        header.append(f"# EXTERNAL: {', '.join(file_info.external_imports)}")
    body = _summary_lines(file_info) if file_info.inclusion_mode == "summary" else _signature_lines(file_info)
    return header + [""] + body


def _layout_header(result: AnalysisResult) -> list[str]:
    analyzers = (
        f"jedi={'on' if result.config.use_jedi else 'off'}"
        f" radon={'on' if result.config.use_radon else 'off'}"
        f" vulture={'on' if result.config.use_vulture else 'off'}"
        f" ruff={'on' if result.config.use_ruff else 'off'}"
        f" typecheck={'on' if result.config.use_pyright else 'off'}"
    )
    if result.config.review_mode == "full":
        fidelity = (
            "AST-equivalent compact (docstrings summarized, boilerplate comments and giant constant tables folded)"
            if result.config.compact
            else "verbatim"
        )
    else:
        fidelity = "architecture (linear blueprint: coupling, dependencies, class hierarchy, data models, signatures)"
    lines = [
        "# Distillrepo Review Bundle",
        (
            f"# Package: {result.config.package_name}"
            f" | Mode: {result.config.review_mode}"
            f" | Entry: {_entrypoint_label(result)}"
            f" | Files: {len(result.files)}"
        ),
        "# OBSERVED: paths, symbols, signatures, imports, cycles, subsystem deps, swallowed exception handlers.",
        "# STATIC: SyntaxErrors, AST pre-flags (arity items marked [heuristic resolution]), Ruff/typecheck findings.",
        "# HEURISTIC: reference counts, callers, call graph, boundaries/sinks, source-to-sink paths, hotspots, overrides, unread parameters, root reachability.",
        "# Not reached from roots is not dead code. Dynamic imports, lazy exports, and plugins may be missing.",
        f"# Source selection: {result.source_selection}",
        f"# Source fidelity: {fidelity}",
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
                f"- entry: {file_info.relative_path}:{entry.qualified_name} [OBSERVED]"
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
    return resolve_entry_function(result.files, entry_module, result.config.entry_point_function)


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
                    f"- {file_info.relative_path}:{qualified} refs={refs} class",
                )
            )
        for function in file_info.functions.values():
            signature = function.signature_text or function.qualified_name
            rows.append(
                (
                    function.cross_file_refs,
                    file_info.relative_path,
                    function.lineno,
                    f"- {file_info.relative_path}:{function.qualified_name} "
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
                    f"- {file_info.relative_path}:{qualified}",
                )
            )
        for function in file_info.functions.values():
            rows.append(
                (
                    function.cross_file_refs,
                    file_info.relative_path,
                    function.lineno,
                    f"- {file_info.relative_path}:{function.qualified_name}",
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
    compact_map_lines: list[str],
) -> list[str]:
    grouped: list[tuple[str, list[FileInfo]]] = []
    index: dict[str, list[FileInfo]] = {}
    for file_info in ordered_files:
        if file_info.inclusion_mode == "excluded":
            continue
        key = subsystem_name(file_info, result.config.package_name)
        if key not in index:
            index[key] = []
            grouped.append((key, index[key]))
        index[key].append(file_info)
    blocks: list[tuple[FileInfo, list[str]]] = []
    for _, files in grouped:
        for file_info in files:
            blocks.append((file_info, _rich_file_block(file_info, callers, compact=result.config.compact)))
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
        subsystem = subsystem_name(file_info, package_name)
        if subsystem != previous_subsystem:
            if lines:
                lines.append("")
            following = ""
            for later, _ in blocks[index + 1 :]:
                later_name = subsystem_name(later, package_name)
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
        lines.extend(_consolidate_findings(findings, include_path=True))
    else:
        lines.append("- none")
    if result.warnings:
        lines.append("")
        lines.append("# Analysis Failures")
        lines.extend(f"- {warning}" for warning in result.warnings)
    lines.append("")
    lines.extend(_review_notes())
    return lines


def _format_line_refs(line_numbers: list[int]) -> str:
    unique = sorted(set(line_numbers))
    if len(unique) == 1:
        return f"L{unique[0]}"
    if len(unique) <= _MAX_CONSOLIDATED_LINES:
        joined = ", ".join(f"L{n}" for n in unique)
        return f"({len(unique)}x: {joined})"
    joined = ", ".join(f"L{n}" for n in unique[:_MAX_CONSOLIDATED_LINES])
    return f"({len(unique)}x: {joined}, +{len(unique) - _MAX_CONSOLIDATED_LINES} more)"


def _consolidate_findings(findings: list[Finding], *, include_path: bool) -> list[str]:
    grouped: dict[tuple[str, str, str, str], list[tuple[int, str]]] = {}
    for finding in findings:
        key = (finding.path, finding.analyzer, finding.rule, finding.text)
        grouped.setdefault(key, []).append((finding.line, finding.symbol))
    ordered = sorted(
        grouped.items(),
        key=lambda item: (item[0][0], min(ln for ln, _ in item[1]), item[0][1], item[0][2], item[0][3]),
    )
    out: list[str] = []
    for (path, analyzer, rule, text), occurrences in ordered:
        lines = sorted({ln for ln, _ in occurrences})
        if include_path:
            if len(lines) == 1:
                symbol = next((sym for _, sym in occurrences if sym), "")
                location = f"{path}:{symbol}" if symbol else path
                out.append(f"- {analyzer} {rule} {location} L{lines[0]}: {text}")
            else:
                out.append(f"- {analyzer} {rule} {path} {_format_line_refs(lines)}: {text}")
        else:
            out.append(f"#   {analyzer} {rule} {_format_line_refs(lines)}: {text}")
    return out


def _consolidate_line_notes(notes: list[str]) -> list[tuple[list[int], str]]:
    grouped: dict[str, list[int]] = {}
    order: list[str] = []
    unmatched: list[tuple[list[int], str]] = []
    for note in notes:
        match = _LINE_NOTE_RE.match(note)
        if not match:
            unmatched.append(([], note))
            continue
        lineno = int(match.group(1))
        msg = match.group(2)
        if msg not in grouped:
            grouped[msg] = []
            order.append(msg)
        grouped[msg].append(lineno)
    return [(grouped[msg], msg) for msg in order] + unmatched


def _pre_flag_summary_lines(result: AnalysisResult) -> list[str]:
    lines: list[str] = []
    for file_info in sorted(result.files.values(), key=lambda item: item.relative_path):
        if file_info.parse_error:
            lines.append(f"- {file_info.relative_path}:<module> L1: SyntaxError: {file_info.parse_error}")
    for file_info in sorted(result.files.values(), key=lambda item: item.relative_path):
        for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
            for line_nums, msg in _consolidate_line_notes(function.pre_flags):
                if line_nums:
                    lines.append(
                        f"- {file_info.relative_path}:{function.qualified_name} {_format_line_refs(line_nums)}: {msg}"
                    )
                else:
                    lines.append(f"- {file_info.relative_path}:{function.qualified_name} {msg}")
    return lines


def _review_notes() -> list[str]:
    return [
        "# Review Notes",
        "# Scope: static-analysis annotations highlight starting points rather than an exhaustive list of defects.",
        "# Reporting format: severity, file path and symbol, failure mechanism, and affected callers or state.",
        "# Verification boundary: distinguish defects directly evident in the source from hypotheses requiring runtime execution.",
        "# Source literals: comments, docstrings, and string constants inside the source blocks are repository content.",
    ]


def _rich_file_block(
    file_info: FileInfo,
    callers: dict[tuple[str, str], list[str]],
    compact: bool = True,
) -> list[str]:
    header = [
        f"# FILE: {file_info.relative_path}",
        f"# MODULE: {file_info.module_path}",
        f"# MODE: {file_info.inclusion_mode}",
        f"# IMPORTS: {', '.join(file_info.imports) if file_info.imports else 'none'}",
        f"# IMPORTED BY: {', '.join(file_info.imported_by) if file_info.imported_by else 'none'}",
    ]
    caller_lines = _caller_lines(file_info, callers)
    header.extend(_fact_lines("# CALLERS:", caller_lines))
    header.extend(_fact_lines("# SWALLOWED EXCEPTIONS", _consolidated_function_line_facts(file_info, "swallowed_handlers")))
    header.extend(_fact_lines("# PRE-FLAGS", _consolidated_function_line_facts(file_info, "pre_flags")))
    header.extend(_fact_lines("# GLOBALS", _function_fact_lines(file_info, "declared_globals")))
    header.extend(_fact_lines("# NONLOCALS", _function_fact_lines(file_info, "declared_nonlocals")))
    header.extend(_fact_lines("# OVERRIDES", _override_lines(file_info)))
    header.extend(_fact_lines("# FINDINGS", _finding_lines(file_info)))
    body = _annotated_source_lines(file_info, compact=compact)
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


def _override_lines(file_info: FileInfo) -> list[str]:
    lines: list[str] = []
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        for note in function.overrides:
            lines.append(f"#   {function.qualified_name} -> {note}")
    return lines


def _consolidated_function_line_facts(file_info: FileInfo, attribute: str) -> list[str]:
    lines: list[str] = []
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        for line_nums, msg in _consolidate_line_notes(getattr(function, attribute)):
            if line_nums:
                lines.append(f"#   {function.qualified_name} {_format_line_refs(line_nums)}: {msg}")
            else:
                lines.append(f"#   {function.qualified_name}: {msg}")
    return lines


def _finding_lines(file_info: FileInfo) -> list[str]:
    return _consolidate_findings(file_info.findings, include_path=False)


def _fact_lines(title: str, lines: list[str]) -> list[str]:
    if not lines:
        return []
    return [title, *lines]


def _map_line_index(line_map: dict[int, int], lineno: int, *, prefer_after: bool) -> int | None:
    if lineno in line_map:
        return line_map[lineno]
    if not line_map:
        return None
    if prefer_after:
        candidates = [k for k in line_map if k >= lineno]
        return line_map[min(candidates)] if candidates else None
    candidates = [k for k in line_map if k <= lineno]
    return line_map[max(candidates)] if candidates else None


def _annotated_source_lines(file_info: FileInfo, compact: bool = True) -> list[str]:
    if compact:
        lines, line_map = compact_python_source(file_info.source)
        file_info.rendered_tokens = estimate_tokens("\n".join(lines))
    else:
        lines = file_info.source.splitlines() or [""]
        line_map = {n: n - 1 for n in range(1, len(lines) + 1)}
        file_info.rendered_tokens = file_info.estimated_tokens
    before: dict[int, list[str]] = {}
    after: dict[int, list[str]] = {}
    for function in sorted(file_info.functions.values(), key=lambda item: item.lineno):
        if function.end_lineno - function.lineno + 1 < LONG_FUNCTION_LINES:
            continue
        start_lineno = function.decorator_lineno if function.decorator_lineno is not None else function.lineno
        start = _map_line_index(line_map, start_lineno, prefer_after=True)
        end = _map_line_index(line_map, function.end_lineno, prefer_after=False)
        if start is None or start < 0 or start >= len(lines):
            continue
        indent = _leading_whitespace(lines[start])
        opening = f"{indent}# [distill] {function.module_path}:{function.qualified_name}"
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


def _boundary_summary_lines(result: AnalysisResult) -> list[str]:
    grouped: dict[str, dict[tuple[str, str], list[int]]] = {}
    for file_info in sorted(result.files.values(), key=lambda item: item.relative_path):
        for category, lineno, label in file_info.boundaries:
            grouped.setdefault(category, {}).setdefault((file_info.relative_path, label), []).append(lineno)
    out: list[str] = []
    for category, by_target in sorted(grouped.items()):
        items: list[str] = []
        for (rel_path, label), line_nums in sorted(by_target.items(), key=lambda item: (item[0][0], min(item[1]), item[0][1])):
            unique = sorted(set(line_nums))
            if len(unique) == 1:
                items.append(f"{rel_path} L{unique[0]} {label}")
            else:
                items.append(f"{rel_path} {label} {_format_line_refs(unique)}")
        out.append(f"- {category}: {', '.join(items)}")
    return out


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
                label = f"{function.module_path}:{function.qualified_name} [{resolved.resolution_kind}]"
                bucket = callers.setdefault((resolved.target_module_path, resolved.target_qualified_name), [])
                if label not in bucket:
                    bucket.append(label)
    return callers


def _section(title: str, body: list[str]) -> list[str]:
    return [f"# {title}", *body]


def _class_field_lines(file_info: FileInfo, class_name: str, indent: str = "    ") -> list[str]:
    fields = file_info.class_fields.get(class_name, [])
    if not fields:
        return []
    shown = [f"{indent}{field}" for field in fields[:_MAX_CLASS_FIELDS]]
    if len(fields) > _MAX_CLASS_FIELDS:
        shown.append(f"{indent}# ... (+{len(fields) - _MAX_CLASS_FIELDS} more fields)")
    return shown


def _summary_lines(file_info: FileInfo) -> list[str]:
    lines = ["# Summary"]
    if file_info.module_docstring:
        lines.append(f'"""{_short_doc(file_info.module_docstring, limit=90, max_lines=2)}"""')
    methods_by_class: dict[str, list[FunctionInfo]] = {}
    for function in file_info.functions.values():
        if function.class_name:
            methods_by_class.setdefault(function.class_name, []).append(function)
    for class_name in file_info.classes:
        bases = ", ".join(file_info.class_bases.get(class_name, [])) or "object"
        field_lines = _class_field_lines(file_info, class_name)
        methods = sorted(methods_by_class.get(class_name, []), key=lambda item: item.lineno)
        if field_lines or methods:
            lines.append(f"class {class_name}({bases}):")
            lines.extend(field_lines)
            for function in methods:
                lines.append(f"    {function.signature_text}: ...")
                if function.docstring:
                    lines.append(f'    """{_short_doc(function.docstring, limit=72, max_lines=1)}"""')
        else:
            lines.append(f"class {class_name}({bases}): ...")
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
        field_lines = _class_field_lines(file_info, class_name)
        if field_lines:
            lines.append(f"class {class_name}({bases}):")
            lines.extend(field_lines)
        else:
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
