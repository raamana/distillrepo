from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict


@dataclass(slots=True)
class CallSite:
    raw_name: str
    lineno: int
    col_offset: int
    target_lineno: int | None = None
    target_col_offset: int | None = None
    num_pos_args: int = 0
    has_starargs: bool = False
    keyword_names: tuple[str, ...] = ()
    has_kwargs: bool = False


@dataclass(slots=True)
class ParamSpec:
    min_pos: int
    max_pos: int | None
    pos_names: tuple[str, ...]
    kwonly_names: frozenset[str]
    required_kwonly: frozenset[str]
    has_kwarg: bool
    is_method: bool = False
    is_staticmethod: bool = False
    is_classmethod: bool = False
    is_property: bool = False


@dataclass(slots=True)
class ResolvedCall:
    source_raw_name: str
    target_module_path: str | None
    target_qualified_name: str | None
    resolution_kind: str
    confidence: float


@dataclass(slots=True)
class FunctionInfo:
    name: str
    qualified_name: str
    file_path: Path
    module_path: str
    lineno: int
    end_lineno: int
    is_method: bool
    class_name: str | None
    docstring: str | None
    decorator_lineno: int | None = None
    decorators: list[str] = field(default_factory=list)
    is_async: bool = False
    raw_calls: list[str] = field(default_factory=list)
    call_sites: list[CallSite] = field(default_factory=list)
    resolved_calls: list[ResolvedCall] = field(default_factory=list)
    cyclomatic_complexity: int = 1
    hotspot_score: float = 0.0
    signature_text: str | None = None
    param_spec: ParamSpec | None = None
    raises: list[str] = field(default_factory=list)
    handlers: list[str] = field(default_factory=list)
    swallowed_handlers: list[str] = field(default_factory=list)
    pre_flags: list[str] = field(default_factory=list)
    declared_globals: list[str] = field(default_factory=list)
    declared_nonlocals: list[str] = field(default_factory=list)
    unread_notes: list[str] = field(default_factory=list)
    overrides: list[str] = field(default_factory=list)
    cross_file_refs: int = 0


@dataclass(slots=True)
class Finding:
    path: str
    line: int
    symbol: str
    analyzer: str
    rule: str
    text: str
    evidence: str


@dataclass(slots=True)
class UnusedCandidate:
    name: str
    typ: str
    path: str
    first_lineno: int
    last_lineno: int | None
    size: int | None
    confidence: int | None
    message: str | None
    module_path: str | None = None
    qualified_name: str | None = None
    symbol_id: str | None = None


@dataclass(slots=True)
class FileInfo:
    path: Path
    relative_path: str
    module_path: str
    source: str
    lines: int
    sloc: int
    module_docstring: str | None
    classes: list[str] = field(default_factory=list)
    functions: dict[str, FunctionInfo] = field(default_factory=dict)
    imports: list[str] = field(default_factory=list)
    imported_by: list[str] = field(default_factory=list)
    import_bindings: dict[str, str] = field(default_factory=dict)
    external_imports: list[str] = field(default_factory=list)
    class_bases: dict[str, list[str]] = field(default_factory=dict)
    class_fields: dict[str, list[str]] = field(default_factory=dict)
    max_complexity: int = 0
    max_complexity_func: str = ""
    maintainability_index: float = 100.0
    fan_in: int = 0
    fan_out: int = 0
    depth_from_entry: int = -1
    reached_by_roots: list[str] = field(default_factory=list)
    importance_score: float = 0.0
    inclusion_mode: str = "full"
    estimated_tokens: int = 0
    rendered_tokens: int | None = None
    parse_error: str | None = None
    referenced_names: set[str] = field(default_factory=set)
    class_spans: dict[str, tuple[int, int]] = field(default_factory=dict)
    class_ref_counts: dict[str, int] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    boundaries: list[tuple[str, int, str]] = field(default_factory=list)
    is_package: bool = False


@dataclass(slots=True)
class SupplementalFile:
    path: Path
    relative_path: str
    text: str
    size_bytes: int
    estimated_tokens: int


@dataclass(slots=True)
class Config:
    package_root: Path
    package_name: str
    entry_point_module: str
    entry_point_function: str | None
    module_root: Path | None = None
    output_path: Path | None = None
    review_mode: str = "full"
    call_graph_depth: int = 4
    complexity_hotspot_threshold: int = 10
    use_jedi: bool = True
    use_radon: bool = True
    use_vulture: bool = True
    exclude_dirs: set[str] = field(
        default_factory=lambda: {
            "__pycache__",
            ".git",
            ".venv",
            "venv",
            "build",
            "dist",
            ".distillrepo",
            ".mypy_cache",
            ".pytest_cache",
        }
    )
    exclude_globs: list[str] = field(default_factory=list)
    exclude_regexes: list[str] = field(default_factory=list)
    include_tests: bool = False
    include_git_tracked: bool = False
    include_paths: list[Path] = field(default_factory=list)
    exclude_paths: list[Path] = field(default_factory=list)
    max_tokens: int | None = None
    max_chars: int | None = None
    max_lines: int | None = None
    max_files: int | None = None
    include_unreachable: bool = True
    output_format: str = "py"
    analysis_kind: str = "application"
    use_ruff: bool = True
    use_pyright: bool = True
    compact: bool = True


@dataclass(slots=True)
class AnalysisResult:
    config: Config
    files: dict[str, FileInfo]
    import_graph: dict[str, list[str]]
    call_graph_lines: list[str]
    import_tree_lines: list[str]
    cycles: list[list[str]]
    ordered_modules: list[str]
    root_modules: list[str]
    root_kinds: dict[str, str]
    root_reachability: dict[str, int]
    hotspots: list[FunctionInfo]
    observations: list[str]
    total_lines: int
    total_sloc: int
    reachable_count: int
    unreachable_count: int
    warnings: list[str] = field(default_factory=list)
    original_tokens: int = 0
    bundle_tokens: int = 0
    unused_candidates: list[UnusedCandidate] = field(default_factory=list)
    semantic_note: str = ""
    source_selection: str = "python discovery"
    supplemental_files: list[SupplementalFile] = field(default_factory=list)
    supplemental_skipped: list[str] = field(default_factory=list)
    subsystem_dep_lines: list[str] = field(default_factory=list)
    source_to_sink_lines: list[str] = field(default_factory=list)
    section_tokens: dict[str, int] = field(default_factory=dict)


class WriteOutputs(TypedDict):
    result: AnalysisResult
    bundle_path: Path
