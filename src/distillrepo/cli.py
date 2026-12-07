"""CLI for distillrepo.

The CLI is intentionally explicit about trust boundaries:
- extracted facts such as symbols, signatures, paths, and static imports are
  higher confidence
- hotspots, root coverage, unused-code candidates, and compression choices are
  heuristic and should be treated as review guidance rather than truth
"""

from __future__ import annotations

import argparse
import ast
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any

try:
    import tomllib
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

from . import __version__
from .api import write_outputs
from .audit import audit_bundle
from .discovery import exclude_path_prefixes, looks_like_generated_bundle, looks_like_test
from .models import AnalysisResult, Config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="distillrepo",
        description=(
            "Distill a Python repository into a deterministic, static-analysis-enriched, "
            "disk-verified review bundle for long-context LLMs. "
            "When package_root is omitted, the current directory is used."
        ),
        epilog=(
            "Directly extracted facts (spans, imports, cycles, boundaries, pre-flags) are "
            "deterministic; hotspots, reachability, and unused candidates are heuristic guidance. "
            "Use --review-mode architecture for a structure-only map, or --exclude-paths / "
            "--include-path to scope large repositories."
        ),
    )
    parser.add_argument("package_root", nargs="?", type=Path, help="Path to the package root to analyze.")
    parser.add_argument(
        "--entry-point-module",
        help="Override the inferred entry module path relative to the package root or project root.",
    )
    parser.add_argument(
        "--entry-point-function",
        help="Override the inferred entry function or method name.",
    )
    parser.add_argument("--output", type=Path, help="Write the single-file LLM bundle to this path.")
    parser.add_argument("--stdout", action="store_true", help="Also print the generated LLM bundle to stdout.")
    parser.add_argument(
        "--review-mode",
        default="full",
        choices=["full", "architecture"],
        help=(
            "Bundle mode (default: full). "
            "full=AST-equivalent compacted source (pass --verbatim for raw source) plus static-analysis maps, pre-flags, boundaries, and lost-in-the-middle anchors; "
            "architecture=linear structural blueprint (coupling, external deps, class hierarchy, data models, graphs, boundaries, and signatures; zero function bodies or lint spam)."
        ),
    )
    parser.add_argument(
        "--verbatim",
        action="store_true",
        help="Keep Python source verbatim in full mode (disable default AST-preserving docstring, boilerplate comment, and giant constant-table compaction).",
    )
    parser.add_argument(
        "--call-graph-depth",
        type=int,
        default=4,
        help="Maximum call graph depth in architecture mode. Ignored in full mode.",
    )
    parser.add_argument(
        "--complexity-threshold",
        type=int,
        default=10,
        help="Threshold used by the hotspot heuristic; lower values surface more candidates.",
    )
    parser.add_argument("--max-tokens", type=int, help="Cap estimated tokens in architecture mode. Ignored in full mode.")
    parser.add_argument("--max-chars", type=int, help="Cap characters in architecture mode. Ignored in full mode.")
    parser.add_argument("--max-lines", type=int, help="Cap lines in architecture mode. Ignored in full mode.")
    parser.add_argument("--max-files", type=int, help="Cap included files in architecture mode. Ignored in full mode.")
    parser.add_argument("--exclude-dir", action="append", default=[], help="Directory name to exclude.")
    parser.add_argument("--exclude-glob", action="append", default=[], help="Glob pattern to exclude.")
    parser.add_argument("--exclude-regex", action="append", default=[], help="Regex pattern to exclude.")
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Include tests. Skipped by default across all discovery modes unless explicitly named in --include-path.",
    )
    parser.add_argument(
        "--git",
        action="store_true",
        help="Require Git-tracked files as the input set (default automatically when inside a Git repository with tracked files).",
    )
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Disable automatic Git-tracked discovery and analyze only Python package files.",
    )
    parser.add_argument(
        "--include-path",
        nargs="+",
        type=Path,
        default=[],
        metavar="PATH",
        help="Use files under one or more files/directories as the input set before static analysis.",
    )
    parser.add_argument(
        "--exclude-paths",
        nargs="+",
        type=Path,
        default=[],
        metavar="PATH",
        help="Skip these files or directories (and anything under them) across all discovery modes.",
    )
    parser.add_argument(
        "--no-jedi",
        action="store_true",
        help="Disable Jedi-based call resolution enrichment.",
    )
    parser.add_argument(
        "--no-radon",
        action="store_true",
        help="Disable Radon-based complexity and maintainability enrichment.",
    )
    parser.add_argument(
        "--no-vulture",
        action="store_true",
        help="Disable Vulture-based unused-code candidate detection.",
    )
    parser.add_argument(
        "--no-ruff",
        action="store_true",
        help="Disable automatic Ruff linting (runs by default when `ruff` is installed).",
    )
    parser.add_argument(
        "--no-typecheck",
        "--no-pyright",
        dest="no_typecheck",
        action="store_true",
        help="Disable automatic type checking (runs ty, pyrefly, basedpyright, or pyright when installed).",
    )
    parser.add_argument(
        "--exclude-unreachable",
        action="store_true",
        help="Exclude modules not statically reached from the inferred root set.",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip independent disk-truth auditing of the generated bundle (enabled by default).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main() -> int:
    warnings.filterwarnings("ignore", message=r"Tried to save a file to .*", module=r"parso\.cache")
    warnings.filterwarnings("ignore", category=SyntaxWarning)
    parser = build_parser()
    no_arg_invocation = len(sys.argv) == 1
    args = parser.parse_args()
    if args.git and args.include_path:
        parser.error("Choose either --git or --include-path.")
    if args.git and args.no_git:
        parser.error("Choose either --git or --no-git.")
    if (args.git or args.include_path) and args.entry_point_function and not args.entry_point_module:
        parser.error("--entry-point-function requires --entry-point-module with file selection.")

    if args.package_root is None:
        args.package_root = Path(".")

    try:
        project_input = args.package_root.resolve()
        invocation_cwd = Path.cwd().resolve()
        if not project_input.exists():
            raise ValueError(f"Path does not exist: {project_input}")
        project_root = _find_project_root(project_input)
        pyproject = _load_pyproject(project_root) if project_root is not None else {}
        raw_project_name = pyproject.get("project", {}).get("name") or project_input.name
        normalized_project_name = str(raw_project_name).replace("-", "_")
        script_target = _infer_script_target(pyproject, normalized_project_name)
        auto_git = (
            not args.git
            and not args.no_git
            and not args.include_path
            and not args.entry_point_module
            and _has_git_tracked_files(project_input)
        )
        use_git = args.git or auto_git
        pack_mode = use_git or bool(args.include_path)
        default_excludes = Config.__dataclass_fields__["exclude_dirs"].default_factory()

        package_root = _infer_package_root(project_input, project_root, pyproject, script_target, default_excludes)
        package_name = package_root.name
        analysis_kind = "application" if script_target is not None else "library"
        analysis_root = project_input if pack_mode else package_root
        if args.entry_point_module:
            override_root, override_module = _resolve_entry_point_override(
                args.entry_point_module, package_root, project_root
            )
            if not pack_mode:
                analysis_root = override_root
            entry_module_path = override_root / override_module
            entry_point_module = _relative_module_path(entry_module_path, analysis_root, override_module)
            analysis_kind = "application"
            entry_point_function = args.entry_point_function
        elif pack_mode:
            entry_point_module = ""
            entry_point_function = None
            analysis_kind = "selected_files"
        else:
            package_entry_module = _infer_entry_point_module(
                package_root, package_name, pyproject, script_target, analysis_kind
            )
            entry_module_path = package_root / package_entry_module
            entry_point_module = _relative_module_path(entry_module_path, analysis_root, package_entry_module)
            entry_point_function = args.entry_point_function or _infer_entry_point_function(
                entry_module_path, script_target, analysis_kind
            )
        resolved_exclude_paths = exclude_path_prefixes(
            analysis_root, list(args.exclude_paths), fallback_root=project_input
        )

        output_ext = "txt" if pack_mode else "py"
        if args.output:
            output_path = args.output.resolve()
        elif no_arg_invocation:
            output_path = invocation_cwd / f"distilled.{package_name}.{_date_label()}.{output_ext}"
        else:
            output_path = None

        config = Config(
            package_root=analysis_root,
            package_name=package_name,
            entry_point_module=entry_point_module,
            entry_point_function=entry_point_function,
            module_root=package_root,
            output_path=output_path,
            review_mode=args.review_mode,
            call_graph_depth=args.call_graph_depth,
            complexity_hotspot_threshold=args.complexity_threshold,
            use_jedi=not args.no_jedi,
            use_radon=not args.no_radon,
            use_vulture=not args.no_vulture,
            exclude_dirs=default_excludes | set(args.exclude_dir),
            exclude_globs=list(args.exclude_glob),
            exclude_regexes=list(args.exclude_regex),
            include_tests=args.include_tests,
            include_git_tracked=use_git,
            include_paths=list(args.include_path),
            exclude_paths=resolved_exclude_paths,
            max_tokens=args.max_tokens,
            max_chars=args.max_chars,
            max_lines=args.max_lines,
            max_files=args.max_files,
            include_unreachable=not args.exclude_unreachable,
            output_format=output_ext,
            analysis_kind=analysis_kind,
            use_ruff=not args.no_ruff,
            use_pyright=not args.no_typecheck,
            compact=not args.verbatim,
        )
        outputs = write_outputs(config)
    except ValueError as exc:
        parser.exit(2, f"distillrepo: error: {exc}\n")

    bundle_path = outputs["bundle_path"]
    result = outputs["result"]
    bundle_text = bundle_path.read_text(encoding="utf-8")
    _print_summary(result, bundle_path)
    if not args.no_verify:
        report = audit_bundle(bundle_text, config.package_root)
        if not report.ok:
            details = "\n".join(f"  - {issue}" for issue in report.issues)
            parser.exit(1, f"distillrepo: audit failed ({len(report.issues)} issue(s)):\n{details}\n")
        print(f"Audit: OK ({report.files_checked} files, {report.symbols_checked} symbols verified against disk)")
    if args.stdout:
        print("")
        print(bundle_text, end="")
    return 0


def _has_git_tracked_files(path: Path) -> bool:
    try:
        top = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if top.returncode != 0:
            return False
        git_root = Path(top.stdout.strip()).resolve()
        rel = path.resolve().relative_to(git_root)
        pathspec = "." if rel == Path(".") else rel.as_posix()
        listed = subprocess.run(
            ["git", "-C", str(git_root), "ls-files", "--", pathspec],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return listed.returncode == 0 and bool(listed.stdout.strip())
    except (FileNotFoundError, OSError, ValueError, subprocess.TimeoutExpired):
        return False


def _untracked_python_files(path: Path, include_tests: bool = False) -> list[str]:
    try:
        top = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if top.returncode != 0:
            return []
        git_root = Path(top.stdout.strip()).resolve()
        rel = path.resolve().relative_to(git_root)
        pathspec = "." if rel == Path(".") else rel.as_posix()
        listed = subprocess.run(
            ["git", "-C", str(git_root), "ls-files", "--others", "--exclude-standard", "--", pathspec],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if listed.returncode != 0:
            return []
        untracked: list[str] = []
        for item in listed.stdout.splitlines():
            p = Path(item)
            if p.suffix.lower() != ".py":
                continue
            if looks_like_generated_bundle(p):
                continue
            if not include_tests and looks_like_test(p):
                continue
            untracked.append(item)
        return untracked
    except (FileNotFoundError, OSError, ValueError, subprocess.TimeoutExpired):
        return []


def _find_project_root(path: Path) -> Path | None:
    current = path if path.is_dir() else path.parent
    for candidate in [current, *current.parents]:
        if (candidate / "pyproject.toml").is_file():
            return candidate
    return None


def _load_pyproject(project_root: Path) -> dict[str, Any]:
    pyproject_path = project_root / "pyproject.toml"
    try:
        return tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Unable to parse {pyproject_path}: {exc}") from exc


def _infer_package_root(
    project_input: Path,
    project_root: Path | None,
    pyproject: dict[str, Any],
    script_target: str | None,
    exclude_dirs: set[str] | None = None,
) -> Path:
    search_root = project_root or project_input
    if (project_input / "__init__.py").is_file():
        return project_input

    if script_target:
        module_name, _, _ = script_target.partition(":")
        match = _find_module_file(search_root, module_name, exclude_dirs or set())
        if match is not None:
            return _package_root_from_module_file(match, module_name)

    for candidate in _hatch_package_candidates(search_root, pyproject):
        if (candidate / "__init__.py").is_file():
            return candidate

    candidate_names: list[str] = []
    project_name = pyproject.get("project", {}).get("name")
    if isinstance(project_name, str):
        candidate_names.append(project_name.replace("-", "_"))
    candidate_names.append(project_input.name.replace("-", "_"))

    for name in candidate_names:
        for parent in (search_root, search_root / "src"):
            matched = _resolve_case_matched_dir(parent, name)
            if matched is not None and (matched / "__init__.py").is_file():
                return matched

    skipped = (exclude_dirs or set()) | {
        "test",
        "tests",
        "testing",
        "docs",
        "doc",
        "examples",
        "scripts",
        "benchmarks",
    }
    package_children = sorted(
        child
        for child in search_root.iterdir()
        if child.is_dir() and child.name not in skipped and (child / "__init__.py").is_file()
    )
    if len(package_children) == 1:
        return package_children[0]

    src_root = search_root / "src"
    if src_root.is_dir():
        src_children = sorted(
            child
            for child in src_root.iterdir()
            if child.is_dir() and child.name not in skipped and (child / "__init__.py").is_file()
        )
        if len(src_children) == 1:
            return src_children[0]

    return project_input


def _resolve_case_matched_dir(parent: Path, name: str) -> Path | None:
    if not parent.is_dir():
        return None
    lowered = name.lower()
    ci_match: Path | None = None
    for child in sorted(parent.iterdir()):
        if not child.is_dir():
            continue
        if child.name == name:
            return child
        if ci_match is None and child.name.lower() == lowered:
            ci_match = child
    return ci_match


def _infer_entry_point_module(
    package_root: Path, package_name: str, pyproject: dict[str, Any], script_target: str | None, analysis_kind: str
) -> str:
    if script_target is not None:
        module_name, _, _ = script_target.partition(":")
        for module_path in _module_name_candidates(module_name, package_name):
            if (package_root / module_path).is_file():
                return module_path
    if analysis_kind == "library" and (package_root / "__init__.py").is_file():
        return "__init__.py"

    for candidate in ("cli.py", "__main__.py", "__init__.py"):
        if (package_root / candidate).is_file():
            return candidate
    python_files = sorted(path.relative_to(package_root).as_posix() for path in package_root.rglob("*.py"))
    if python_files:
        return python_files[0]
    raise ValueError(f"No Python files found under package root: {package_root}")


def _resolve_entry_point_override(value: str, package_root: Path, project_root: Path | None) -> tuple[Path, str]:
    override_path = Path(value)
    if override_path.is_absolute():
        for root in [package_root, project_root]:
            if root is None:
                continue
            relative = _relative_to(override_path.resolve(), root.resolve())
            if relative is not None and override_path.is_file():
                return root, relative.as_posix()
        return package_root, value

    package_candidate = package_root / override_path
    if package_candidate.is_file():
        return package_root, override_path.as_posix()

    if project_root is not None:
        project_candidate = project_root / override_path
        if project_candidate.is_file():
            return project_root, override_path.as_posix()

    return package_root, value


def _relative_module_path(entry_module_path: Path, analysis_root: Path, fallback: str) -> str:
    relative = _relative_to(entry_module_path.resolve(), analysis_root.resolve())
    if relative is not None:
        return relative.as_posix()
    return fallback


def _relative_to(path: Path, root: Path) -> Path | None:
    try:
        return path.relative_to(root)
    except ValueError:
        return None


def _infer_entry_point_function(entry_module_path: Path, script_target: str | None, analysis_kind: str) -> str | None:
    if analysis_kind == "library" and script_target is None:
        return None
    if not entry_module_path.is_file():
        raise ValueError(f"Entry module not found: {entry_module_path}")
    if script_target and ":" in script_target:
        _, _, callable_path = script_target.partition(":")
        callable_name = callable_path.split(".")[-1]
        if callable_name:
            return callable_name
    try:
        source = entry_module_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(entry_module_path))
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        raise ValueError(f"Unable to parse inferred entry module {entry_module_path}: {exc}") from exc
    top_level_names = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_level_names.append(node.name)
    for candidate in ("main", "run", "cli"):
        if candidate in top_level_names:
            return candidate
    if top_level_names:
        return top_level_names[0]
    raise ValueError(f"No top-level functions found in inferred entry module: {entry_module_path}")


def _infer_script_target(pyproject: dict[str, Any], package_name: str) -> str | None:
    project = pyproject.get("project", {})
    scripts = project.get("scripts")
    if not isinstance(scripts, dict) or not scripts:
        return None
    normalized_package_name = package_name.replace("-", "_")
    if normalized_package_name in scripts and isinstance(scripts[normalized_package_name], str):
        return scripts[normalized_package_name]
    for _, target in scripts.items():
        if isinstance(target, str) and target.startswith(f"{normalized_package_name}."):
            return target
    for _, target in scripts.items():
        if isinstance(target, str):
            return target
    return None


def _module_name_candidates(module_name: str, package_name: str) -> list[str]:
    normalized_package_name = package_name.replace("-", "_")
    if module_name == normalized_package_name:
        return ["__init__.py"]
    prefix = f"{normalized_package_name}."
    if not module_name.startswith(prefix):
        return []
    suffix = module_name[len(prefix) :]
    rel = suffix.replace(".", "/")
    return [f"{rel}.py", f"{rel}/__init__.py"]


def _find_module_file(project_root: Path, module_name: str, exclude_dirs: set[str] | None = None) -> Path | None:
    module_parts = module_name.split(".")
    suffixes = [
        Path(*module_parts).with_suffix(".py"),
        Path(*module_parts) / "__init__.py",
    ]
    skipped_dirs = exclude_dirs or set()
    matches: list[Path] = []
    for path in project_root.rglob("*.py"):
        rel = path.relative_to(project_root)
        if skipped_dirs and (set(rel.parts) & skipped_dirs):
            continue
        for suffix in suffixes:
            if len(rel.parts) >= len(suffix.parts) and rel.parts[-len(suffix.parts) :] == suffix.parts:
                matches.append(path)
                break
    matches = sorted(dict.fromkeys(matches))
    if len(matches) == 1:
        return matches[0]
    return None


def _hatch_package_candidates(project_root: Path, pyproject: dict[str, Any]) -> list[Path]:
    tool = pyproject.get("tool", {})
    hatch = tool.get("hatch", {}) if isinstance(tool, dict) else {}
    build = hatch.get("build", {}) if isinstance(hatch, dict) else {}
    targets = build.get("targets", {}) if isinstance(build, dict) else {}
    wheel = targets.get("wheel", {}) if isinstance(targets, dict) else {}
    packages = wheel.get("packages") if isinstance(wheel, dict) else None
    if not isinstance(packages, list):
        return []
    candidates: list[Path] = []
    for package in packages:
        if isinstance(package, str):
            candidates.append((project_root / package).resolve())
    return candidates


def _package_root_from_module_file(module_file: Path, module_name: str) -> Path:
    top_package = module_name.split(".")[0]
    current = module_file.parent
    while current.name != top_package and current.parent != current:
        current = current.parent
    return current


def _date_label() -> str:
    from datetime import datetime

    return datetime.now().strftime("%b%d%Y")


def _print_summary(result: AnalysisResult, bundle_path: Path) -> None:
    original_tokens = result.original_tokens
    bundle_tokens = result.bundle_tokens
    saved_tokens = max(0, original_tokens - bundle_tokens)
    overhead_tokens = max(0, bundle_tokens - original_tokens)
    saved_percent = (saved_tokens / original_tokens * 100.0) if original_tokens else 0.0
    retained_percent = (bundle_tokens / original_tokens * 100.0) if original_tokens else 0.0
    compression = (original_tokens / bundle_tokens) if bundle_tokens else 0.0
    parse_errors = [fi.relative_path for fi in result.files.values() if fi.parse_error]
    pre_flag_count = len(parse_errors) + sum(
        len(fn.pre_flags) for fi in result.files.values() for fn in fi.functions.values()
    )
    print(
        f"Analyzed: {len(result.files)} files, "
        f"{sum(len(file_info.functions) for file_info in result.files.values())} symbols, "
        f"{len(result.files)} modules"
    )
    print(f"Mode: {result.config.review_mode} ({result.config.analysis_kind})")
    print(f"Source selection: {result.source_selection}")
    if result.supplemental_files or result.supplemental_skipped:
        print(f"Supplemental files: {len(result.supplemental_files)} bundled, {len(result.supplemental_skipped)} skipped")
    print(f"Roots analyzed: {len(result.root_modules)}")
    print(f"Reached from roots: {result.reachable_count}, not reached: {result.unreachable_count}")
    print(f"Cycles: {len(result.cycles)}")
    if parse_errors:
        print(f"Parse errors: {len(parse_errors)} ({', '.join(sorted(parse_errors))})")
    if pre_flag_count:
        print(f"Static pre-flags: {pre_flag_count}")
    if result.source_to_sink_lines:
        print(f"Source-to-sink paths: {len(result.source_to_sink_lines)}")
    if result.unused_candidates:
        print(f"Possible unused symbols: {len(result.unused_candidates)}")
    if result.hotspots:
        top = result.hotspots[0]
        print(
            f"Top hotspot: {top.module_path}:{top.qualified_name} "
            f"(score={top.hotspot_score:.1f}, cc={top.cyclomatic_complexity})"
        )
    print("")
    print(f"Original size: {original_tokens:,} tokens")
    print(f"Bundle size: {bundle_tokens:,} tokens")
    if result.config.review_mode == "full" and overhead_tokens:
        overhead_percent = (overhead_tokens / original_tokens * 100.0) if original_tokens else 0.0
        print(f"Analysis overhead: +{overhead_tokens:,} tokens (+{overhead_percent:.1f}%)")
    else:
        print(f"Saved: {saved_tokens:,} tokens ({saved_percent:.1f}%)")
        print(f"Retained: {retained_percent:.1f}% of estimated original tokens")
        if compression:
            print(f"Compression: {compression:.1f}x")
    _print_token_breakdown(result)
    if result.config.include_git_tracked:
        untracked_py = _untracked_python_files(result.config.package_root, include_tests=result.config.include_tests)
        if untracked_py:
            noun = "file" if len(untracked_py) == 1 else "files"
            print(f"Note: {len(untracked_py)} untracked .py {noun} not bundled (git add them or pass --no-git).")
    if result.semantic_note.startswith("Type checker not installed"):
        print("Tip: install 'ty' (pip install ty) for automatic static type checking.")
    print("")
    print(f"LLM bundle: {bundle_path}")


def _print_token_breakdown(result: AnalysisResult, top_n: int = 5) -> None:
    entries: list[tuple[str, int, str]] = [
        (fi.relative_path, fi.estimated_tokens, "py") for fi in result.files.values()
    ]
    entries.extend(
        (sf.relative_path, sf.estimated_tokens, "sup") for sf in result.supplemental_files
    )
    total_input = sum(tokens for _, tokens, _ in entries)
    if total_input > 0:
        entries.sort(key=lambda item: (-item[1], item[0]))
        shown = entries[:top_n]
        rest = entries[top_n:]
        print(f"Input token share (100.0% of {total_input:,} original tokens):")
        rows = [(path, tokens) for path, tokens, _ in shown]
        if rest:
            rows.append((f"Other {len(rest)} files", sum(tokens for _, tokens, _ in rest)))
        for label, tokens, pct in _percentages_summing_to_100(rows, total_input):
            print(f"  - {label}: {tokens:,} ({pct:.1f}%)")

        dir_items = _directory_token_buckets(entries)
        if len(dir_items) >= 2 and len(entries) > top_n:
            shown_dirs = dir_items[:top_n]
            rest_dirs = dir_items[top_n:]
            print(f"Input token share by directory (100.0% of {total_input:,} original tokens):")
            dir_rows = [
                (f"{bucket} ({count} {'file' if count == 1 else 'files'})", tokens)
                for bucket, (tokens, count) in shown_dirs
            ]
            if rest_dirs:
                rest_file_count = sum(count for _, (_, count) in rest_dirs)
                rest_token_sum = sum(tokens for _, (tokens, _) in rest_dirs)
                dir_rows.append((f"Other {len(rest_dirs)} dirs ({rest_file_count} files)", rest_token_sum))
            for label, tokens, pct in _percentages_summing_to_100(dir_rows, total_input):
                print(f"  - {label}: {tokens:,} ({pct:.1f}%)")

        if len(entries) >= 3:
            dist_line, skew_notes = _token_distribution_summary(entries, total_input, dir_items, top_n)
            print(dist_line)
            if skew_notes:
                print(f"Token skew: {'; '.join(skew_notes)}")

    if result.config.review_mode == "full" and result.bundle_tokens > 0:
        raw_py_tokens = sum(fi.estimated_tokens for fi in result.files.values())
        py_tokens = sum(
            fi.rendered_tokens if fi.rendered_tokens is not None else fi.estimated_tokens
            for fi in result.files.values()
        )
        sup_tokens = sum(sf.estimated_tokens for sf in result.supplemental_files)
        wrapper_tokens = max(0, result.bundle_tokens - py_tokens - sup_tokens)
        if result.config.compact and py_tokens < raw_py_tokens:
            py_label = f"Python source (compacted from {raw_py_tokens:,}, {len(result.files)} files)"
        else:
            py_label = f"Python source ({len(result.files)} files)"
        comp_rows = [(py_label, py_tokens)]
        if sup_tokens:
            comp_rows.append((f"Supplemental ({len(result.supplemental_files)} files)", sup_tokens))
        comp_rows.append(("Analysis & navigation wrapper", wrapper_tokens))
        comp_total = sum(tokens for _, tokens in comp_rows)
        print(f"Bundle composition (100.0% of {comp_total:,} bundle tokens):")
        for label, tokens, pct in _percentages_summing_to_100(comp_rows, comp_total):
            print(f"  - {label}: {tokens:,} ({pct:.1f}%)")
    elif result.config.review_mode == "architecture" and result.section_tokens:
        sec_rows = sorted(result.section_tokens.items(), key=lambda item: (-item[1], item[0]))
        sec_total = sum(tokens for _, tokens in sec_rows)
        if sec_total > 0:
            print(f"Bundle composition (100.0% of {sec_total:,} bundle tokens):")
            for label, tokens, pct in _percentages_summing_to_100(sec_rows, sec_total):
                print(f"  - {label}: {tokens:,} ({pct:.1f}%)")


def _dir_bucket(relative_path: str) -> str:
    parts = Path(relative_path).parts
    if len(parts) <= 1:
        return "(root)"
    if len(parts) == 2:
        return parts[0]
    return f"{parts[0]}/{parts[1]}"


def _directory_token_buckets(
    entries: list[tuple[str, int, str]],
) -> list[tuple[str, tuple[int, int]]]:
    totals: dict[str, list[int]] = {}
    for path, tokens, _ in entries:
        bucket = _dir_bucket(path)
        pair = totals.setdefault(bucket, [0, 0])
        pair[0] += tokens
        pair[1] += 1
    items = [(bucket, (pair[0], pair[1])) for bucket, pair in totals.items()]
    items.sort(key=lambda item: (-item[1][0], item[0]))
    return items


def _token_distribution_summary(
    entries: list[tuple[str, int, str]],
    total_input: int,
    dir_items: list[tuple[str, tuple[int, int]]],
    top_n: int,
) -> tuple[str, list[str]]:
    sorted_counts = sorted(tokens for _, tokens, _ in entries)
    n = len(sorted_counts)
    mid = n // 2
    median = sorted_counts[mid] if n % 2 == 1 else (sorted_counts[mid - 1] + sorted_counts[mid]) // 2
    p90 = sorted_counts[min(n - 1, int(0.9 * (n - 1)))]
    max_tok = sorted_counts[-1]
    ratio_str = f"{max_tok / median:.1f}x median" if median > 0 else "n/a"
    shown_count = min(top_n, n)
    top_pct = sum(tokens for _, tokens, _ in entries[:shown_count]) / total_input * 100.0
    dist_line = (
        f"Token distribution: {n} files | median {median:,} | p90 {p90:,} | "
        f"max {max_tok:,} ({ratio_str}) | top-{shown_count} = {top_pct:.1f}%"
    )
    skew_notes: list[str] = []
    if n >= 10:
        outliers = [
            entry
            for entry in entries
            if entry[1] >= 10_000
            and (entry[1] / total_input >= 0.10 or (median > 0 and entry[1] >= 15 * median))
        ]
        if outliers:
            noun = "file" if len(outliers) == 1 else "files"
            skew_notes.append(f"{len(outliers)} unusually large {noun} (max {max_tok:,} tokens, {ratio_str})")
    if n >= 20 and top_pct < 20.0 and dir_items:
        top_dir, (top_dir_tokens, top_dir_count) = dir_items[0]
        top_dir_pct = top_dir_tokens / total_input * 100.0
        if top_dir_pct >= 40.0:
            skew_notes.append(
                f"long tail clustered in {top_dir} ({top_dir_pct:.1f}% across {top_dir_count} files)"
            )
    return dist_line, skew_notes


def _percentages_summing_to_100(
    rows: list[tuple[str, int]], total: int
) -> list[tuple[str, int, float]]:
    if not rows or total <= 0:
        return []
    result: list[tuple[str, int, float]] = []
    allocated = 0.0
    for idx, (label, tokens) in enumerate(rows):
        if idx == len(rows) - 1:
            pct = max(0.0, round(100.0 - allocated, 1))
        else:
            pct = round(tokens / total * 100.0, 1)
            allocated += pct
        result.append((label, tokens, pct))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
