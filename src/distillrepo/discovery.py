from __future__ import annotations

import re
from fnmatch import fnmatch
from pathlib import Path

from .models import Config


def compile_exclude_regexes(patterns: list[str]) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            raise ValueError(f"Invalid --exclude-regex pattern {pattern!r}: {exc}") from exc
    return compiled


def exclude_path_prefixes(
    root: Path, exclude_paths: list[Path], *, fallback_root: Path | None = None
) -> list[Path]:
    prefixes: list[Path] = []
    resolved_root = root.resolve()
    resolved_fallback = fallback_root.resolve() if fallback_root is not None else None
    for item in exclude_paths:
        selected = item if item.is_absolute() else resolved_root / item
        if not selected.exists() and not item.is_absolute() and resolved_fallback is not None:
            fallback_candidate = resolved_fallback / item
            if fallback_candidate.exists():
                selected = fallback_candidate
        if not selected.exists():
            raise ValueError(f"Excluded path does not exist: {selected}")
        resolved_selected = selected.resolve()
        try:
            prefixes.append(resolved_selected.relative_to(resolved_root))
        except ValueError as exc:
            if resolved_fallback is not None:
                try:
                    resolved_selected.relative_to(resolved_fallback)
                    continue
                except ValueError:
                    pass
            raise ValueError(f"Excluded path is outside the selected root: {selected}") from exc
    return prefixes


def matches_excluded_path(relative_path: str | Path, prefixes: list[Path]) -> bool:
    if not prefixes:
        return False
    relative = Path(relative_path)
    return any(relative == prefix or prefix in relative.parents for prefix in prefixes)


def is_within_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def discover_python_files(config: Config) -> list[Path]:
    files: list[Path] = []
    root = config.package_root.resolve()
    regexes = compile_exclude_regexes(config.exclude_regexes)
    excluded_dirs = set(config.exclude_dirs)
    excluded_prefixes = exclude_path_prefixes(root, config.exclude_paths)
    for path in sorted(root.rglob("*.py")):
        if not path.is_file() or not is_within_root(path, root):
            continue
        rel = path.resolve().relative_to(root)
        rel_posix = rel.as_posix()
        parts = set(rel.parts)
        if parts & excluded_dirs:
            continue
        if matches_excluded_path(rel, excluded_prefixes):
            continue
        if looks_like_generated_bundle(rel):
            continue
        if any(fnmatch(rel_posix, pattern) for pattern in config.exclude_globs):
            continue
        if any(pattern.search(rel_posix) for pattern in regexes):
            continue
        if not config.include_tests and looks_like_test(rel):
            continue
        files.append(path)
    return files


def looks_like_generated_bundle(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith("distilled.") and name.endswith((".py", ".txt"))


def looks_like_test(path: Path) -> bool:
    parts = {part.lower() for part in path.parts}
    if "tests" in parts or "test" in parts:
        return True
    name = path.name.lower()
    return name.startswith("test_") or name.endswith("_test.py")
