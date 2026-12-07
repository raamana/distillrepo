from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from .analysis import estimate_tokens, normalize_source_whitespace
from .discovery import (
    compile_exclude_regexes,
    exclude_path_prefixes,
    looks_like_generated_bundle,
    looks_like_test,
    matches_excluded_path,
)
from .models import Config, SupplementalFile


MAX_TEXT_FILE_BYTES = 1_000_000
_BINARY_SNIFF_BYTES = 8192
SECRET_SUFFIXES = {".key", ".p12", ".pem", ".pfx"}
SECRET_FILENAMES = {".env", "id_dsa", "id_ecdsa", "id_ed25519", "id_rsa"}
SAFE_ENV_SUFFIXES = (".example", ".sample", ".template")
BULK_NON_CODE_SUFFIXES = {".ipynb", ".lock", ".map", ".svg"}
BULK_NON_CODE_FILENAMES = {
    "cargo.lock",
    "composer.lock",
    "gemfile.lock",
    "package-lock.json",
    "pipfile.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
}
SKIP_SUFFIXES = {
    ".a",
    ".class",
    ".dll",
    ".dylib",
    ".exe",
    ".gif",
    ".ico",
    ".jpg",
    ".jpeg",
    ".o",
    ".pdf",
    ".png",
    ".pyc",
    ".pyo",
    ".so",
    ".webp",
    ".zip",
}


@dataclass(slots=True)
class SelectedFiles:
    root: Path
    selection: str
    python_paths: list[Path]
    supplemental_files: list[SupplementalFile]
    skipped: list[str] = field(default_factory=list)


def discover_selected_files(config: Config) -> SelectedFiles:
    root = config.package_root.resolve()
    explicit_test_prefixes: list[Path] = []
    if config.include_git_tracked:
        paths, selection_root = _git_tracked_paths(root)
        selection = "git tracked files"
    else:
        selection_root = root
        paths = _selected_paths(root, config.include_paths)
        selection = "selected paths"
        for item in config.include_paths:
            candidate = (item if item.is_absolute() else root / item).resolve()
            try:
                rel_item = candidate.relative_to(selection_root)
            except ValueError:
                continue
            if looks_like_test(rel_item):
                explicit_test_prefixes.append(rel_item)

    regexes = compile_exclude_regexes(config.exclude_regexes)
    python_paths: list[Path] = []
    supplemental_files: list[SupplementalFile] = []
    skipped: list[str] = []
    seen: set[Path] = set()
    excluded_tests = 0
    excluded_by_path = 0
    excluded_bulk = 0
    excluded_prefixes = exclude_path_prefixes(selection_root, config.exclude_paths)
    for path in sorted(paths):
        if path.is_symlink():
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(selection_root)
            except (OSError, ValueError):
                try:
                    raw_rel = path.relative_to(selection_root).as_posix()
                except ValueError:
                    raw_rel = path.name
                skipped.append(f"{raw_rel}: symlink outside root or broken")
                continue
        else:
            resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            rel = resolved.relative_to(selection_root).as_posix()
        except ValueError:
            skipped.append(f"{path.name}: outside selected root")
            continue
        if matches_excluded_path(rel, excluded_prefixes):
            excluded_by_path += 1
            continue
        if looks_like_generated_bundle(Path(rel)):
            skipped.append(f"{rel}: generated distillrepo bundle")
            continue
        if (
            not config.include_tests
            and looks_like_test(Path(rel))
            and not matches_excluded_path(rel, explicit_test_prefixes)
        ):
            excluded_tests += 1
            continue
        if _looks_like_bulk_non_code(resolved):
            excluded_bulk += 1
            continue
        skip_reason = _skip_reason(resolved, rel, config, regexes)
        if skip_reason:
            skipped.append(f"{rel}: {skip_reason}")
            continue
        if resolved.suffix.lower() == ".py":
            python_paths.append(resolved)
            continue
        supplemental = _read_text_file(resolved, rel)
        if supplemental is None:
            skipped.append(f"{rel}: binary or non-UTF-8")
            continue
        supplemental_files.append(supplemental)

    if excluded_tests:
        skipped.append(f"{excluded_tests} test files excluded; pass --include-tests to bundle them")
    if excluded_by_path:
        skipped.append(f"{excluded_by_path} files excluded by --exclude-paths")
    if excluded_bulk:
        skipped.append(f"{excluded_bulk} non-code bulk files excluded (notebooks, lockfiles, SVGs, minified assets)")

    return SelectedFiles(
        root=selection_root,
        selection=selection,
        python_paths=python_paths,
        supplemental_files=supplemental_files,
        skipped=skipped,
    )


def _git_tracked_paths(root: Path) -> tuple[list[Path], Path]:
    git_root = _git_root(root)
    relative_root = root.resolve().relative_to(git_root)
    pathspec = "." if relative_root == Path(".") else relative_root.as_posix()
    command = ["git", "-C", str(git_root), "ls-files", "-z", "--", pathspec]
    try:
        result = subprocess.run(command, check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"Unable to list Git-tracked files under {root}") from exc
    rel_paths = [item for item in result.stdout.decode("utf-8").split("\0") if item]
    return [git_root / rel_path for rel_path in rel_paths], root.resolve()


def _git_root(root: Path) -> Path:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"Not a Git repository: {root}") from exc
    return Path(result.stdout.strip()).resolve()


def _selected_paths(root: Path, include_paths: list[Path]) -> list[Path]:
    if not include_paths:
        raise ValueError("At least one --include-path value is required unless --git is used.")
    paths: list[Path] = []
    for item in include_paths:
        selected = item if item.is_absolute() else root / item
        if not selected.exists():
            raise ValueError(f"Included path does not exist: {selected}")
        if selected.is_file():
            paths.append(selected)
            continue
        paths.extend(path for path in selected.rglob("*") if path.is_file())
    return paths


def _skip_reason(
    path: Path,
    relative_path: str,
    config: Config,
    regexes: list[re.Pattern[str]],
) -> str | None:
    parts = set(Path(relative_path).parts)
    if not path.exists():
        return "missing from working tree"
    if not path.is_file():
        return "not a regular file"
    if parts & config.exclude_dirs:
        return "excluded directory"
    if any(fnmatch(relative_path, pattern) for pattern in config.exclude_globs):
        return "excluded glob"
    if any(pattern.search(relative_path) for pattern in regexes):
        return "excluded regex"
    if _looks_like_secret_file(path):
        return "sensitive file excluded by default"
    if path.suffix.lower() in SKIP_SUFFIXES:
        return "compiled, binary, or cache suffix"
    if path.stat().st_size > MAX_TEXT_FILE_BYTES:
        return f"larger than {MAX_TEXT_FILE_BYTES} bytes"
    return None


def _looks_like_secret_file(path: Path) -> bool:
    lower_name = path.name.lower()
    if lower_name in SECRET_FILENAMES:
        return True
    if lower_name.startswith(".env.") and not lower_name.endswith(SAFE_ENV_SUFFIXES):
        return True
    return path.suffix.lower() in SECRET_SUFFIXES


def _looks_like_bulk_non_code(path: Path) -> bool:
    lower_name = path.name.lower()
    if lower_name in BULK_NON_CODE_FILENAMES:
        return True
    if lower_name.endswith((".min.js", ".min.css")):
        return True
    return path.suffix.lower() in BULK_NON_CODE_SUFFIXES


def _read_text_file(path: Path, relative_path: str) -> SupplementalFile | None:
    try:
        with path.open("rb") as handle:
            head = handle.read(_BINARY_SNIFF_BYTES)
            if b"\0" in head:
                return None
            data = head + handle.read()
    except OSError:
        return None
    if b"\0" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    normalized = normalize_source_whitespace(text.splitlines())
    return SupplementalFile(
        path=path,
        relative_path=relative_path,
        text=normalized,
        size_bytes=len(data),
        estimated_tokens=estimate_tokens(normalized),
    )
