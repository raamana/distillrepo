from __future__ import annotations

import os
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"


class CliTests(unittest.TestCase):
    def test_include_path_analyzes_imports_and_calls_without_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            package = project / "src" / "sample_pkg"
            (package / "dashboard.py").write_text(
                "from .worker import work\n\ndef callback():\n    return work()\n"
            )
            output = project / "bundle.txt"
            result = self._run_cli([
                "--include-path", "src/sample_pkg/dashboard.py", "src/sample_pkg/worker.py",
                "--output", str(output)
            ], cwd=project)
            self.assertEqual(result.returncode, 0, result.stderr)
            bundle = output.read_text()
            self.assertIn("return work()", bundle)
            self.assertIn('return "done"', bundle)
            relationships = (project / ".distillrepo" / "relationships.json").read_text()
            self.assertIn("sample_pkg.dashboard", relationships)
            self.assertIn("sample_pkg.worker", relationships)
            self.assertIn("callback", relationships)

    def test_selected_files_do_not_require_project_entrypoint(self) -> None:
        for selector in ("paths", "git"):
            with self.subTest(selector=selector), tempfile.TemporaryDirectory() as tmp:
                project = Path(tmp)
                self._write_sample_project(project)
                chosen = project / "chosen"
                chosen.mkdir()
                for index in range(12):
                    (chosen / f"part{index}.py").write_text(
                        f"def work{index}():\n    return 'body-{index}'\n", encoding="utf-8"
                    )
                if selector == "git":
                    subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
                    subprocess.run(["git", "add", "chosen"], cwd=project, check=True)
                    flags = ["--git"]
                else:
                    flags = ["--include-path", "chosen"]
                output = project / "bundle.txt"
                result = self._run_cli([*flags, "--output", str(output)], cwd=project)
                self.assertEqual(result.returncode, 0, result.stderr)
                bundle = output.read_text()
                self.assertIn("| Mode: full", bundle)
                self.assertIn("| Files: 12", bundle)
                self.assertIn("# Hotspots [HEURISTIC]", bundle)
                for index in range(12):
                    self.assertIn(f"return 'body-{index}'", bundle)
                self.assertNotIn("# FILE: src/sample_pkg/cli.py", bundle)
                symbols = json.loads((project / ".distillrepo" / "symbols.json").read_text())
                self.assertIn("work11", json.dumps(symbols))

    def test_include_path_allows_non_python_only_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "app.yaml").write_text("runtime: python311\n")
            output = project / "bundle.txt"
            result = self._run_cli(["--include-path", "app.yaml", "--output", str(output)], cwd=project)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("| Files: 0", output.read_text())
            self.assertIn("runtime: python311", output.read_text())

    def test_selected_explicit_invalid_entrypoint_still_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            result = self._run_cli([
                "--include-path", "src/sample_pkg/worker.py", "--entry-point-module", "missing.py"
            ], cwd=project)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Entry module not found", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_no_args_writes_full_bundle_to_current_directory_without_ir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)

            result = self._run_cli([], cwd=project)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("IR: skipped (--no-ir)", result.stdout)
            bundles = sorted(project.glob("distilled.sample_pkg.*.py"))
            self.assertEqual(len(bundles), 1)
            self.assertFalse((project / "src" / "sample_pkg" / ".distillrepo").exists())
            self.assertIn("| Mode: full", bundles[0].read_text(encoding="utf-8"))

    def test_missing_input_path_reports_cli_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing"

            result = self._run_cli([str(missing)], cwd=Path(tmp))

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("distillrepo: error: Path does not exist", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_output_parent_is_created(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            output = project / "artifacts" / "review" / "bundle.py"

            result = self._run_cli([str(project), "--output", str(output), "--no-ir"], cwd=project)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(output.is_file())

    def test_git_mode_bundles_tracked_text_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            (project / "README.md").write_text("# Sample\n", encoding="utf-8")
            (project / "NOTES.md").write_text("# Scratch\n", encoding="utf-8")
            (project / "untracked.txt").write_text("do not include\n", encoding="utf-8")
            output = project / "git-bundle.txt"
            subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
            subprocess.run(
                ["git", "add", "README.md", "NOTES.md", "pyproject.toml", "src/sample_pkg/__init__.py", "src/sample_pkg/cli.py"],
                cwd=project,
                check=True,
                capture_output=True,
            )

            result = self._run_cli([".", "--git", "--output", str(output)], cwd=project)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Source selection: git tracked files", result.stdout)
            self.assertIn("Analyzed: 2 files", result.stdout)
            self.assertIn("Supplemental files: 3 bundled", result.stdout)
            bundle = output.read_text(encoding="utf-8")
            self.assertIn("# Distillrepo Review Bundle", bundle)
            self.assertIn("# Source selection: git tracked files", bundle)
            self.assertIn("| Files: 2", bundle)
            self.assertIn("# Supplemental files bundled: 3", bundle)
            self.assertIn("# FILE: src/sample_pkg/cli.py", bundle)
            self.assertIn("# FILE: README.md", bundle)
            self.assertIn("# FILE: NOTES.md", bundle)
            self.assertIn("# FILE: pyproject.toml", bundle)
            self.assertNotIn("untracked.txt", bundle)
            self.assertNotIn("worker.py", bundle)

    def test_git_mode_skips_tests_unless_requested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            tests = project / "tests"
            tests.mkdir()
            (tests / "test_api.py").write_text("def test_api():\n    return 1\n", encoding="utf-8")
            (tests / "data.json").write_text('{"case": 1}\n', encoding="utf-8")
            (project / "src" / "sample_pkg" / "test_helper.py").write_text(
                "def test_helper():\n    return 2\n", encoding="utf-8"
            )
            subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
            subprocess.run(
                ["git", "add", "tests", "src/sample_pkg/test_helper.py", "src/sample_pkg/cli.py"],
                cwd=project,
                check=True,
            )
            output = project / "git-bundle.txt"
            result = self._run_cli([".", "--git", "--no-ir", "--output", str(output)], cwd=project)
            self.assertEqual(result.returncode, 0, result.stderr)
            bundle = output.read_text(encoding="utf-8")
            self.assertIn("# FILE: src/sample_pkg/cli.py", bundle)
            self.assertNotIn("# FILE: tests/test_api.py", bundle)
            self.assertNotIn("# FILE: tests/data.json", bundle)
            self.assertNotIn("# FILE: src/sample_pkg/test_helper.py", bundle)
            self.assertIn("3 test files excluded; pass --include-tests to bundle them", bundle)

            included = project / "with-tests.txt"
            result = self._run_cli(
                [".", "--git", "--include-tests", "--no-ir", "--output", str(included)],
                cwd=project,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            bundled = included.read_text(encoding="utf-8")
            self.assertIn("# FILE: tests/test_api.py", bundled)
            self.assertIn("# FILE: tests/data.json", bundled)
            self.assertIn("# FILE: src/sample_pkg/test_helper.py", bundled)
            self.assertNotIn("test files excluded", bundled)

    def test_git_exclude_paths_drops_named_files_and_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            vendor = project / "vendor"
            vendor.mkdir()
            (vendor / "lib.py").write_text("def vendored():\n    return 1\n", encoding="utf-8")
            notes = project / "notes"
            notes.mkdir()
            (notes / "extra.md").write_text("# Extra\n", encoding="utf-8")
            (project / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
            subprocess.run(
                ["git", "add", "vendor", "notes", "uv.lock", "src/sample_pkg/cli.py"],
                cwd=project,
                check=True,
            )
            output = project / "git-bundle.txt"
            result = self._run_cli(
                [".", "--git", "--exclude-paths", "vendor", "notes", "uv.lock", "--no-ir", "--output", str(output)],
                cwd=project,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            bundle = output.read_text(encoding="utf-8")
            self.assertIn("# FILE: src/sample_pkg/cli.py", bundle)
            self.assertNotIn("# FILE: vendor/lib.py", bundle)
            self.assertNotIn("# FILE: notes/extra.md", bundle)
            self.assertNotIn("# FILE: uv.lock", bundle)
            self.assertIn("3 files excluded by --exclude-paths", bundle)

            # --exclude-paths also works with --include-path and default discovery
            inc_output = project / "inc-bundle.txt"
            inc_result = self._run_cli(
                [".", "--include-path", "src/sample_pkg", "vendor", "--exclude-paths", "vendor", "--no-ir", "--output", str(inc_output)],
                cwd=project,
            )
            self.assertEqual(inc_result.returncode, 0, inc_result.stderr)
            inc_bundle = inc_output.read_text(encoding="utf-8")
            self.assertIn("# FILE: src/sample_pkg/cli.py", inc_bundle)
            self.assertNotIn("# FILE: vendor/lib.py", inc_bundle)

            default_output = project / "default-bundle.py"
            default_result = self._run_cli(
                [".", "--exclude-paths", "src/sample_pkg/worker.py", "--review-mode", "full", "--no-ir", "--output", str(default_output)],
                cwd=project,
            )
            self.assertEqual(default_result.returncode, 0, default_result.stderr)
            default_bundle = default_output.read_text(encoding="utf-8")
            self.assertIn("# FILE: cli.py", default_bundle)
            self.assertNotIn("# FILE: worker.py", default_bundle)

    def test_secret_files_and_escaping_symlinks_are_skipped_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            outside = base / "outside.txt"
            outside.write_text("TOP_SECRET_OUTSIDE\n", encoding="utf-8")
            self._write_sample_project(project)
            (project / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")
            (project / ".env.example").write_text("API_KEY=changeme\n", encoding="utf-8")
            (project / "private.key").write_text("PRIVATE KEY DATA\n", encoding="utf-8")
            (project / "escape_link.txt").symlink_to(outside)
            output = project / "bundle.txt"

            result = self._run_cli(
                [".", "--include-path", "src/sample_pkg", ".env", ".env.example", "private.key", "escape_link.txt", "--no-ir", "--output", str(output)],
                cwd=project,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            bundle = output.read_text(encoding="utf-8")
            self.assertNotIn("supersecret", bundle)
            self.assertNotIn("PRIVATE KEY DATA", bundle)
            self.assertNotIn("TOP_SECRET_OUTSIDE", bundle)
            self.assertIn("API_KEY=changeme", bundle)
            self.assertIn("sensitive file excluded by default", bundle)
            self.assertIn("symlink outside root or broken", bundle)

    def test_invalid_regex_and_malformed_pyproject_report_clean_cli_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            bad_regex = self._run_cli([str(project), "--exclude-regex", "[unclosed", "--no-ir"], cwd=project)
            self.assertNotEqual(bad_regex.returncode, 0)
            self.assertIn("Invalid --exclude-regex", bad_regex.stderr)
            self.assertNotIn("Traceback", bad_regex.stderr)

            (project / "pyproject.toml").write_text("[project\nbroken = \n", encoding="utf-8")
            bad_toml = self._run_cli([str(project), "--no-ir"], cwd=project)
            self.assertNotEqual(bad_toml.returncode, 0)
            self.assertIn("Unable to parse", bad_toml.stderr)
            self.assertNotIn("Traceback", bad_toml.stderr)

    def test_nested_entrypoint_ir_metadata_uses_full_module_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            sub = project / "src" / "sample_pkg" / "sub"
            sub.mkdir()
            (sub / "__init__.py").write_text("", encoding="utf-8")
            (sub / "app.py").write_text(
                "from ..worker import work\n\ndef start():\n    return work()\n",
                encoding="utf-8",
            )
            output = project / "bundle.py"
            result = self._run_cli(
                [
                    str(project / "src" / "sample_pkg"),
                    "--entry-point-module",
                    "sub/app.py",
                    "--entry-point-function",
                    "start",
                    "--output",
                    str(output),
                ],
                cwd=project,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            entrypoints = json.loads(
                (project / "src" / "sample_pkg" / ".distillrepo" / "entrypoints.json").read_text(encoding="utf-8")
            )
            self.assertEqual(entrypoints[0]["module_path"], "sample_pkg.sub.app")
            self.assertEqual(entrypoints[0]["id"], "symbol:sample_pkg.sub.app.start")
            self.assertEqual(entrypoints[0]["kind"], "cli_entrypoint")
            manifest = json.loads(
                (project / "src" / "sample_pkg" / ".distillrepo" / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertIn("ruff", manifest["analysis"]["enabled_enrichers"])
            self.assertIn("pyright", manifest["analysis"]["enabled_enrichers"])

    def test_include_path_bundles_multiple_selected_folders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            first = project / "first"
            second = project / "second"
            cache = first / "__pycache__"
            first.mkdir()
            second.mkdir()
            cache.mkdir()
            (first / "a.py").write_text("A = 1\n", encoding="utf-8")
            (first / "scratch.md").write_text("# Scratch\n", encoding="utf-8")
            (second / "b.yaml").write_text("b: 2\n", encoding="utf-8")
            (cache / "ignored.pyc").write_bytes(b"compiled")
            output = project / "paths-bundle.txt"

            result = self._run_cli(
                [
                    ".",
                    "--include-path",
                    "first",
                    "second",
                    "--output",
                    str(output),
                ],
                cwd=project,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Source selection: selected paths", result.stdout)
            self.assertIn("Analyzed: 1 files", result.stdout)
            bundle = output.read_text(encoding="utf-8")
            self.assertIn("# Distillrepo Review Bundle", bundle)
            self.assertIn("# Source selection: selected paths", bundle)
            self.assertIn("# FILE: first/a.py", bundle)
            self.assertIn("# FILE: second/b.yaml", bundle)
            self.assertIn("scratch.md: non-code file not declared in pyproject", bundle)
            self.assertNotIn("# FILE: first/scratch.md", bundle)
            self.assertIn("ignored.pyc: excluded directory", bundle)
            self.assertNotIn("compiled", bundle)

    def test_project_root_entry_point_outside_package_is_included(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            scripts = project / "scripts"
            scripts.mkdir()
            (scripts / "run_dashboard.py").write_text(
                "\n".join(
                    [
                        "from sample_pkg.worker import work",
                        "",
                        "",
                        "def main() -> None:",
                        "    work()",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            output = project / "bundle.py"

            result = self._run_cli(
                [
                    str(project),
                    "--entry-point-module",
                    "scripts/run_dashboard.py",
                    "--entry-point-function",
                    "main",
                    "--review-mode",
                    "full",
                    "--no-ir",
                    "--output",
                    str(output),
                ],
                cwd=project,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            bundle = output.read_text(encoding="utf-8")
            self.assertIn("| Entry: scripts/run_dashboard.py:main", bundle)
            self.assertIn("# FILE: scripts/run_dashboard.py", bundle)
            self.assertIn("# FILE: src/sample_pkg/worker.py", bundle)

    def test_explicit_entry_module_can_be_module_level_without_function(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self._write_sample_project(project)
            scripts = project / "src" / "sample_pkg" / "scripts"
            scripts.mkdir()
            (scripts / "run-dashboard.py").write_text(
                "\n".join(
                    [
                        "from sample_pkg.worker import work",
                        "",
                        "DASHBOARD_RESULT = work()",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            output = project / "bundle.py"

            result = self._run_cli(
                [
                    str(project / "src" / "sample_pkg"),
                    "--entry-point-module",
                    "scripts/run-dashboard.py",
                    "--review-mode",
                    "full",
                    "--no-ir",
                    "--output",
                    str(output),
                ],
                cwd=project,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            bundle = output.read_text(encoding="utf-8")
            self.assertIn("| Entry: scripts/run-dashboard.py", bundle)
            self.assertIn("# Call Graph [HEURISTIC]\n- n/a (module-level entrypoint; no single function selected)", bundle)
            self.assertIn("# FILE: scripts/run-dashboard.py", bundle)

    def test_version_reports_source_version(self) -> None:
        from distillrepo import __version__

        result = self._run_cli(["--version"], cwd=REPO_ROOT)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"distillrepo {__version__}")

    def _run_cli(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(SRC_ROOT)
        return subprocess.run(
            [sys.executable, "-m", "distillrepo", *args],
            cwd=cwd,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def _write_sample_project(self, project: Path) -> None:
        package = project / "src" / "sample_pkg"
        package.mkdir(parents=True)
        (project / "pyproject.toml").write_text(
            "\n".join(
                [
                    "[project]",
                    'name = "sample-pkg"',
                    'version = "0.1.0"',
                    'readme = "README.md"',
                    "",
                    "[project.scripts]",
                    'sample-pkg = "sample_pkg.cli:main"',
                    "",
                    "[tool.hatch.build.targets.wheel]",
                    'packages = ["src/sample_pkg"]',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (package / "__init__.py").write_text('"""Sample package."""\n', encoding="utf-8")
        (package / "cli.py").write_text(
            "\n".join(
                [
                    "from .worker import work",
                    "",
                    "",
                    "def main() -> None:",
                    "    work()",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (package / "worker.py").write_text(
            "\n".join(
                [
                    "def work() -> str:",
                    '    return "done"',
                    "",
                ]
            ),
            encoding="utf-8",
        )


if __name__ == "__main__":
    unittest.main()
