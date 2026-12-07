from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from distillrepo import cli
from distillrepo.discovery import (
    compile_exclude_regexes,
    discover_python_files,
    exclude_path_prefixes,
    looks_like_generated_bundle,
    looks_like_test,
)
from distillrepo.models import Config
from distillrepo.pack import MAX_TEXT_FILE_BYTES, discover_selected_files


class DiscoveryAndPackTests(unittest.TestCase):
    def test_discovery_filters_generated_bundles_even_with_include_tests_and_guards_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.py"
            outside.write_text("X = 1\n", encoding="utf-8")
            pkg = base / "pkg"
            (pkg / "tests").mkdir(parents=True)
            (pkg / "sub").mkdir()
            (pkg / "app.py").write_text("A = 1\n", encoding="utf-8")
            (pkg / "distilled.pkg.Jan012026.py").write_text("# old bundle\n", encoding="utf-8")
            (pkg / "tests" / "test_app.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
            (pkg / "sub" / "skip_me.py").write_text("B = 2\n", encoding="utf-8")
            (pkg / "sub" / "glob_skip.py").write_text("C = 3\n", encoding="utf-8")
            (pkg / "sub" / "regex_skip.py").write_text("D = 4\n", encoding="utf-8")
            (pkg / "escape.py").symlink_to(outside)

            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="app.py",
                entry_point_function=None,
                include_tests=True,
                exclude_paths=[Path("sub/skip_me.py")],
                exclude_globs=["sub/glob_*.py"],
                exclude_regexes=[r"regex_skip\.py$"],
            )
            found = [p.resolve().relative_to(pkg.resolve()).as_posix() for p in discover_python_files(cfg)]
            self.assertEqual(found, ["app.py", "tests/test_app.py"])
            self.assertTrue(looks_like_generated_bundle(Path("distilled.foo.Jan012026.txt")))
            self.assertFalse(looks_like_test(Path("distilled.foo.Jan012026.py")))

            with self.assertRaises(ValueError):
                compile_exclude_regexes(["[bad"])
            with self.assertRaises(ValueError):
                exclude_path_prefixes(pkg, [Path("does_not_exist")])
            with self.assertRaises(ValueError):
                exclude_path_prefixes(pkg, [outside])
            # Fallback root allows a path inside fallback_root without crashing
            self.assertEqual(exclude_path_prefixes(pkg, [Path("outside.py")], fallback_root=base), [])

    def test_pack_enforces_size_limit_binary_sniff_secrets_and_declared_resources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            (project / "pyproject.toml").write_text(
                "[project]\n"
                'name = "demo"\n'
                'readme = { file = "GUIDE.txt" }\n'
                'license = { file = "COPYING" }\n'
                'license-files = ["LICENSES/*"]\n\n'
                "[tool.hatch.build]\n"
                'include = ["assets/*.txt"]\n'
                'force-include = { "extra.doc" = "extra.doc" }\n\n'
                "[tool.setuptools.package-data]\n"
                'demo = ["*.schema"]\n',
                encoding="utf-8",
            )
            (project / "GUIDE.txt").write_text("Guide\n", encoding="utf-8")
            (project / "COPYING").write_text("Apache\n", encoding="utf-8")
            (project / "assets").mkdir()
            (project / "assets" / "note.txt").write_text("asset\n", encoding="utf-8")
            (project / "data.schema").write_text("schema\n", encoding="utf-8")
            (project / "huge.json").write_text("x" * (MAX_TEXT_FILE_BYTES + 10), encoding="utf-8")
            (project / "binary.json").write_bytes(b"abc\x00def")
            (project / "latin.json").write_bytes(b"\xff\xfeinvalid")
            (project / ".env.local").write_text("SECRET=1\n", encoding="utf-8")
            (project / ".env.template").write_text("SECRET=\n", encoding="utf-8")
            (project / "cert.pem").write_text("-----BEGIN CERT-----\n", encoding="utf-8")
            (project / "distilled.demo.Jan012026.txt").write_text("old\n", encoding="utf-8")
            (project / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")

            cfg = Config(
                package_root=project,
                package_name="demo",
                entry_point_module="",
                entry_point_function=None,
                include_paths=[project],
            )
            selected = discover_selected_files(cfg)
            bundled_rel = {f.relative_path for f in selected.supplemental_files}
            self.assertIn("GUIDE.txt", bundled_rel)
            self.assertIn("COPYING", bundled_rel)
            self.assertIn("assets/note.txt", bundled_rel)
            self.assertIn("data.schema", bundled_rel)
            self.assertIn(".env.template", bundled_rel)
            self.assertNotIn(".env.local", bundled_rel)
            self.assertNotIn("cert.pem", bundled_rel)
            self.assertNotIn("huge.json", bundled_rel)
            self.assertNotIn("binary.json", bundled_rel)
            self.assertNotIn("latin.json", bundled_rel)
            self.assertNotIn("distilled.demo.Jan012026.txt", bundled_rel)
            skipped_joined = "\n".join(selected.skipped)
            self.assertIn("larger than", skipped_joined)
            self.assertIn("binary or non-UTF-8", skipped_joined)
            self.assertIn("sensitive file excluded by default", skipped_joined)
            self.assertIn("generated distillrepo bundle", skipped_joined)

            # In --git mode, huge.json, .env.local, tests, excluded paths, and escaping symlinks are handled cleanly
            outside = base / "_outside_pack.txt"
            outside.write_text("outside\n", encoding="utf-8")
            (project / "tests").mkdir()
            (project / "tests" / "test_one.py").write_text("def test_one():\n    pass\n", encoding="utf-8")
            (project / "vendor").mkdir()
            (project / "vendor" / "v.py").write_text("V = 1\n", encoding="utf-8")
            (project / "pic.png").write_bytes(b"\x89PNG\r\n")
            (project / "bad_link.txt").symlink_to(outside)
            (project / "dangling.txt").symlink_to(project / "missing_target.txt")
            subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
            subprocess.run(
                ["git", "add", "app.py", "huge.json", ".env.local", "tests", "vendor", "pic.png", "bad_link.txt", "dangling.txt"],
                cwd=project,
                check=True,
            )
            git_cfg = Config(
                package_root=project,
                package_name="demo",
                entry_point_module="",
                entry_point_function=None,
                include_git_tracked=True,
                exclude_paths=[Path("vendor")],
            )
            git_selected = discover_selected_files(git_cfg)
            self.assertEqual([p.name for p in git_selected.python_paths], ["app.py"])
            self.assertEqual(git_selected.supplemental_files, [])
            git_skipped = "\n".join(git_selected.skipped)
            self.assertIn("huge.json: larger than", git_skipped)
            self.assertIn(".env.local: sensitive file excluded by default", git_skipped)
            self.assertIn("pic.png: compiled, binary, or cache suffix", git_skipped)
            self.assertIn("symlink outside root or broken", git_skipped)
            self.assertIn("test files excluded", git_skipped)
            self.assertIn("excluded by --exclude-paths", git_skipped)

            # Non-git directory raises ValueError cleanly
            with tempfile.TemporaryDirectory() as non_git:
                with self.assertRaisesRegex(ValueError, "Not a Git repository"):
                    discover_selected_files(
                        Config(
                            package_root=Path(non_git),
                            package_name="x",
                            entry_point_module="",
                            entry_point_function=None,
                            include_git_tracked=True,
                        )
                    )

    def test_pack_edge_cases_deleted_git_file_filters_makefile_and_bad_pyproject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "pyproject.toml").write_text("[broken\n", encoding="utf-8")
            (project / "Makefile").write_text("all:\n\techo hi\n", encoding="utf-8")
            (project / "notes.md").write_text("# undeclared\n", encoding="utf-8")
            (project / "skip_glob.yaml").write_text("x: 1\n", encoding="utf-8")
            (project / "skip_regex.yaml").write_text("y: 2\n", encoding="utf-8")
            (project / "late_null.yaml").write_bytes(b"a" * 9000 + b"\x00tail")
            cache_dir = project / "__pycache__"
            cache_dir.mkdir()
            (cache_dir / "x.yaml").write_text("cached: 1\n", encoding="utf-8")
            (project / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")

            # Empty and nonexistent include_paths raise ValueError
            with self.assertRaisesRegex(ValueError, "At least one --include-path"):
                discover_selected_files(
                    Config(package_root=project, package_name="p", entry_point_module="", entry_point_function=None, include_paths=[])
                )
            with self.assertRaisesRegex(ValueError, "Included path does not exist"):
                discover_selected_files(
                    Config(package_root=project, package_name="p", entry_point_module="", entry_point_function=None, include_paths=[Path("nope")])
                )

            selected = discover_selected_files(
                Config(
                    package_root=project,
                    package_name="p",
                    entry_point_module="",
                    entry_point_function=None,
                    include_paths=[project],
                    exclude_globs=["skip_glob.*"],
                    exclude_regexes=[r"skip_regex\.yaml$"],
                )
            )
            bundled = {f.relative_path for f in selected.supplemental_files}
            self.assertIn("Makefile", bundled)
            self.assertIn("notes.md", bundled)
            skipped = "\n".join(selected.skipped)
            self.assertIn("excluded directory", skipped)
            self.assertIn("excluded glob", skipped)
            self.assertIn("excluded regex", skipped)
            self.assertIn("late_null.yaml: binary or non-UTF-8", skipped)

            # Explicit test path in --include-path is bundled even without --include-tests
            (project / "tests").mkdir()
            (project / "tests" / "test_demo.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
            explicit_test = discover_selected_files(
                Config(package_root=project, package_name="p", entry_point_module="", entry_point_function=None, include_paths=[Path("tests")])
            )
            self.assertEqual([p.name for p in explicit_test.python_paths], ["test_demo.py"])

            # Valid pyproject with string readme + hatch target artifacts + deleted tracked git file
            (project / "pyproject.toml").write_text(
                '[project]\nname = "p"\nreadme = "README.md"\n\n'
                '[tool.hatch.build.targets.wheel]\nartifacts = ["docs/"]\n',
                encoding="utf-8",
            )
            (project / "README.md").write_text("# Hi\n", encoding="utf-8")
            (project / "deleted.py").write_text("Z = 1\n", encoding="utf-8")
            subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
            subprocess.run(["git", "add", "app.py", "deleted.py", "README.md"], cwd=project, check=True)
            (project / "deleted.py").unlink()
            git_sel = discover_selected_files(
                Config(package_root=project, package_name="p", entry_point_module="", entry_point_function=None, include_git_tracked=True)
            )
            self.assertTrue(any("missing from working tree" in item for item in git_sel.skipped))

            # Explicit include_path honors string readme
            inc_sel = discover_selected_files(
                Config(package_root=project, package_name="p", entry_point_module="", entry_point_function=None, include_paths=[Path("README.md")])
            )
            self.assertEqual([f.relative_path for f in inc_sel.supplemental_files], ["README.md"])


class InProcessCliTests(unittest.TestCase):
    def _run_main(self, argv: list[str], cwd: Path) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        prev_cwd = Path.cwd()
        try:
            os.chdir(cwd)
            with (
                patch.object(sys, "argv", ["distillrepo", *argv]),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                try:
                    code = cli.main()
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
        finally:
            os.chdir(prev_cwd)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_in_process_cli_modes_stdout_inference_and_venv_skipping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            pkg = project / "src" / "demo_pkg"
            pkg.mkdir(parents=True)
            # Fake .venv copy of the same package must NOT confuse _find_module_file
            venv_copy = project / ".venv" / "lib" / "demo_pkg"
            venv_copy.mkdir(parents=True)
            (venv_copy / "__init__.py").write_text("", encoding="utf-8")
            (venv_copy / "cli.py").write_text("def main():\n    pass\n", encoding="utf-8")

            (project / "pyproject.toml").write_text(
                '[project]\nname = "demo-pkg"\nversion = "0.1.0"\n\n'
                '[project.scripts]\ndemo-pkg = "demo_pkg.cli:main"\n',
                encoding="utf-8",
            )
            (pkg / "__init__.py").write_text('"""Demo."""\n', encoding="utf-8")
            (pkg / "cli.py").write_text("from .core import run\n\ndef main():\n    return run()\n", encoding="utf-8")
            (pkg / "core.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            (pkg / "orphan.py").write_text("def orphan():\n    return 2\n", encoding="utf-8")

            # Run with --stdout, --exclude-unreachable, --no-jedi/--no-radon/--no-vulture
            out_file = project / "out.py"
            code, stdout, stderr = self._run_main(
                [
                    str(project),
                    "--output",
                    str(out_file),
                    "--stdout",
                    "--no-jedi",
                    "--no-radon",
                    "--no-vulture",
                    "--no-ruff",
                    "--no-typecheck",
                    "--exclude-unreachable",
                ],
                cwd=project,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("Analyzed: 4 files", stdout)
            self.assertIn("# Distillrepo Review Bundle", stdout)
            self.assertIn("Audit: OK", stdout)
            self.assertNotIn("# FILE: orphan.py", out_file.read_text(encoding="utf-8"))

            # No-arg invocation writes verified full bundle to cwd
            code_noarg, stdout_noarg, stderr_noarg = self._run_main([], cwd=project)
            self.assertEqual(code_noarg, 0, stderr_noarg)
            self.assertIn("Audit: OK", stdout_noarg)
            self.assertIn("Analysis overhead:", stdout_noarg)

            # Mutually exclusive flags error cleanly
            code_err, _, stderr_err = self._run_main(["--git", "--include-path", "src"], cwd=project)
            self.assertNotEqual(code_err, 0)
            self.assertIn("Choose either --git or --include-path", stderr_err)

            code_fn_err, _, stderr_fn_err = self._run_main(
                ["--include-path", "src", "--entry-point-function", "main"], cwd=project
            )
            self.assertNotEqual(code_fn_err, 0)
            self.assertIn("--entry-point-function requires --entry-point-module", stderr_fn_err)

            # Absolute --entry-point-module override
            abs_out = project / "abs.py"
            code_abs, _, stderr_abs = self._run_main(
                [
                    str(project),
                    "--entry-point-module",
                    str((pkg / "core.py").resolve()),
                    "--entry-point-function",
                    "run",
                    "--no-jedi",
                    "--no-radon",
                    "--no-vulture",
                    "--no-ruff",
                    "--no-typecheck",
                    "--output",
                    str(abs_out),
                ],
                cwd=project,
            )
            self.assertEqual(code_abs, 0, stderr_abs)
            self.assertIn("| Entry: core.py:run", abs_out.read_text(encoding="utf-8"))

    def test_in_process_cli_error_paths_syntax_and_no_functions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            pkg = project / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "cli.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            (project / "pyproject.toml").write_text(
                '[project]\nname = "pkg"\n[project.scripts]\npkg = "pkg.cli"\n',
                encoding="utf-8",
            )
            code, _, stderr = self._run_main([str(project)], cwd=project)
            self.assertEqual(code, 2)
            self.assertIn("Unable to parse inferred entry module", stderr)

            (pkg / "cli.py").write_text("X = 1\n", encoding="utf-8")
            code2, _, stderr2 = self._run_main([str(project)], cwd=project)
            self.assertEqual(code2, 2)
            self.assertIn("No top-level functions found", stderr2)

    def test_in_process_cli_package_and_entry_inference_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1. Hatch package inference + library mode (__init__.py)
            p1 = base / "p1"
            (p1 / "custom_src" / "mylib").mkdir(parents=True)
            (p1 / "custom_src" / "mylib" / "__init__.py").write_text("def api():\n    return 1\n", encoding="utf-8")
            (p1 / "pyproject.toml").write_text(
                '[project]\nname = "other-name"\n[tool.hatch.build.targets.wheel]\npackages = ["custom_src/mylib"]\n',
                encoding="utf-8",
            )
            out1 = p1 / "b1.py"
            code1, stdout1, stderr1 = self._run_main(
                [str(p1), "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out1)],
                cwd=p1,
            )
            self.assertEqual(code1, 0, stderr1)
            self.assertIn("Mode: full (library)", stdout1)

            # 2. Single-child package fallback + script without explicit callable (picks run/first fn) + --exclude-paths outside pkg root
            p2 = base / "p2"
            (p2 / "only_pkg").mkdir(parents=True)
            (p2 / "extra").mkdir()
            (p2 / "extra" / "note.txt").write_text("hi\n", encoding="utf-8")
            (p2 / "only_pkg" / "__init__.py").write_text("", encoding="utf-8")
            (p2 / "only_pkg" / "cli.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            (p2 / "pyproject.toml").write_text(
                '[project]\nname = "unrelated"\n[project.scripts]\ntool = "only_pkg.cli"\n',
                encoding="utf-8",
            )
            out2 = p2 / "b2.py"
            code2, _, stderr2 = self._run_main(
                [str(p2), "--exclude-paths", "extra", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out2)],
                cwd=p2,
            )
            self.assertEqual(code2, 0, stderr2)
            self.assertIn("| Entry: cli.py:run", out2.read_text(encoding="utf-8"))

            # 3. Project-root script override + --include-path mode in-process
            p3 = base / "p3"
            (p3 / "src" / "app").mkdir(parents=True)
            (p3 / "scripts").mkdir()
            (p3 / "pyproject.toml").write_text('[project]\nname = "app"\n', encoding="utf-8")
            (p3 / "src" / "app" / "__init__.py").write_text("def work():\n    return 1\n", encoding="utf-8")
            (p3 / "scripts" / "launch.py").write_text("def go():\n    return 2\n", encoding="utf-8")
            out3 = p3 / "b3.py"
            code3, _, stderr3 = self._run_main(
                [str(p3), "--entry-point-module", "scripts/launch.py", "--entry-point-function", "go", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out3)],
                cwd=p3,
            )
            self.assertEqual(code3, 0, stderr3)
            self.assertIn("| Entry: scripts/launch.py:go", out3.read_text(encoding="utf-8"))

            out3_inc = p3 / "b3_inc.txt"
            code3i, stdout3i, stderr3i = self._run_main(
                [str(p3), "--include-path", "src/app", "scripts", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out3_inc)],
                cwd=p3,
            )
            self.assertEqual(code3i, 0, stderr3i)
            self.assertIn("Source selection: selected paths", stdout3i)

            # 4. Empty directory without Python files reports clean error
            p4 = base / "p4"
            p4.mkdir()
            code4, _, stderr4 = self._run_main([str(p4)], cwd=p4)
            self.assertEqual(code4, 2)
            self.assertIn("No Python files found", stderr4)

            # 5. Nonexistent input path & malformed pyproject.toml in-process
            code_missing, _, stderr_missing = self._run_main([str(base / "does_not_exist")], cwd=base)
            self.assertEqual(code_missing, 2)
            self.assertIn("Path does not exist", stderr_missing)

            p5 = base / "p5"
            p5.mkdir()
            (p5 / "pyproject.toml").write_text("[project\nbad", encoding="utf-8")
            code_bad_toml, _, stderr_bad_toml = self._run_main([str(p5)], cwd=p5)
            self.assertEqual(code_bad_toml, 2)
            self.assertIn("Unable to parse", stderr_bad_toml)

            # 6. Direct package dir input, default output_path=None, src/ single-child, __main__.py & first-fn fallback, hotspots + supplemental summary
            p6 = base / "p6"
            (p6 / "src" / "solo").mkdir(parents=True)
            (p6 / "src" / "solo" / "__init__.py").write_text("", encoding="utf-8")
            (p6 / "src" / "solo" / "__main__.py").write_text(
                "def custom_entry(a, b, c, d):\n"
                "    if a:\n"
                "        if b:\n"
                "            if c:\n"
                "                if d:\n"
                "                    return 1\n"
                "    return 0\n",
                encoding="utf-8",
            )
            (p6 / "pyproject.toml").write_text('[project]\nname = "unrelated"\n', encoding="utf-8")
            code6, stdout6, stderr6 = self._run_main(
                [str(p6), "--complexity-threshold", "2", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck"],
                cwd=p6,
            )
            self.assertEqual(code6, 0, stderr6)
            self.assertIn("Top hotspot:", stdout6)

            # Direct package directory input with explicit relative entry override + first-file fallback
            p7 = base / "p7"
            p7.mkdir()
            (p7 / "alpha.py").write_text("def first_fn():\n    return 1\n", encoding="utf-8")
            (p7 / "notes.yaml").write_text("k: v\n", encoding="utf-8")
            code7, stdout7, stderr7 = self._run_main(
                [str(p7), "--entry-point-module", "alpha.py", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck"],
                cwd=p7,
            )
            self.assertEqual(code7, 0, stderr7)
            self.assertIn("Mode: full (application)", stdout7)

            code7_inc, stdout7_inc, stderr7_inc = self._run_main(
                [str(p7), "--include-path", "alpha.py", "notes.yaml", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck"],
                cwd=p7,
            )
            self.assertEqual(code7_inc, 0, stderr7_inc)
            self.assertIn("Supplemental files: 1 bundled", stdout7_inc)

    def test_git_default_excludes_non_code_bulk_and_token_breakdown_sums_to_100(self) -> None:
        import re

        self.assertEqual(cli._percentages_summing_to_100([], 100), [])
        self.assertEqual(cli._percentages_summing_to_100([("a", 0)], 0), [])

        # Unit test directory bucketing and both skew patterns (head outlier + long-tail cluster)
        self.assertEqual(cli._dir_bucket("README.md"), "(root)")
        self.assertEqual(cli._dir_bucket("pkg/core.py"), "pkg")
        self.assertEqual(cli._dir_bucket("pkg/sub/deep/file.py"), "pkg/sub")

        head_entries = [("pkg/huge.py", 25_000, "py")] + [(f"pkg/m{i}.py", 500, "py") for i in range(12)]
        head_dirs = cli._directory_token_buckets(head_entries)
        dist_head, skew_head = cli._token_distribution_summary(
            head_entries, sum(t for _, t, _ in head_entries), head_dirs, 5
        )
        self.assertIn("median 500", dist_head)
        self.assertTrue(any("unusually large file" in s for s in skew_head))

        tail_entries = [(f"pkg/data/d{i}.arff", 1_000, "sup") for i in range(30)] + [
            (f"pkg/src/m{i}.py", 400, "py") for i in range(5)
        ]
        tail_entries.sort(key=lambda item: (-item[1], item[0]))
        tail_dirs = cli._directory_token_buckets(tail_entries)
        _, skew_tail = cli._token_distribution_summary(
            tail_entries, sum(t for _, t, _ in tail_entries), tail_dirs, 5
        )
        self.assertTrue(any("long tail clustered in pkg/data" in s for s in skew_tail))

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "bulkrepo"
            (repo / "sub").mkdir(parents=True)
            for idx in range(6):
                target = repo / ("sub" if idx % 2 else ".") / f"mod_{idx}.py"
                target.write_text(
                    f"def fn_{idx}(x):\n    return x + {idx}\n" * (idx + 2),
                    encoding="utf-8",
                )
            (repo / "README.md").write_text("# Bulk Repo\nSome documentation text.\n", encoding="utf-8")
            (repo / "demo.ipynb").write_text('{"cells": []}\n', encoding="utf-8")
            (repo / "poetry.lock").write_text("[[package]]\nname = 'x'\n", encoding="utf-8")
            (repo / "app.min.js").write_text("function a(){return 1;}\n", encoding="utf-8")
            (repo / "logo.svg").write_text("<svg></svg>\n", encoding="utf-8")
            (repo / "bundle.js.map").write_text('{"version": 3}\n', encoding="utf-8")

            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            # Add an untracked .py file to verify the CLI surfaces a clear notice in Git mode
            (repo / "untracked_wip.py").write_text("def wip():\n    return 0\n", encoding="utf-8")

            out_file = Path(tmp) / "bulk.txt"
            # Inside a Git repo with tracked files, Git mode activates automatically (no --git needed)
            code, stdout, stderr = self._run_main(
                [str(repo), "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out_file)],
                cwd=repo,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("Source selection: git tracked files", stdout)
            self.assertIn("Note: 1 untracked .py file not bundled", stdout)
            self.assertIn("Audit: OK", stdout)

            # --no-git overrides auto-Git and analyzes Python files only
            nogit_file = Path(tmp) / "nogit.py"
            code_ng, stdout_ng, stderr_ng = self._run_main(
                [str(repo), "--no-git", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(nogit_file)],
                cwd=repo,
            )
            self.assertEqual(code_ng, 0, stderr_ng)
            self.assertIn("Source selection: python discovery", stdout_ng)
            self.assertNotIn("README.md", nogit_file.read_text(encoding="utf-8"))

            # --git and --no-git together error cleanly
            code_conflict, _, stderr_conflict = self._run_main(["--git", "--no-git"], cwd=repo)
            self.assertNotEqual(code_conflict, 0)
            self.assertIn("Choose either --git or --no-git", stderr_conflict)

            bundle_text = out_file.read_text(encoding="utf-8")
            self.assertIn("5 non-code bulk files excluded", bundle_text)
            for excluded_name in ("demo.ipynb", "poetry.lock", "app.min.js", "logo.svg", "bundle.js.map"):
                self.assertNotIn(f"# FILE: {excluded_name}", bundle_text)

            # Verify Input token share, directory share & Bundle composition each sum to exactly 100.0%
            self.assertIn("Input token share (100.0%", stdout)
            self.assertIn("Input token share by directory (100.0%", stdout)
            self.assertIn("Token distribution:", stdout)
            self.assertIn("Other 2 files:", stdout)
            self.assertIn("Bundle composition (100.0%", stdout)
            lines = stdout.splitlines()
            for header in (
                "Input token share (100.0%",
                "Input token share by directory (100.0%",
                "Bundle composition (100.0%",
            ):
                start = next(i for i, line in enumerate(lines) if line.startswith(header))
                pcts: list[float] = []
                for line in lines[start + 1 :]:
                    if not line.startswith("  - "):
                        break
                    m = re.search(r"\((\d+\.\d+)%\)$", line)
                    self.assertIsNotNone(m, f"Missing percentage in line: {line}")
                    assert m is not None
                    pcts.append(float(m.group(1)))
                self.assertAlmostEqual(sum(pcts), 100.0, places=1)

    def test_reexported_entrypoint_case_matched_root_and_test_dir_skip(self) -> None:
        from distillrepo.graphs import resolve_entry_function

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1. Re-exported CLI entrypoint via __init__.py (like google.adk.cli:main)
            reexp = base / "reexp_proj"
            (reexp / "src" / "ns" / "cli").mkdir(parents=True)
            (reexp / "pyproject.toml").write_text(
                '[project]\nname = "reexp-proj"\nversion = "0.1.0"\n\n'
                '[project.scripts]\nreexp = "ns.cli:main"\n',
                encoding="utf-8",
            )
            (reexp / "src" / "ns" / "cli" / "__init__.py").write_text(
                "from .impl import main\n", encoding="utf-8"
            )
            (reexp / "src" / "ns" / "cli" / "impl.py").write_text(
                "def helper():\n    return 42\n\ndef main():\n    return helper()\n",
                encoding="utf-8",
            )
            reexp_out = base / "reexp.py"
            code, stdout, stderr = self._run_main(
                [str(reexp), "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(reexp_out)],
                cwd=reexp,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("Audit: OK", stdout)
            reexp_text = reexp_out.read_text(encoding="utf-8")
            self.assertIn("ns.cli.impl:main", reexp_text)
            self.assertIn("ns.cli.impl:helper", reexp_text)

            # Edge cases for resolve_entry_function (missing module, cycle, non-function binding)
            self.assertIsNone(resolve_entry_function({}, "mod", "main"))
            self.assertIsNone(resolve_entry_function({}, "mod", None))
            from distillrepo.models import FileInfo

            cyc_a = FileInfo(
                path=base / "a.py",
                relative_path="a.py",
                module_path="a",
                source="",
                lines=0,
                sloc=0,
                estimated_tokens=0,
                module_docstring=None,
                import_bindings={"main": "b.main"},
            )
            cyc_b = FileInfo(
                path=base / "b.py",
                relative_path="b.py",
                module_path="b",
                source="",
                lines=0,
                sloc=0,
                estimated_tokens=0,
                module_docstring=None,
                import_bindings={"main": "a.main"},
            )
            self.assertIsNone(resolve_entry_function({"a": cyc_a, "b": cyc_b}, "a", "main"))
            cyc_a.import_bindings["main"] = "b"  # module binding, not function
            self.assertIsNone(resolve_entry_function({"a": cyc_a, "b": cyc_b}, "a", "main"))

            # 2. Mixed-case repo folder with lowercase package dir (like GraKeL/grakel)
            mixed = base / "MyPkg"
            (mixed / "mypkg").mkdir(parents=True)
            (mixed / "mypkg" / "__init__.py").write_text("from mypkg.core import run\n", encoding="utf-8")
            (mixed / "mypkg" / "core.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            mixed_out = base / "mixed.py"
            code_m, stdout_m, stderr_m = self._run_main(
                [str(mixed), "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(mixed_out)],
                cwd=mixed,
            )
            self.assertEqual(code_m, 0, stderr_m)
            self.assertIn("Reached from roots: 2, not reached: 0", stdout_m)
            self.assertIn("Audit: OK", stdout_m)

            # 3. Legacy setup.py repo with package dir + test/ dir (both with __init__.py)
            legacy = base / "SMAC-Legacy"
            (legacy / "smac").mkdir(parents=True)
            (legacy / "test").mkdir(parents=True)
            (legacy / "smac" / "__init__.py").write_text("from smac.core import opt\n", encoding="utf-8")
            (legacy / "smac" / "core.py").write_text("def opt():\n    return 1\n", encoding="utf-8")
            (legacy / "test" / "__init__.py").write_text("", encoding="utf-8")
            (legacy / "test" / "test_core.py").write_text("def test_opt():\n    assert True\n", encoding="utf-8")
            legacy_out = base / "legacy.py"
            code_l, stdout_l, stderr_l = self._run_main(
                [str(legacy), "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(legacy_out)],
                cwd=legacy,
            )
            self.assertEqual(code_l, 0, stderr_l)
            self.assertIn("Analyzed: 2 files", stdout_l)
            self.assertIn("Reached from roots: 2, not reached: 0", stdout_l)

            # 4. Architecture mode + SyntaxError + Source-to-Sink CLI summary lines
            arch_proj = base / "arch_proj"
            (arch_proj / "pkg").mkdir(parents=True)
            (arch_proj / "pkg" / "__init__.py").write_text("", encoding="utf-8")
            (arch_proj / "pkg" / "app.py").write_text(
                "import os\nimport subprocess\n\n"
                "def run(items=[]):\n"
                "    val = os.getenv('X')\n"
                "    subprocess.run(['echo', str(val)])\n"
                "    return items\n",
                encoding="utf-8",
            )
            (arch_proj / "pkg" / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
            arch_out = base / "arch.py"
            code_a, stdout_a, stderr_a = self._run_main(
                [str(arch_proj), "--review-mode", "architecture", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(arch_out)],
                cwd=arch_proj,
            )
            self.assertEqual(code_a, 0, stderr_a)
            self.assertIn("Parse errors: 1", stdout_a)
            self.assertIn("Static pre-flags:", stdout_a)
            self.assertIn("Source-to-sink paths:", stdout_a)
            self.assertIn("Compression:", stdout_a)
            self.assertIn("Audit: OK", stdout_a)


if __name__ == "__main__":
    unittest.main()
