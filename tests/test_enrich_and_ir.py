from __future__ import annotations

import builtins
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from distillrepo.api import analyze, bundle, write_outputs
from distillrepo.enrich import apply_pyright, apply_radon_metrics, apply_ruff, apply_typecheck, detect_unused_candidates
from distillrepo.models import Config


class EnrichTests(unittest.TestCase):
    def _sample_project(self, root: Path) -> tuple[Path, Config]:
        pkg = root / "pkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "service.py").write_text(
            "class Simple:\n"
            "    def __init__(self):\n"
            "        self.x = 1\n\n"
            "class Complex:\n"
            "    def __init__(self, a, b, c):\n"
            "        if a:\n"
            "            if b:\n"
            "                if c:\n"
            "                    self.x = 1\n"
            "                else:\n"
            "                    self.x = 2\n"
            "            else:\n"
            "                self.x = 3\n"
            "        else:\n"
            "            self.x = 4\n\n"
            "def _never_called_helper():\n"
            "    return 42\n\n"
            "def main():\n"
            "    return Simple().x + Complex(1, 2, 3).x\n",
            encoding="utf-8",
        )
        cfg = Config(
            package_root=pkg,
            package_name="pkg",
            entry_point_module="service.py",
            entry_point_function="main",
            use_jedi=False,
            use_radon=True,
            use_vulture=True,
            use_ruff=False,
            use_pyright=False,
            analysis_kind="application",
        )
        return pkg, cfg

    def test_radon_isolates_same_named_methods_across_classes_and_vulture_finds_unused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, cfg = self._sample_project(Path(tmp))
            result = analyze(cfg)
            fi = result.files["pkg.service"]
            self.assertEqual(fi.functions["Simple.__init__"].cyclomatic_complexity, 1)
            self.assertGreaterEqual(fi.functions["Complex.__init__"].cyclomatic_complexity, 4)
            try:
                import vulture  # noqa: F401
            except ImportError:
                self.skipTest("vulture not installed")
            names = {c.name for c in result.unused_candidates}
            self.assertIn("_never_called_helper", names)

    def test_radon_and_vulture_missing_imports_return_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, cfg = self._sample_project(Path(tmp))
            cfg.use_radon = False
            cfg.use_vulture = False
            res = analyze(cfg)
            cfg.use_radon = True
            cfg.use_vulture = True

            real_import = builtins.__import__

            def block_optional(name, *args, **kwargs):
                if name.startswith(("radon", "vulture")):
                    raise ImportError(f"no {name}")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=block_optional):
                radon_warn = apply_radon_metrics(res.files, cfg)
                unused, vulture_warn = detect_unused_candidates(res.files, cfg)
            self.assertTrue(any("Radon unavailable" in w for w in radon_warn))
            self.assertEqual(unused, [])
            self.assertTrue(any("Vulture unavailable" in w for w in vulture_warn))

    def test_apply_ruff_handles_findings_missing_binary_bad_json_errors_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg, cfg = self._sample_project(Path(tmp))
            cfg.use_radon = False
            cfg.use_vulture = False
            res = analyze(cfg)
            cfg.use_ruff = True
            service_path = str((pkg / "service.py").resolve())

            with patch("shutil.which", return_value=None):
                self.assertTrue(any("Ruff unavailable" in w for w in apply_ruff(res.files, cfg)))

            payload = [
                {
                    "filename": service_path,
                    "location": {"row": 19},
                    "code": "F841",
                    "message": "Local variable unused",
                },
                {
                    "filename": "/unrelated/other.py",
                    "location": {"row": 1},
                    "code": "B001",
                    "message": "Ignored outside selected files",
                },
            ]
            fake_ok = subprocess.CompletedProcess(["ruff"], 1, stdout=json.dumps(payload), stderr="")
            with patch("shutil.which", return_value="/usr/bin/ruff"), patch("subprocess.run", return_value=fake_ok) as mock_run:
                warnings = apply_ruff(res.files, cfg)
            self.assertEqual(warnings, [])
            called_cmd = mock_run.call_args[0][0]
            self.assertIn("--ignore", called_cmd)
            self.assertIn("B006,B023,S101", called_cmd)
            self.assertNotIn("TRY003", " ".join(called_cmd))
            self.assertEqual(len(res.files["pkg.service"].findings), 1)
            finding = res.files["pkg.service"].findings[0]
            self.assertEqual((finding.analyzer, finding.rule, finding.symbol), ("ruff", "F841", "_never_called_helper"))

            fake_bad_json = subprocess.CompletedProcess(["ruff"], 0, stdout="{not json", stderr="")
            with patch("shutil.which", return_value="/usr/bin/ruff"), patch("subprocess.run", return_value=fake_bad_json):
                self.assertTrue(any("unreadable JSON" in w for w in apply_ruff(res.files, cfg)))

            fake_crash = subprocess.CompletedProcess(["ruff"], 2, stdout="", stderr="err")
            with patch("shutil.which", return_value="/usr/bin/ruff"), patch("subprocess.run", return_value=fake_crash):
                self.assertTrue(any("Ruff failed" in w for w in apply_ruff(res.files, cfg)))

            with (
                patch("shutil.which", return_value="/usr/bin/ruff"),
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["ruff"], 60)),
            ):
                self.assertTrue(any("timed out" in w for w in apply_ruff(res.files, cfg)))

    def test_apply_typecheck_supports_ty_pyrefly_and_basedpyright(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg, cfg = self._sample_project(Path(tmp))
            cfg.use_radon = False
            cfg.use_vulture = False
            res = analyze(cfg)
            cfg.use_pyright = True
            service_path = str((pkg / "service.py").resolve())

            # 1. Missing all type checkers returns a non-failure note (not an analysis failure)
            with patch("shutil.which", return_value=None):
                warnings, note = apply_typecheck(res.files, cfg)
                self.assertEqual(warnings, [])
                self.assertIn("Type checker not installed", note)

            # 2. basedpyright
            pyright_json = {
                "generalDiagnostics": [
                    {
                        "file": service_path,
                        "range": {"start": {"line": 21}},
                        "rule": "reportGeneralTypeIssues",
                        "message": "Import 'missing_mod' could not be resolved",
                    },
                    {
                        "file": "/outside/unselected.py",
                        "range": {"start": {"line": 0}},
                        "rule": "reportMissingImports",
                        "message": "Import 'other' could not be resolved",
                    },
                ]
            }

            def fake_pyright(cmd, **kwargs):
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="basedpyright 1.29.0\n", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(pyright_json), stderr="")

            def which_basedpyright(name):
                return "/usr/bin/basedpyright" if name == "basedpyright" else None

            with patch("shutil.which", side_effect=which_basedpyright), patch("subprocess.run", side_effect=fake_pyright):
                warnings, note = apply_pyright(res.files, cfg)
            self.assertEqual(warnings, [])
            self.assertIn("Diagnostics: 1.", note)
            self.assertIn("Missing-import diagnostics: 1.", note)
            self.assertEqual(len(res.files["pkg.service"].findings), 1)
            self.assertEqual(res.files["pkg.service"].findings[0].symbol, "main")

            # basedpyright timeout, bad JSON, version timeout
            with (
                patch("shutil.which", side_effect=which_basedpyright),
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["basedpyright"], 60)),
            ):
                warnings, note = apply_typecheck(res.files, cfg)
                self.assertTrue(any("timed out" in w for w in warnings))
                self.assertEqual(note, "")

            bad_json = subprocess.CompletedProcess(["basedpyright"], 1, stdout="{bad", stderr="")
            with patch("shutil.which", side_effect=which_basedpyright), patch("subprocess.run", return_value=bad_json):
                warnings, note = apply_typecheck(res.files, cfg)
                self.assertTrue(any("unreadable JSON" in w for w in warnings))
                self.assertEqual(note, "")

            def version_timeout(cmd, **kwargs):
                if "--version" in cmd:
                    raise subprocess.TimeoutExpired(cmd, 10)
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"generalDiagnostics": []}), stderr="")

            with patch("shutil.which", side_effect=which_basedpyright), patch("subprocess.run", side_effect=version_timeout):
                warnings, note = apply_typecheck(res.files, cfg)
                self.assertEqual(warnings, [])
                self.assertIn("unknown", note)

            # 3. ty (Astral)
            res.files["pkg.service"].findings.clear()
            ty_payload = [
                {
                    "description": "Unresolved import `foo`",
                    "check_name": "unresolved-import",
                    "location": {"path": service_path, "lines": {"begin": 19}},
                },
                {
                    "description": "Outside file",
                    "check_name": "other",
                    "location": {"path": "/outside/x.py", "lines": {"begin": 1}},
                },
            ]

            def which_ty(name):
                return "/usr/bin/ty" if name == "ty" else None

            def fake_ty(cmd, **kwargs):
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="ty 0.1.0\n", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(ty_payload), stderr="")

            with patch("shutil.which", side_effect=which_ty), patch("subprocess.run", side_effect=fake_ty):
                warnings, note = apply_typecheck(res.files, cfg)
            self.assertEqual(warnings, [])
            self.assertIn("ty 0.1.0", note)
            self.assertIn("Diagnostics: 1.", note)
            self.assertIn("Missing-import diagnostics: 1.", note)
            self.assertEqual(res.files["pkg.service"].findings[0].analyzer, "ty")

            with (
                patch("shutil.which", side_effect=which_ty),
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["ty"], 60)),
            ):
                warnings, _ = apply_typecheck(res.files, cfg)
                self.assertTrue(any("ty timed out" in w for w in warnings))
            with (
                patch("shutil.which", side_effect=which_ty),
                patch("subprocess.run", return_value=subprocess.CompletedProcess(["ty"], 1, stdout="{bad", stderr="")),
            ):
                warnings, _ = apply_typecheck(res.files, cfg)
                self.assertTrue(any("ty returned unreadable JSON" in w for w in warnings))
            with (
                patch("shutil.which", side_effect=which_ty),
                patch("subprocess.run", return_value=subprocess.CompletedProcess(["ty"], 0, stdout="", stderr="")),
            ):
                warnings, _ = apply_typecheck(res.files, cfg)
                self.assertEqual(warnings, [])

            # 4. pyrefly (Meta)
            res.files["pkg.service"].findings.clear()
            pyrefly_payload = {
                "errors": [
                    {
                        "path": service_path,
                        "line": 22,
                        "name": "missing-import",
                        "description": "Could not find import `bar`",
                    },
                    {
                        "path": "/outside/y.py",
                        "line": 1,
                        "name": "other",
                        "description": "Ignored",
                    },
                ]
            }

            def which_pyrefly(name):
                return "/usr/bin/pyrefly" if name == "pyrefly" else None

            def fake_pyrefly(cmd, **kwargs):
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="pyrefly 0.2.0\n", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(pyrefly_payload), stderr="")

            with patch("shutil.which", side_effect=which_pyrefly), patch("subprocess.run", side_effect=fake_pyrefly):
                warnings, note = apply_typecheck(res.files, cfg)
            self.assertEqual(warnings, [])
            self.assertIn("pyrefly 0.2.0", note)
            self.assertIn("Diagnostics: 1.", note)
            self.assertEqual(res.files["pkg.service"].findings[0].analyzer, "pyrefly")

            with (
                patch("shutil.which", side_effect=which_pyrefly),
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["pyrefly"], 60)),
            ):
                warnings, _ = apply_typecheck(res.files, cfg)
                self.assertTrue(any("pyrefly timed out" in w for w in warnings))
            with (
                patch("shutil.which", side_effect=which_pyrefly),
                patch("subprocess.run", return_value=subprocess.CompletedProcess(["pyrefly"], 1, stdout="{bad", stderr="")),
            ):
                warnings, _ = apply_typecheck(res.files, cfg)
                self.assertTrue(any("pyrefly returned unreadable JSON" in w for w in warnings))
            with (
                patch("shutil.which", side_effect=which_pyrefly),
                patch("subprocess.run", return_value=subprocess.CompletedProcess(["pyrefly"], 0, stdout="", stderr="")),
            ):
                warnings, _ = apply_typecheck(res.files, cfg)
                self.assertEqual(warnings, [])

    def test_enrich_resilience_radon_vulture_and_ruff_class_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg, cfg = self._sample_project(Path(tmp))
            (pkg / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            cfg.use_radon = False
            cfg.use_vulture = False
            res = analyze(cfg)

            cfg.use_radon = True
            with patch("radon.complexity.cc_visit", side_effect=RuntimeError("cc fail")):
                self.assertEqual(apply_radon_metrics(res.files, cfg), [])
            with patch("radon.metrics.mi_visit", side_effect=RuntimeError("mi fail")):
                self.assertEqual(apply_radon_metrics(res.files, cfg), [])

            cfg.use_vulture = True
            with patch("vulture.Vulture.scavenge", side_effect=RuntimeError("vulture boom")):
                unused, warns = detect_unused_candidates(res.files, cfg)
                self.assertEqual(unused, [])
                self.assertTrue(any("Vulture failed" in w for w in warns))

            cfg.use_ruff = True
            empty_ok = subprocess.CompletedProcess(["ruff"], 0, stdout="", stderr="")
            with patch("shutil.which", return_value="/usr/bin/ruff"), patch("subprocess.run", return_value=empty_ok):
                self.assertEqual(apply_ruff(res.files, cfg), [])

            service_path = str((pkg / "service.py").resolve())
            class_and_mod = [
                {"filename": service_path, "location": {"row": 1}, "code": "B001", "message": "class header"},
                {"filename": service_path, "location": {"row": 999}, "code": "B002", "message": "module level"},
            ]
            ok_findings = subprocess.CompletedProcess(["ruff"], 1, stdout=json.dumps(class_and_mod), stderr="")
            with patch("shutil.which", return_value="/usr/bin/ruff"), patch("subprocess.run", return_value=ok_findings):
                self.assertEqual(apply_ruff(res.files, cfg), [])
            syms = {f.rule: f.symbol for f in res.files["pkg.service"].findings}
            self.assertEqual(syms["B001"], "Simple")
            self.assertEqual(syms["B002"], "")

            from distillrepo.enrich import _symbol_at_line

            res.files["pkg.service"].functions["_never_called_helper"].decorator_lineno = 18
            self.assertEqual(_symbol_at_line(res.files["pkg.service"], 18), "_never_called_helper")


class ApiValidationTests(unittest.TestCase):
    def test_write_outputs_and_bundle_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            (pkg / "sub").mkdir(parents=True)
            (pkg / "__init__.py").write_text("from .sub import work\n", encoding="utf-8")
            (pkg / "sub" / "__init__.py").write_text("from .core import work\n", encoding="utf-8")
            (pkg / "sub" / "core.py").write_text(
                '"""Core worker module."""\n\n'
                "def work(x):\n"
                "    return _helper(x)\n\n"
                "def _helper(v):\n"
                "    return v + 1\n",
                encoding="utf-8",
            )
            (pkg / "cli.py").write_text(
                "from .sub import work\n\ndef main():\n    return work(1)\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="cli.py",
                entry_point_function="main",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            out = write_outputs(cfg)
            self.assertTrue(out["bundle_path"].is_file())
            self.assertFalse((pkg / ".distillrepo").exists())
            self.assertIn("# Distillrepo Review Bundle", bundle(cfg))

    def test_analyze_error_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty"
            empty.mkdir()
            with self.assertRaisesRegex(ValueError, "Unsupported review mode"):
                analyze(
                    Config(
                        package_root=empty,
                        package_name="empty",
                        entry_point_module="cli.py",
                        entry_point_function=None,
                        review_mode="review",
                    )
                )
            with self.assertRaisesRegex(ValueError, "No Python files selected"):
                analyze(
                    Config(
                        package_root=empty,
                        package_name="empty",
                        entry_point_module="cli.py",
                        entry_point_function=None,
                    )
                )
            with self.assertRaisesRegex(ValueError, "No supported files selected"):
                (empty / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n")
                analyze(
                    Config(
                        package_root=empty,
                        package_name="empty",
                        entry_point_module="",
                        entry_point_function=None,
                        include_paths=[Path("img.png")],
                    )
                )
            (empty / "cfg.yaml").write_text("a: 1\n", encoding="utf-8")
            non_py_res = analyze(
                Config(
                    package_root=empty,
                    package_name="empty",
                    entry_point_module="",
                    entry_point_function=None,
                    include_paths=[Path("cfg.yaml")],
                    use_ruff=False,
                    use_pyright=False,
                )
            )
            self.assertTrue(any("No Python files selected" in w for w in non_py_res.warnings))

            (empty / "mod.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Entry module not found"):
                analyze(
                    Config(
                        package_root=empty,
                        package_name="empty",
                        entry_point_module="missing.py",
                        entry_point_function=None,
                    )
                )
            with self.assertRaisesRegex(ValueError, "Entry module is required|entry module is required"):
                analyze(
                    Config(
                        package_root=empty,
                        package_name="empty",
                        entry_point_module="",
                        entry_point_function="ok",
                        include_paths=[Path("mod.py")],
                    )
                )
            with self.assertRaisesRegex(ValueError, "Entry function not found"):
                analyze(
                    Config(
                        package_root=empty,
                        package_name="empty",
                        entry_point_module="mod.py",
                        entry_point_function="missing_fn",
                    )
                )


if __name__ == "__main__":
    unittest.main()
