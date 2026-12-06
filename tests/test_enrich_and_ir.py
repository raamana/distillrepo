from __future__ import annotations

import builtins
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from distillrepo.api import analyze, bundle, write_outputs
from distillrepo.enrich import apply_pyright, apply_radon_metrics, apply_ruff, detect_unused_candidates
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
            write_ir=False,
            analysis_kind="application",
        )
        return pkg, cfg

    def test_radon_isolates_same_named_methods_across_classes_and_vulture_finds_unused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, cfg = self._sample_project(Path(tmp))
            result = analyze(cfg)
            fi = result.files["pkg.service"]
            # Simple.__init__ must keep complexity 1, NOT inherit Complex.__init__'s complexity
            self.assertEqual(fi.functions["Simple.__init__"].cyclomatic_complexity, 1)
            self.assertGreaterEqual(fi.functions["Complex.__init__"].cyclomatic_complexity, 4)
            # Vulture should flag _never_called_helper when installed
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
            with patch("shutil.which", return_value="/usr/bin/ruff"), patch("subprocess.run", return_value=fake_ok):
                warnings = apply_ruff(res.files, cfg)
            self.assertEqual(warnings, [])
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

    def test_apply_pyright_counts_only_matched_files_and_handles_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg, cfg = self._sample_project(Path(tmp))
            cfg.use_radon = False
            cfg.use_vulture = False
            res = analyze(cfg)
            cfg.use_pyright = True
            service_path = str((pkg / "service.py").resolve())

            with patch("shutil.which", return_value=None):
                warnings, note = apply_pyright(res.files, cfg)
                self.assertTrue(any("Pyright unavailable" in w for w in warnings))
                self.assertEqual(note, "")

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

            def fake_run(cmd, **kwargs):
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="basedpyright 1.29.0\n", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(pyright_json), stderr="")

            with patch("shutil.which", return_value="/usr/bin/basedpyright"), patch("subprocess.run", side_effect=fake_run):
                warnings, note = apply_pyright(res.files, cfg)
            self.assertEqual(warnings, [])
            # Must count ONLY the 1 matched file diagnostic, not the unselected file
            self.assertIn("Diagnostics: 1.", note)
            self.assertIn("Missing-import diagnostics: 1.", note)
            self.assertEqual(len(res.files["pkg.service"].findings), 1)
            self.assertEqual(res.files["pkg.service"].findings[0].symbol, "main")

            with (
                patch("shutil.which", return_value="/usr/bin/basedpyright"),
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["basedpyright"], 60)),
            ):
                warnings, note = apply_pyright(res.files, cfg)
                self.assertTrue(any("timed out" in w for w in warnings))
                self.assertEqual(note, "")

            # Unreadable JSON from pyright + timeout on --version
            bad_json = subprocess.CompletedProcess(["basedpyright"], 1, stdout="{bad", stderr="")
            with patch("shutil.which", return_value="/usr/bin/basedpyright"), patch("subprocess.run", return_value=bad_json):
                warnings, note = apply_pyright(res.files, cfg)
                self.assertTrue(any("unreadable JSON" in w for w in warnings))
                self.assertEqual(note, "")

            def version_timeout(cmd, **kwargs):
                if "--version" in cmd:
                    raise subprocess.TimeoutExpired(cmd, 10)
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"generalDiagnostics": []}), stderr="")

            with patch("shutil.which", return_value="/usr/bin/basedpyright"), patch("subprocess.run", side_effect=version_timeout):
                warnings, note = apply_pyright(res.files, cfg)
                self.assertEqual(warnings, [])
                self.assertIn("unknown", note)

    def test_enrich_resilience_radon_vulture_and_ruff_class_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg, cfg = self._sample_project(Path(tmp))
            (pkg / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            cfg.use_radon = False
            cfg.use_vulture = False
            res = analyze(cfg)

            # Radon skips parse_error files and tolerates cc_visit/mi_visit errors
            cfg.use_radon = True
            with patch("radon.complexity.cc_visit", side_effect=RuntimeError("cc fail")):
                self.assertEqual(apply_radon_metrics(res.files, cfg), [])
            with patch("radon.metrics.mi_visit", side_effect=RuntimeError("mi fail")):
                self.assertEqual(apply_radon_metrics(res.files, cfg), [])

            # Vulture handles runtime failure and filters non-symbol items
            cfg.use_vulture = True
            with patch("vulture.Vulture.scavenge", side_effect=RuntimeError("vulture boom")):
                unused, warns = detect_unused_candidates(res.files, cfg)
                self.assertEqual(unused, [])
                self.assertTrue(any("Vulture failed" in w for w in warns))

            # Ruff empty stdout returns cleanly; class-level & module-level lines resolve properly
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

            # Finding on a @decorator line attributes to the decorated function
            from distillrepo.enrich import _symbol_at_line

            res.files["pkg.service"].functions["_never_called_helper"].decorator_lineno = 18
            self.assertEqual(_symbol_at_line(res.files["pkg.service"], 18), "_never_called_helper")


class ApiAndIrIntegrityTests(unittest.TestCase):
    def test_write_outputs_and_ir_cross_reference_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            (pkg / "sub").mkdir(parents=True)
            (pkg / "__init__.py").write_text("from .sub import work\n", encoding="utf-8")
            (pkg / "sub" / "__init__.py").write_text("from .core import work\n", encoding="utf-8")
            (pkg / "sub" / "core.py").write_text(
                '"""Core worker module."""\n\n'
                "def work(x):\n"
                '    """Run core work with a very long docstring that gets shortened in non-full mode when needed."""\n'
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
                review_mode="review",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=True,
                analysis_kind="application",
            )
            out = write_outputs(cfg)
            self.assertTrue(out["bundle_path"].is_file())
            self.assertIsNotNone(out["ir_dir"])
            self.assertIsInstance(out["artifacts"], dict)
            ir_dir = out["ir_dir"]
            assert ir_dir is not None

            manifest = json.loads((ir_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["repo_name"], "pkg")
            self.assertEqual(set(manifest["analysis"]["enabled_enrichers"]), {"jedi", "radon", "vulture", "ruff", "pyright"})

            symbols = json.loads((ir_dir / "symbols.json").read_text(encoding="utf-8"))
            relationships = json.loads((ir_dir / "relationships.json").read_text(encoding="utf-8"))
            entrypoints = json.loads((ir_dir / "entrypoints.json").read_text(encoding="utf-8"))
            modules = json.loads((ir_dir / "modules.json").read_text(encoding="utf-8"))
            chunks = json.loads((ir_dir / "chunks.json").read_text(encoding="utf-8"))
            summary_md = (ir_dir / "repo_summary.md").read_text(encoding="utf-8")

            symbol_ids = {s["id"] for s in symbols}
            module_ids = {m["id"] for m in modules}
            for sym in symbols:
                for callee in sym["calls"]:
                    self.assertIn(callee, symbol_ids)
                for caller in sym["called_by"]:
                    self.assertIn(caller, symbol_ids)
            for edge in relationships["edges"]:
                if edge["type"] == "calls":
                    self.assertIn(edge["from"], symbol_ids)
                    self.assertIn(edge["to"], symbol_ids)
                elif edge["type"] == "defines":
                    self.assertIn(edge["from"], module_ids)
                    self.assertIn(edge["to"], symbol_ids)
                elif edge["type"] == "imports":
                    self.assertIn(edge["from"], module_ids)
                    self.assertIn(edge["to"], module_ids)

            self.assertEqual(entrypoints[0]["module_path"], "pkg.cli")
            self.assertEqual(entrypoints[0]["id"], "symbol:pkg.cli.main")
            self.assertTrue(len(chunks) >= 1)
            self.assertIn("`pkg.cli:main`", summary_md)

            # Library mode entrypoints + bundle() helper + write_ir=False returns empty dict
            cfg_lib = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="__init__.py",
                entry_point_function=None,
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="library",
            )
            self.assertIn("# Distillrepo Review Bundle", bundle(cfg_lib))
            out_no_ir = write_outputs(cfg_lib)
            self.assertIsNone(out_no_ir["ir_dir"])
            self.assertEqual(out_no_ir["artifacts"], {})

    def test_ir_full_mode_with_hotspots_hub_unused_and_long_docstrings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("from .hub import shared\n", encoding="utf-8")
            (pkg / "hub.py").write_text(
                "def shared(a, b, c, d):\n"
                f'    """{"Very long explanation " * 15}"""\n'
                "    if a:\n"
                "        if b:\n"
                "            if c:\n"
                "                if d:\n"
                "                    return 1\n"
                "    return 0\n\n"
                "def _dead_fn():\n"
                "    return 99\n",
                encoding="utf-8",
            )
            for idx in range(3):
                (pkg / f"u{idx}.py").write_text(
                    f"from .hub import shared\n\ndef call_{idx}():\n    return shared(1, 2, 3, 4)\n",
                    encoding="utf-8",
                )
            # Full-mode IR (unbounded lists, full docstrings) + library entrypoints
            cfg_full = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="__init__.py",
                entry_point_function=None,
                review_mode="full",
                complexity_hotspot_threshold=4,
                use_jedi=False,
                use_radon=False,
                use_vulture=True,
                write_ir=True,
                analysis_kind="library",
            )
            out = write_outputs(cfg_full)
            ir_dir = out["ir_dir"]
            assert ir_dir is not None
            modules = {m["id"]: m for m in json.loads((ir_dir / "modules.json").read_text(encoding="utf-8"))}
            self.assertIn("dependency_hub", modules["module:pkg.hub"]["tags"])
            self.assertIn("hotspot", modules["module:pkg.hub"]["tags"])
            hotspots = json.loads((ir_dir / "hotspots.json").read_text(encoding="utf-8"))
            shared_hotspot = next(h for h in hotspots if h["target"] == "symbol:pkg.hub.shared")
            self.assertEqual(shared_hotspot["score"], out["result"].files["pkg.hub"].functions["shared"].hotspot_score)
            entrypoints = json.loads((ir_dir / "entrypoints.json").read_text(encoding="utf-8"))
            self.assertTrue(any(ep["module_path"] == "pkg" for ep in entrypoints))
            summary_md = (ir_dir / "repo_summary.md").read_text(encoding="utf-8")
            self.assertIn("`pkg.hub:shared`", summary_md)
            self.assertIn("Analysis overhead (estimated tokens):", summary_md)
            symbols = {s["id"]: s for s in json.loads((ir_dir / "symbols.json").read_text(encoding="utf-8"))}
            self.assertIn("hotspot", symbols["symbol:pkg.hub.shared"]["tags"])
            self.assertIn("swallowed_handlers", symbols["symbol:pkg.hub.shared"])
            self.assertIn("findings", modules["module:pkg.hub"])
            # Review mode truncates >160 char docstrings in IR
            cfg_review = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="u0.py",
                entry_point_function=None,
                review_mode="review",
                complexity_hotspot_threshold=4,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=True,
                analysis_kind="application",
            )
            out_rev = write_outputs(cfg_review)
            rev_syms = {s["id"]: s for s in json.loads((out_rev["ir_dir"] / "symbols.json").read_text(encoding="utf-8"))}
            self.assertTrue(rev_syms["symbol:pkg.hub.shared"]["doc"].endswith("..."))
            self.assertEqual(out_rev["result"].root_kinds.get("pkg.u0"), "entry_module")

    def test_analyze_error_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty"
            empty.mkdir()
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
            # Non-python-only selection succeeds with warning
            (empty / "cfg.yaml").write_text("a: 1\n", encoding="utf-8")
            non_py_res = analyze(
                Config(
                    package_root=empty,
                    package_name="empty",
                    entry_point_module="",
                    entry_point_function=None,
                    include_paths=[Path("cfg.yaml")],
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
