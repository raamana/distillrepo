from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from distillrepo.analysis import analyze_files, clean_source, resolve_import_from
from distillrepo.api import analyze
from distillrepo.graphs import render_call_graph
from distillrepo.ir import _build_called_by_index, _symbols_payload
from distillrepo.models import Config


class SourceCleaningTests(unittest.TestCase):
    def test_clean_source_strips_trailing_whitespace_and_collapses_large_blank_runs(self) -> None:
        source = "\n".join(
            [
                "# ===== FILE: generated.py",
                "",
                "",
                "def first():    ",
                "    return 1\t",
                "",
                "",
                "",
                "",
                "def second():",
                "    return 2",
                "",
                "",
                "",
            ]
        )

        header_pattern = Config.__dataclass_fields__["header_strip_pattern"].default
        cleaned = clean_source(source, header_pattern)

        self.assertEqual(
            cleaned,
            "\n".join(
                [
                    "def first():",
                    "    return 1",
                    "",
                    "",
                    "def second():",
                    "    return 2",
                    "",
                ]
            ),
        )


class StaticAnalysisRegressionTests(unittest.TestCase):
    def test_subpackage_init_relative_imports_resolve_inside_subpackage(self) -> None:
        self.assertEqual(resolve_import_from("pkg.sub", 1, "helper", is_package=True), "pkg.sub.helper")
        self.assertEqual(resolve_import_from("pkg.sub", 2, "other", is_package=True), "pkg.other")
        self.assertEqual(resolve_import_from("pkg.sub.mod", 1, "helper", is_package=False), "pkg.sub.helper")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            (root / "sub").mkdir(parents=True)
            (root / "__init__.py").write_text("", encoding="utf-8")
            (root / "other.py").write_text("def bar():\n    return 2\n", encoding="utf-8")
            (root / "sub" / "helper.py").write_text("def foo():\n    return 1\n", encoding="utf-8")
            (root / "sub" / "__init__.py").write_text(
                "from .helper import foo\nfrom ..other import bar\n", encoding="utf-8"
            )
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="__init__.py",
                entry_point_function=None,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files(sorted(root.rglob("*.py")), cfg)
            self.assertEqual(files["pkg.sub"].imports, ["pkg.other", "pkg.sub.helper"])

    def test_nested_classes_and_swallowed_exceptions_and_unread_params(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            body_lines = [
                "class OuterA:",
                "    class Meta:",
                "        def check(self):",
                "            return 1",
                "",
                "class OuterB:",
                "    class Meta:",
                "        def check(self):",
                "            return 2",
                "",
                "def handler_fn(flag, secret):",
                "    local_only = 1",
                "    if flag:",
                "        val = local_only",
                "    else:",
                "        val = secret",
                "    try:",
                "        risky()",
                "    except ValueError:",
                "        pass",
                "    try:",
                "        risky()",
                "    except:",
                "        return 0",
                "    try:",
                "        risky()",
                "    except KeyError:",
                "        raise",
            ]
            body_lines.extend("    filler = 0" for _ in range(30))
            (root / "mod.py").write_text("\n".join(body_lines) + "\n", encoding="utf-8")
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="mod.py",
                entry_point_function=None,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files([root / "mod.py"], cfg)
            fi = files["pkg.mod"]
            self.assertIn("OuterA.Meta.check", fi.functions)
            self.assertIn("OuterB.Meta.check", fi.functions)
            fn = fi.functions["handler_fn"]
            # Swallowed exceptions: except ValueError: pass and bare except, NOT except KeyError: raise
            self.assertEqual(len(fn.swallowed_handlers), 2)
            self.assertTrue(any("except ValueError swallowed" in item for item in fn.swallowed_handlers))
            self.assertTrue(any("bare except" in item for item in fn.swallowed_handlers))
            # Unread notes track parameters only (not local_only or val)
            self.assertTrue(any("secret unread on the if" in item for item in fn.unread_notes))
            self.assertFalse(any("local_only" in item for item in fn.unread_notes))
            self.assertFalse(any("val" in item for item in fn.unread_notes))

    def test_non_utf8_python_file_handled_without_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            latin_file = root / "latin.py"
            latin_file.write_bytes(b"# -*- coding: latin-1 -*-\nLABEL = 'caf\xe9'\n")
            broken_file = root / "broken.py"
            broken_file.write_bytes(b"\xff\xfe\x00\x00not valid python")
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="latin.py",
                entry_point_function=None,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files([latin_file, broken_file], cfg)
            self.assertIsNone(files["pkg.latin"].parse_error)
            self.assertIsNotNone(files["pkg.broken"].parse_error)

    def test_jedi_resolution_targets_methods_not_receivers_and_keeps_ir_consistent(self) -> None:
        try:
            import jedi  # noqa: F401
        except ImportError:
            self.skipTest("jedi not installed")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "__init__.py").write_text("", encoding="utf-8")
            (root / "leaf.py").write_text("def sink(val):\n    return val + 1\n", encoding="utf-8")
            (root / "service.py").write_text(
                "from .leaf import sink\n\n"
                "class Service:\n"
                "    def run(self, x):\n"
                "        return self._step(x)\n\n"
                "    def _step(self, x):\n"
                "        return sink(x)\n",
                encoding="utf-8",
            )
            (root / "cli.py").write_text(
                "from .service import Service\n\n"
                "def main():\n"
                "    svc = Service()\n"
                "    return svc.run(1)\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="cli.py",
                entry_point_function="main",
                review_mode="full",
                use_jedi=True,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            main_calls = res.files["pkg.cli"].functions["main"].resolved_calls
            jedi_targets = [(c.target_module_path, c.target_qualified_name) for c in main_calls if c.resolution_kind == "jedi"]
            self.assertIn(("pkg.service", "Service.run"), jedi_targets)
            # Must not resolve local variable `svc`
            self.assertFalse(any(q and q.endswith(".svc") for _, q in jedi_targets))
            # Multi-step call graph must reach pkg.leaf:sink through Service.run -> Service._step
            call_graph_text = "\n".join(res.call_graph_lines)
            self.assertIn("pkg.service:Service.run", call_graph_text)
            self.assertIn("pkg.service:Service._step", call_graph_text)
            self.assertIn("pkg.leaf:sink", call_graph_text)
            # IR symbol IDs and called_by must match with zero dangling references
            sym_ids = {s["id"] for s in _symbols_payload(res)}
            called_by = _build_called_by_index(res)
            self.assertEqual([k for k in called_by if k not in sym_ids], [])
            self.assertIn("symbol:pkg.leaf.sink", called_by)

    def test_call_graph_deduplicates_diamond_dag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "dag.py").write_text(
                "def leaf():\n    return 1\n\n"
                "def left():\n    return leaf()\n\n"
                "def right():\n    return leaf()\n\n"
                "def main():\n    return left() + right()\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="dag.py",
                entry_point_function="main",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            lines = render_call_graph(res.files, "pkg.dag", "main", max_depth=None)
            text = "\n".join(lines)
            self.assertIn("(see above)", text)


if __name__ == "__main__":
    unittest.main()
