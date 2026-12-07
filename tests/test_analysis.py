from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from distillrepo.analysis import analyze_files, compact_python_source, normalize_source_whitespace, resolve_import_from
from distillrepo.api import analyze
from distillrepo.graphs import render_call_graph
from distillrepo.models import Config


class SourceCleaningTests(unittest.TestCase):
    def test_normalize_source_whitespace_strips_trailing_and_collapses_large_blank_runs(self) -> None:
        lines = [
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
        cleaned = normalize_source_whitespace(lines)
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

    def test_compact_python_source_docstrings_comments_tables_and_edge_cases(self) -> None:
        big_dict_items = ",\n".join(f'    "key_{i:03d}": "value_payload_for_testing_table_{i:03d}"' for i in range(45))
        big_list_items = ",\n".join(f'    "list_payload_item_number_{i:03d}_padding"' for i in range(45))
        big_tuple_items = ",\n".join(f'    "tuple_payload_item_number_{i:03d}_padding"' for i in range(45))
        big_set_items = ",\n".join(f'    "set_payload_item_number_{i:03d}_padding"' for i in range(45))
        src = (
            "#!/usr/bin/env python3\r\n"
            "# -*- coding: utf-8 -*-\r\n"
            "# Copyright 2026 Example Corp. Licensed under Apache 2.0.\r\n"
            '"""\r\n'
            "Module overview sentence. Extra detail that should be omitted.\r\n\r\n"
            "Args:\r\n"
            "    nothing: detailed notes.\r\n"
            '"""\r\n\r\n\r\n'
            "# Regular narration comment to drop\r\n"
            "def keep_single_line() -> int:\r\n"
            '    """Already concise single-line docstring."""\r\n'
            "    # TODO: check edge case\r\n"
            "    # FIXME: handle timeout\r\n"
            "    x = 1  # type: ignore[assignment]\r\n"
            "    y = 2  # noqa: F841\r\n"
            "    z = 3  # plain inline comment\r\n"
            "    return x + z\r\n\r\n"
            "def drop_non_sentence_doc():\r\n"
            '    """\r\n'
            "    incomplete fragment without terminal punctuation\r\n"
            "    and more lines\r\n"
            '    """\r\n'
            "    return 7\r\n\r\n"
            "class OnlyDoc:\r\n"
            '    """\r\n'
            "    non sentence sole docstring\r\n"
            '    """\r\n\r\n'
            "def backslash_doc():\r\n"
            '    r"""\r\n'
            r"    Match \d+ tokens cleanly." "\r\n"
            "    Extra line.\r\n"
            '    """\r\n'
            "    return 1\r\n\r\n"
            'def inline_doc(): """Keep inline."""\r\n\r\n'
            "MULTILINE = '''\r\n"
            "# not a comment\r\n\r\n\r\n"
            "kept blank lines inside string\r\n"
            "'''\r\n\r\n"
            f"BIG_DICT = {{\n{big_dict_items}\n}}\n"
            f"BIG_LIST = [\n{big_list_items}\n]\n"
            f"BIG_TUPLE = (\n{big_tuple_items}\n)\n"
            f"BIG_SET = {{\n{big_set_items}\n}}\n"
            "DYNAMIC = [keep_single_line() for _ in range(50)]\n"
        )
        lines, line_map = compact_python_source(src)
        text = "\n".join(lines)
        self.assertIn("#!/usr/bin/env python3", text)
        self.assertIn("# -*- coding: utf-8 -*-", text)
        self.assertNotIn("Copyright 2026", text)
        self.assertNotIn("Regular narration comment", text)
        self.assertNotIn("plain inline comment", text)
        self.assertIn('"""Module overview sentence."""', text)
        self.assertNotIn("Extra detail that should be omitted", text)
        self.assertIn('"""Already concise single-line docstring."""', text)
        self.assertIn("# TODO: check edge case", text)
        self.assertIn("# FIXME: handle timeout", text)
        self.assertIn("# type: ignore[assignment]", text)
        self.assertIn("# noqa: F841", text)
        self.assertNotIn("incomplete fragment", text)
        self.assertIn("class OnlyDoc:\n    pass", text)
        self.assertIn("'Match \\\\d+ tokens cleanly.'", text)
        self.assertIn('def inline_doc(): """Keep inline."""', text)
        self.assertIn("# not a comment\n\n\nkept blank lines inside string", text)
        self.assertIn('"__distill_omitted__": 42', text)
        self.assertIn('"__distill_omitted__:42"', text)
        self.assertIn("DYNAMIC = [keep_single_line() for _ in range(50)]", text)
        self.assertTrue(line_map)

        # Edge cases: empty, comment-only, syntax error, no trailing newline,
        # blank-only/short docstrings, unary constants, comments inside folded table
        self.assertEqual(compact_python_source("")[0], [""])
        self.assertEqual(compact_python_source("# only boilerplate license\n")[0], [""])
        bad_lines, _ = compact_python_source("def broken(:\n    pass\n")
        self.assertEqual(bad_lines, ["def broken(:", "    pass"])
        # No trailing newline, empty docstring, too-short docstring, unary negative in folded dict with inner comment
        neg_items = "\n".join(
            f'    "neg_key_{i:03d}": -{i},  # inner comment {i}' for i in range(45)
        )
        non_const_items = ",\n".join(f'    "nc_key_{i:03d}": f({i})' for i in range(45))
        edge_src = (
            "def f(x):\n"
            '    """\n\n    """\n'
            "    return x\n"
            "def g():\n"
            '    """\n'
            "    Hi.\n"
            '    """\n'
            "    return 1\n"
            f"NEG_TABLE = {{\n{neg_items}\n}}\n"
            f"NON_CONST = {{\n{non_const_items}\n}}\n"
            "TAIL = 1"
        )
        edge_lines, _ = compact_python_source(edge_src)
        edge_text = "\n".join(edge_lines)
        self.assertIn('"__distill_omitted__": 42', edge_text)
        self.assertNotIn("inner comment", edge_text)
        self.assertIn("f(0)", edge_text)
        self.assertTrue(edge_text.endswith("TAIL = 1"))

        # Consecutive bare string literals (Sphinx-Gallery style): must not drop body[0] and promote body[1]
        sphinx_src = '"""\n====\nBanner\n====\n"""\n"""\nSecond bare string literal.\n"""\nx = 1\n'
        sphinx_lines, _ = compact_python_source(sphinx_src)
        self.assertEqual(len(__import__("ast").parse("\n".join(sphinx_lines)).body), 3)

        # Multi-line f-strings (Python 3.12+ FSTRING_START/FSTRING_END): preserve trailing spaces and blank lines inside
        fstr_src = 'x = 1\nS = f"""\nSELECT   \n\n\n  {x}  \n"""\n'
        fstr_lines, _ = compact_python_source(fstr_src)
        self.assertIn("SELECT   \n\n\n  {x}  ", "\n".join(fstr_lines))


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
                use_ruff=False,
                use_pyright=False,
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
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            lines = render_call_graph(res.files, "pkg.dag", "main", max_depth=None)
            text = "\n".join(lines)
            self.assertIn("(see above)", text)


if __name__ == "__main__":
    unittest.main()
