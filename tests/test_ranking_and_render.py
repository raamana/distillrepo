from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from distillrepo.api import analyze
from distillrepo.models import Config, FileInfo, Finding, FunctionInfo, SupplementalFile
from distillrepo.ranking import assign_inclusion_modes, collect_hotspots, generate_observations, score_files
from distillrepo.render import render_bundle


class RankingAndBudgetRenderTests(unittest.TestCase):
    def _build_multi_module_package(self, root: Path) -> Path:
        pkg = root / "pkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text('"""Root package."""\nfrom .cli import main\n', encoding="utf-8")
        # Parser boilerplate function should be dampened vs real business logic hotspot
        (pkg / "cli.py").write_text(
            "from .core import process\n"
            "from .cycle_a import ping\n\n"
            "def build_parser(parser):\n"
            "    parser.add_argument('--a')\n"
            "    parser.add_argument('--b')\n"
            "    parser.set_defaults(x=1)\n"
            "    if True:\n"
            "        if True:\n"
            "            if True:\n"
            "                if True:\n"
            "                    return parser\n\n"
            "def main():\n"
            "    return process(1, 2, 3, 4) + ping()\n",
            encoding="utf-8",
        )
        (pkg / "core.py").write_text(
            "def process(a, b, c, d):\n"
            '    """Complex business logic."""\n'
            "    total = 0\n"
            "    if a and b:\n"
            "        total += 1\n"
            "    elif c or d:\n"
            "        total += 2\n"
            "    for i in range(a):\n"
            "        if i % 2 == 0:\n"
            "            total += i\n"
            "        elif i % 3 == 0:\n"
            "            total -= i\n"
            "        else:\n"
            "            total += 1\n"
            "    if total > 10:\n"
            "        if a > 5:\n"
            "            if b > 5:\n"
            "                return total\n"
            "    try:\n"
            "        return total // a\n"
            "    except ZeroDivisionError:\n"
            "        raise ValueError('bad')\n",
            encoding="utf-8",
        )
        (pkg / "cycle_a.py").write_text(
            "from .cycle_b import pong\n\ndef ping():\n    return pong()\n",
            encoding="utf-8",
        )
        (pkg / "cycle_b.py").write_text(
            "from .cycle_a import ping\n\ndef pong():\n    return 1\n",
            encoding="utf-8",
        )
        for index in range(7):
            (pkg / f"extra_{index}.py").write_text(
                f"def extra_{index}(x):\n    return x + {index}\n",
                encoding="utf-8",
            )
        return pkg

    def test_ranking_hotspots_boilerplate_dampening_and_all_inclusion_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = self._build_multi_module_package(Path(tmp))
            for mode in ("review", "architecture", "hotspots", "entrypath", "budgeted", "concat", "plain_concat", "full"):
                cfg = Config(
                    package_root=pkg,
                    package_name="pkg",
                    entry_point_module="cli.py",
                    entry_point_function="main",
                    review_mode=mode,
                    complexity_hotspot_threshold=6,
                    use_jedi=False,
                    use_radon=False,
                    use_vulture=False,
                    write_ir=False,
                    analysis_kind="application",
                    include_unreachable=(mode != "budgeted"),
                )
                res = analyze(cfg)
                self.assertEqual(res.cycles, [["pkg.cycle_a", "pkg.cycle_b"]])
                process_score = res.files["pkg.core"].functions["process"].hotspot_score
                parser_score = res.files["pkg.cli"].functions["build_parser"].hotspot_score
                self.assertGreater(process_score, parser_score)
                self.assertTrue(any("Import cycles detected: 1." in obs for obs in res.observations))
                self.assertTrue(any("Not reached from root set:" in obs for obs in res.observations))
                rendered = render_bundle(res)
                self.assertTrue(len(rendered) > 0)

            self.assertEqual(generate_observations({}, [], []), [])

    def test_budgets_degrade_modes_and_render_findings_warnings_and_plain_concat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = self._build_multi_module_package(Path(tmp))
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="cli.py",
                entry_point_function="main",
                review_mode="review",
                max_tokens=180,
                max_files=3,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            res.semantic_note = "Semantic index: basedpyright 1.29.0. Diagnostics: 1."
            res.warnings.append("Sample analyzer warning")
            res.supplemental_skipped.append("big.bin: binary or non-UTF-8")
            res.files["pkg.core"].findings.append(
                Finding(
                    path="core.py",
                    line=20,
                    symbol="process",
                    analyzer="ruff",
                    rule="TRY003",
                    text="Avoid specifying long messages outside exception class",
                    evidence="STATIC",
                )
            )
            bundle = render_bundle(res)
            included = [fi for fi in res.files.values() if fi.inclusion_mode != "excluded"]
            self.assertLessEqual(len(included), 3)
            self.assertIn("# Analyzer Findings [STATIC]", bundle)
            self.assertIn("ruff TRY003 core.py:process L20", bundle)
            self.assertIn("# Analysis Failures", bundle)
            self.assertIn("Sample analyzer warning", bundle)
            self.assertIn("# Skipped Supplemental Files", bundle)
            self.assertIn("# Semantic index: basedpyright", bundle)
            # Summary/signature files retain # RAISES / # HANDLERS when body is elided
            if res.files["pkg.core"].inclusion_mode in {"summary", "signature"}:
                self.assertIn("# RAISES", bundle)
                self.assertIn("# HANDLERS", bundle)

            # Budget of 1 char excludes all files cleanly -> "# No files included."
            tiny_cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="cli.py",
                entry_point_function="main",
                review_mode="review",
                max_chars=1,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            tiny_bundle = render_bundle(analyze(tiny_cfg))
            self.assertIn("# No files included.", tiny_bundle)

            # plain_concat with supplemental files and all-excluded case
            plain_cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="cli.py",
                entry_point_function="main",
                review_mode="plain_concat",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
                include_unreachable=False,
            )
            plain_res = analyze(plain_cfg)
            plain_res.supplemental_files.append(
                SupplementalFile(
                    path=pkg / "notes.txt",
                    relative_path="notes.txt",
                    text="hello supplemental\n",
                    size_bytes=19,
                    estimated_tokens=5,
                )
            )
            plain_bundle = render_bundle(plain_res)
            self.assertIn("hello supplemental", plain_bundle)
            self.assertNotIn("def extra_0", plain_bundle)

            for fi in plain_res.files.values():
                fi.inclusion_mode = "excluded"
            plain_res.supplemental_files.clear()
            self.assertEqual(render_bundle(plain_res), "")

    def test_two_file_bundle_clamps_midpoint_before_last_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "small.py").write_text("def a():\n    return 1\n", encoding="utf-8")
            (pkg / "large.py").write_text(
                "from .small import a\n" + "\n".join(f"X{i} = {i}" for i in range(60)) + "\ndef b():\n    return a()\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="large.py",
                entry_point_function="b",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            bundle = render_bundle(analyze(cfg))
            midpoint_idx = bundle.index("# Midpoint")
            closing_idx = bundle.index("# Closing Index")
            # At least one # FILE: block must appear between # Midpoint and # Closing Index
            self.assertIn("# FILE:", bundle[midpoint_idx:closing_idx])

    def test_render_max_chars_max_lines_docstrings_empty_map_and_entry_targets(self) -> None:
        from distillrepo.ranking import _entry_call_targets

        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "docs.py").write_text(
                '"""\n\nFirst paragraph of module doc.\n\nSecond paragraph ignored.\n"""\n\n'
                "class Box:\n"
                "    def open(self):\n"
                f'        """{"Long method docstring " * 10}"""\n'
                "        return 1\n\n"
                "def helper():\n"
                '    """Short doc."""\n'
                "    return 2\n",
                encoding="utf-8",
            )
            (pkg / "entry.py").write_text(
                "from .docs import Box, helper\n\n"
                "class App:\n"
                "    def start(self):\n"
                "        return Box().open() + helper()\n",
                encoding="utf-8",
            )
            # Test max_lines and max_chars budget enforcement + summary method docstrings + short_doc truncation
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="entry.py",
                entry_point_function=None,
                review_mode="architecture",
                max_chars=500,
                max_lines=40,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            rendered = render_bundle(res)
            self.assertIn("| Entry: entry.py", rendered)
            self.assertIn('"""Long method docstring', rendered)
            self.assertIn('..."""', rendered)

            # _entry_call_targets handles short method name, missing module, and missing function
            self.assertEqual(_entry_call_targets(res.files, "pkg.entry", "start"), {"pkg.docs"})
            self.assertEqual(_entry_call_targets(res.files, "pkg.missing", "start"), set())
            self.assertEqual(_entry_call_targets(res.files, "pkg.entry", "missing_fn"), set())

            # Budgeted mode excludes unreachable files
            (pkg / "unused.py").write_text("def never():\n    return 0\n", encoding="utf-8")
            cfg_budget = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="entry.py",
                entry_point_function=None,
                review_mode="budgeted",
                include_unreachable=True,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                write_ir=False,
                analysis_kind="application",
            )
            res_b = analyze(cfg_budget)
            self.assertEqual(res_b.files["pkg.unused"].inclusion_mode, "excluded")

            # Empty files bundle renders "- none" for Repo Map and Observations
            empty_dir = Path(tmp) / "only_yaml"
            empty_dir.mkdir()
            (empty_dir / "a.yaml").write_text("k: 1\n", encoding="utf-8")
            empty_res = analyze(
                Config(
                    package_root=empty_dir,
                    package_name="only_yaml",
                    entry_point_module="",
                    entry_point_function=None,
                    include_paths=[Path("a.yaml")],
                    review_mode="full",
                )
            )
            empty_bundle = render_bundle(empty_res)
            self.assertIn("# Repo Map\n- none", empty_bundle)
            self.assertIn("# Observations [HEURISTIC]\n- none", empty_bundle)


if __name__ == "__main__":
    unittest.main()
