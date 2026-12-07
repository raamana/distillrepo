from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from hypothesis import given, settings
from hypothesis import strategies as st

from distillrepo import audit_bundle, cli
from distillrepo.api import analyze, write_outputs
from distillrepo.models import Config
from distillrepo.render import render_bundle

REPO_ROOT = Path(__file__).resolve().parents[1]


class DogfoodingAndAuditorTests(unittest.TestCase):
    def test_self_dogfooding_full_bundle_and_ir_pass_independent_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "self_bundle.py"
            cfg = Config(
                package_root=REPO_ROOT / "src" / "distillrepo",
                package_name="distillrepo",
                entry_point_module="cli.py",
                entry_point_function="main",
                output_path=out_path,
                review_mode="full",
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            rendered1 = render_bundle(res)
            rendered2 = render_bundle(analyze(cfg))
            # Byte-for-byte determinism across independent runs
            self.assertEqual(rendered1, rendered2)

            report = audit_bundle(rendered1, cfg.package_root)
            self.assertTrue(report.ok, f"Audit failed: {report.issues}")
            self.assertEqual(report.files_checked, len(res.files))
            self.assertGreater(report.symbols_checked, 150)

            # Every resolved call target must exist; every FunctionInfo.module_path must match its FileInfo
            for mod, fi in res.files.items():
                for fn in fi.functions.values():
                    self.assertEqual(fn.module_path, mod)
                    for rc in fn.resolved_calls:
                        if rc.target_module_path and rc.target_qualified_name:
                            self.assertIn(rc.target_module_path, res.files)
                            self.assertIn(rc.target_qualified_name, res.files[rc.target_module_path].functions)
            # Zero false-positive static pre-flags on distillrepo itself
            all_flags = [
                (fi.relative_path, fn.qualified_name, flag)
                for fi in res.files.values()
                for fn in fi.functions.values()
                for flag in fn.pre_flags
            ]
            self.assertEqual(all_flags, [])

    def test_self_dogfooding_git_mode_audit_and_bounds(self) -> None:
        cfg = Config(
            package_root=REPO_ROOT,
            package_name="distillrepo",
            module_root=REPO_ROOT / "src" / "distillrepo",
            entry_point_module="",
            entry_point_function=None,
            review_mode="full",
            include_git_tracked=True,
            use_ruff=False,
            use_pyright=False,
            analysis_kind="selected_files",
        )
        res = analyze(cfg)
        rendered = render_bundle(res)
        report = audit_bundle(rendered, REPO_ROOT)
        self.assertTrue(report.ok, f"Git-mode audit failed: {report.issues}")
        # Import forest must stay linear (not O(N^2))
        self.assertLessEqual(len(res.import_tree_lines), len(res.files) * 4)
        self.assertNotIn("# SUBSYSTEM: distillrepo.src", rendered)
        # Inferred call graph is populated (not n/a) and boundaries are surfaced
        self.assertIn("distillrepo.cli:main", "\n".join(res.call_graph_lines))
        self.assertIn("# Boundaries & Sinks [HEURISTIC]", rendered)
        self.assertIn("subprocess.run", rendered)

    def test_auditor_detects_tampered_source_spans_headers_secrets_and_preflags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "a.py").write_text("from .b import helper\n\ndef main():\n    return helper()\n", encoding="utf-8")
            (pkg / "b.py").write_text("def helper():\n    return 42\n", encoding="utf-8")
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="a.py",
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
            bundle_text = out["bundle_path"].read_text(encoding="utf-8")

            # Clean bundle passes
            clean_report = audit_bundle(bundle_text, pkg)
            self.assertTrue(clean_report.ok, clean_report.issues)

            # Unstructured text fails header check
            bad_header = audit_bundle("def helper():\n    return 42\n", pkg)
            self.assertFalse(bad_header.ok)
            self.assertTrue(any("missing '# Distillrepo Review Bundle'" in i for i in bad_header.issues))

            # 1. Tampered source body in compact full mode
            tampered_src = bundle_text.replace("return 42", "return 99")
            r_src = audit_bundle(tampered_src, pkg)
            self.assertFalse(r_src.ok)
            self.assertTrue(any("AST mismatch" in i for i in r_src.issues))

            # 1b. Verbatim mode detects raw source mismatch
            cfg_verbatim = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="a.py",
                entry_point_function="main",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
                compact=False,
            )
            verbatim_text = write_outputs(cfg_verbatim)["bundle_path"].read_text(encoding="utf-8")
            self.assertTrue(audit_bundle(verbatim_text, pkg).ok)
            r_vsrc = audit_bundle(verbatim_text.replace("return 42", "return 99"), pkg)
            self.assertFalse(r_vsrc.ok)
            self.assertTrue(any("Source mismatch" in i for i in r_vsrc.issues))

            # 2. Tampered Repo Map symbol + Closing Index / Midpoint disagreement
            tampered_sym = bundle_text.replace("b.py:helper", "b.py:renamed", 1)
            r_sym = audit_bundle(tampered_sym, pkg)
            self.assertFalse(r_sym.ok)
            self.assertTrue(any("not found on disk" in i for i in r_sym.issues))
            self.assertTrue(any("disagree" in i for i in r_sym.issues))

            # 3. Missing symbol on disk in Repo Map
            fake_sym = bundle_text.replace("# Repo Map\n", "# Repo Map\n- b.py:ghost refs=0 | def ghost()\n")
            r_ghost = audit_bundle(fake_sym, pkg)
            self.assertFalse(r_ghost.ok)
            self.assertTrue(any("not found on disk" in i for i in r_ghost.issues))

            # 4. Asymmetric IMPORTS / IMPORTED BY headers
            asym = bundle_text.replace("# IMPORTED BY: pkg.a", "# IMPORTED BY: none")
            r_asym = audit_bundle(asym, pkg)
            self.assertFalse(r_asym.ok)
            self.assertTrue(any("Asymmetric import headers" in i for i in r_asym.issues))

            # 5. Sensitive file leaked into bundle
            (pkg / ".env").write_text("TOKEN=abc\n", encoding="utf-8")
            leaked = bundle_text.replace("# FILE: b.py", "# FILE: .env")
            r_leak = audit_bundle(leaked, pkg)
            self.assertFalse(r_leak.ok)
            self.assertTrue(any("Sensitive file leaked" in i for i in r_leak.issues))

            # 6. Pre-flag line out of range + missing file in pre-flag
            bad_pf = bundle_text.replace(
                "# Repo Map\n",
                "# Static Pre-Flags [STATIC]\n- b.py:helper L999: fake flag\n- ghost.py:fn L1: missing\n\n# Repo Map\n",
            )
            r_pf = audit_bundle(bad_pf, pkg)
            self.assertFalse(r_pf.ok)
            self.assertTrue(any("Pre-flag line out of range" in i for i in r_pf.issues))
            self.assertTrue(any("Pre-flag path outside root or missing" in i for i in r_pf.issues))

            # 7. Structural defects: missing Review Notes, misplaced Midpoint, missing MODULE/MODE, missing disk path
            broken_struct = (
                bundle_text.replace("# Review Notes", "# Other Notes")
                .replace("# MODULE: pkg.a\n", "")
                .replace("# MODE: full\n", "", 1)
                .replace("# FILE: a.py", "# FILE: nonexistent.py")
                .replace("- a.py:main", "- nonexistent.py:main")
            )
            r_struct = audit_bundle(broken_struct, pkg)
            self.assertFalse(r_struct.ok)
            joined_s = "\n".join(r_struct.issues)
            self.assertIn("Expected exactly 1 '# Review Notes'", joined_s)
            self.assertIn("Missing # MODULE header", joined_s)
            self.assertIn("Missing # MODE header", joined_s)
            self.assertIn("outside root or missing", joined_s)

            # 8. Unexpected Midpoint on 1-file bundle & Midpoint after last file on 2-file bundle
            one_file_bad = (
                "# Distillrepo Review Bundle\n"
                "# Package: pkg | Mode: full | Entry: b.py:helper | Files: 1\n"
                "# Start Here\n# Hotspots [HEURISTIC]\n- none\n# Cycles [OBSERVED]\n- none\n"
                "# Repo Map\n- b.py:helper refs=0 | def helper()\n"
                "# Source\n# FILE: b.py\n# MODULE: pkg.b\n# MODE: full\n# IMPORTS: none\n# IMPORTED BY: none\n\n"
                "def helper():\n    return 42\n\n# Midpoint\n- b.py:helper\n"
                "# Closing Index\n- b.py:helper\n# Review Notes\n"
            )
            r_one = audit_bundle(one_file_bad, pkg)
            self.assertTrue(any("Unexpected # Midpoint" in i for i in r_one.issues))

            # Midpoint placed after last file on 2-file bundle
            lines_no_mid = [l for l in bundle_text.splitlines() if l != "# Midpoint"]
            closing_i = lines_no_mid.index("# Closing Index")
            lines_bad_mid = [*lines_no_mid[:closing_i], "# Midpoint", *lines_no_mid[closing_i:]]
            r_bad_mid = audit_bundle("\n".join(lines_bad_mid), pkg)
            self.assertTrue(any("not placed strictly between" in i for i in r_bad_mid.issues))

            # CLI verifies by default and exits non-zero if audit_bundle reports issues
            fake_fail = type("R", (), {"ok": False, "issues": ["tampered"], "files_checked": 1, "symbols_checked": 1})()
            stderr_buf = io.StringIO()
            stdout_buf = io.StringIO()
            with (
                patch("distillrepo.cli.audit_bundle", return_value=fake_fail),
                patch.object(
                    sys,
                    "argv",
                    ["distillrepo", str(pkg), "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(Path(tmp) / "v.py")],
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main()
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn("audit failed", stderr_buf.getvalue())

    def test_compact_mode_ast_auditor_verifies_folding_and_catches_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            dict_body = ",\n".join(f'    "k{i:03d}": "payload_value_for_dict_{i:03d}"' for i in range(45))
            list_body = ",\n".join(f'    "payload_value_for_list_{i:03d}"' for i in range(45))
            tuple_body = ",\n".join(f'    "payload_value_for_tuple_{i:03d}"' for i in range(45))
            set_body = ",\n".join(f'    "payload_value_for_set_{i:03d}"' for i in range(45))
            (pkg / "data.py").write_text(
                "# License boilerplate header\n"
                '"""\n'
                "Data tables module. Extra details.\n\n"
                "Long explanation.\n"
                '"""\n'
                f"D = {{\n{dict_body}\n}}\n"
                f"L = [\n{list_body}\n]\n"
                f"T = (\n{tuple_body}\n)\n"
                f"S = {{\n{set_body}\n}}\n"
                "DYN = {'a': compute(1), 'b': compute(2), 'c': compute(3), 'd': compute(4)}\n"
                "DYN_L = [compute(1), compute(2), compute(3), compute(4)]\n"
                "NEG = [" + ", ".join(str(-i) for i in range(500)) + "]\n"
                "class EmptyDoc:\n"
                '    """\n'
                "    non sentence body\n"
                '    """\n'
                "class KeptSoleDoc:\n"
                '    """\n'
                "    Complete sole summary.\n\n"
                "    Extra lines.\n"
                '    """\n'
                "def long_with_trailing_comment(x: int) -> int:\n"
                + "".join(f"    x += {i}\n" for i in range(42))
                + "    return x\n"
                + "    # trailing boilerplate inside function span\n"
                "def compute(x: int) -> int:\n"
                "    # ordinary comment\n"
                "    val = 1  # type: ignore[assignment]\n"
                "    return x + val\n",
                encoding="utf-8",
            )
            (pkg / "main.py").write_text(
                "from .data import compute\n\ndef main() -> int:\n    return compute(1)\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="main.py",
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
            bundle = out["bundle_path"].read_text(encoding="utf-8")
            self.assertIn("# Source fidelity: AST-equivalent compact", bundle)
            self.assertIn('"__distill_omitted__": 42', bundle)
            self.assertIn('"__distill_omitted__:42"', bundle)
            self.assertIn("# type: ignore[assignment]", bundle)
            self.assertNotIn("License boilerplate header", bundle)
            self.assertNotIn("ordinary comment", bundle)
            report = audit_bundle(bundle, pkg)
            self.assertTrue(report.ok, report.issues)

            # Tamper omitted count in folded dict
            self.assertFalse(audit_bundle(bundle.replace('"__distill_omitted__": 42', '"__distill_omitted__": 41'), pkg).ok)
            # Tamper omitted count / non-digit sentinel in folded list
            self.assertFalse(audit_bundle(bundle.replace('"__distill_omitted__:42"', '"__distill_omitted__:99"', 1), pkg).ok)
            self.assertFalse(audit_bundle(bundle.replace('"__distill_omitted__:42"', '"__distill_omitted__:abc"', 1), pkg).ok)
            # Tamper kept sample key/value in folded dict and sample element in folded list
            self.assertFalse(audit_bundle(bundle.replace('"k000"', '"k999"'), pkg).ok)
            self.assertFalse(audit_bundle(bundle.replace('"payload_value_for_dict_000"', '"tampered"'), pkg).ok)
            self.assertFalse(audit_bundle(bundle.replace('"payload_value_for_list_000"', '"tampered"'), pkg).ok)
            # Forging a folded sentinel on a non-constant dict/list must fail
            self.assertFalse(
                audit_bundle(bundle.replace("'c': compute(3)", '"__distill_omitted__": 1'), pkg).ok
            )
            self.assertFalse(
                audit_bundle(bundle.replace("compute(3),", '"__distill_omitted__:1",', 1), pkg).ok
            )
            # Sole-docstring class replaced with non-pass or body statement dropped or node type changed
            self.assertFalse(audit_bundle(bundle.replace("class EmptyDoc:\n    pass", "class EmptyDoc:\n    x = 1"), pkg).ok)
            self.assertFalse(audit_bundle(bundle.replace("    val = 1  # type: ignore[assignment]\n", ""), pkg).ok)
            self.assertFalse(audit_bundle(bundle.replace("return x + val", "return x - val"), pkg).ok)
            # Tamper int 1 -> bool True (Python True == 1 must NOT fool AST auditor)
            self.assertFalse(audit_bundle(bundle.replace("val = 1", "val = True"), pkg).ok)
            # Inject fake docstring where disk had none
            self.assertFalse(
                audit_bundle(bundle.replace("def compute(x: int) -> int:\n", 'def compute(x: int) -> int:\n    """Fake."""\n'), pkg).ok
            )
            # SyntaxError introduced in compacted bundle
            r_syn = audit_bundle(bundle.replace("return x + val", "return x +"), pkg)
            self.assertFalse(r_syn.ok)
            self.assertTrue(any("SyntaxError in compacted bundle" in i for i in r_syn.issues))

            # CLI --verbatim flag round-trip + CLI compact summary output
            out_compact = Path(tmp) / "compact.py"
            buf_c = io.StringIO()
            with (
                patch.object(
                    sys,
                    "argv",
                    ["distillrepo", str(pkg), "--no-git", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out_compact)],
                ),
                redirect_stdout(buf_c),
            ):
                rc = cli.main()
            self.assertEqual(rc, 0)
            self.assertIn("compacted from", buf_c.getvalue())
            self.assertIn("Audit: OK", buf_c.getvalue())

            out_verb = Path(tmp) / "verbatim.py"
            buf_v = io.StringIO()
            with (
                patch.object(
                    sys,
                    "argv",
                    ["distillrepo", str(pkg), "--no-git", "--verbatim", "--no-jedi", "--no-radon", "--no-vulture", "--no-ruff", "--no-typecheck", "--output", str(out_verb)],
                ),
                redirect_stdout(buf_v),
            ):
                rc_v = cli.main()
            self.assertEqual(rc_v, 0)
            self.assertIn("Audit: OK", buf_v.getvalue())
            verb_text = out_verb.read_text(encoding="utf-8")
            self.assertIn("# Source fidelity: verbatim", verb_text)
            self.assertIn("# License boilerplate header", verb_text)

    def test_architecture_blueprint_features_auditor_and_consolidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            extra_fields = "\n".join(f"    f{i}: int" for i in range(14))
            (pkg / "models.py").write_text(
                "from dataclasses import dataclass\n"
                "from enum import Enum\n"
                "import httpx\n\n"
                "class Status(Enum):\n"
                "    OPEN = 'open'\n"
                "    CLOSED = 'closed'\n\n"
                "class TableRow:\n"
                "    id = Column(int)\n\n"
                "@dataclass\n"
                "class WideRecord:\n"
                f"{extra_fields}\n"
                "    long_ann: dict[str, list[tuple[int, str, float, bytes, bool, object]]]\n",
                encoding="utf-8",
            )
            (pkg / "service.py").write_text(
                "import time\n"
                "from .models import Status, WideRecord\n\n"
                "class SpecialRecord(WideRecord):\n"
                "    tag: str\n\n"
                "async def worker(items=[]):\n"
                "    time.sleep(1)\n"
                "    time.sleep(2)\n"
                "    try:\n"
                "        x = 1\n"
                "    except ValueError:\n"
                "        pass\n"
                "    try:\n"
                "        y = 2\n"
                "    except ValueError:\n"
                "        pass\n"
                "    return Status.OPEN\n",
                encoding="utf-8",
            )
            (pkg / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
            (pkg / "cli.py").write_text(
                "from .service import worker\n\ndef main():\n    return worker()\n",
                encoding="utf-8",
            )

            # Architecture CLI run with section-by-section composition + independent architecture audit
            out_arch = Path(tmp) / "arch.py"
            buf_a = io.StringIO()
            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "distillrepo",
                        str(pkg),
                        "--no-git",
                        "--review-mode",
                        "architecture",
                        "--no-jedi",
                        "--no-radon",
                        "--no-vulture",
                        "--no-ruff",
                        "--no-typecheck",
                        "--output",
                        str(out_arch),
                    ],
                ),
                redirect_stdout(buf_a),
            ):
                rc = cli.main()
            self.assertEqual(rc, 0)
            stdout_a = buf_a.getvalue()
            self.assertIn("Bundle composition", stdout_a)
            self.assertIn("Modules & Signatures", stdout_a)
            self.assertIn("Audit: OK", stdout_a)

            arch_text = out_arch.read_text(encoding="utf-8")
            self.assertIn("# Architectural Coupling [OBSERVED]", arch_text)
            self.assertIn("# External Dependencies [OBSERVED]", arch_text)
            self.assertIn("- httpx (1 file:", arch_text)
            self.assertIn("# Class Hierarchy [OBSERVED]", arch_text)
            self.assertIn("- service.py:SpecialRecord(WideRecord)", arch_text)
            self.assertIn("# Parse Errors [STATIC]", arch_text)
            self.assertIn("OPEN", arch_text)
            self.assertIn("id = Column(...)", arch_text)
            self.assertIn("(+3 more fields)", arch_text)
            self.assertNotIn("# Repo Map", arch_text)
            self.assertNotIn("# Midpoint", arch_text)
            self.assertNotIn("# Closing Index", arch_text)

            # Independent architecture auditor checks
            arch_report = audit_bundle(arch_text, pkg)
            self.assertTrue(arch_report.ok, arch_report.issues)
            self.assertGreater(arch_report.symbols_checked, 0)

            # Tamper architecture bundle: inject hallucinated def, drop real def, fake hierarchy, redundant Midpoint
            r_extra = audit_bundle(arch_text.replace("def main(): ...", "def main(): ...\ndef ghost(): ..."), pkg)
            self.assertFalse(r_extra.ok)
            self.assertTrue(any("not on disk" in i for i in r_extra.issues))

            r_miss = audit_bundle(arch_text.replace("def main(): ...\n", ""), pkg)
            self.assertFalse(r_miss.ok)
            self.assertTrue(any("omitted disk symbol" in i for i in r_miss.issues))

            r_hier = audit_bundle(arch_text.replace("service.py:SpecialRecord(", "service.py:FakeClass("), pkg)
            self.assertFalse(r_hier.ok)
            self.assertTrue(any("Class Hierarchy symbol not found" in i for i in r_hier.issues))

            r_mid = audit_bundle(arch_text + "\n# Midpoint\n", pkg)
            self.assertFalse(r_mid.ok)
            self.assertTrue(any("Unexpected redundant section '# Midpoint'" in i for i in r_mid.issues))

            # Full mode consolidates repeated pre-flags and swallowed exceptions + passes auditor
            out_full = Path(tmp) / "full.py"
            buf_f = io.StringIO()
            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "distillrepo",
                        str(pkg),
                        "--no-git",
                        "--no-jedi",
                        "--no-radon",
                        "--no-vulture",
                        "--no-ruff",
                        "--no-typecheck",
                        "--output",
                        str(out_full),
                    ],
                ),
                redirect_stdout(buf_f),
            ):
                rc_f = cli.main()
            self.assertEqual(rc_f, 0)
            self.assertIn("Audit: OK", buf_f.getvalue())
            if "Analysis overhead:" in buf_f.getvalue():
                self.assertNotIn("of original size)", buf_f.getvalue())
            full_text = out_full.read_text(encoding="utf-8")
            self.assertIn("(2x: L8, L9): blocking call 'time.sleep' inside async def", full_text)
            self.assertIn("(2x: L12, L16): except ValueError swallowed", full_text)

            # Consolidated pre-flag out-of-range line is caught by auditor
            r_bad_pf = audit_bundle(full_text.replace("(2x: L8, L9)", "(2x: L8, L999)"), pkg)
            self.assertFalse(r_bad_pf.ok)
            self.assertTrue(any("Pre-flag line out of range" in i for i in r_bad_pf.issues))

    def test_cli_verifies_by_default_and_supports_no_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "cli.py").write_text("def main():\n    return 1\n", encoding="utf-8")
            out_path = Path(tmp) / "out.py"
            stdout = io.StringIO()
            stderr = io.StringIO()
            prev = Path.cwd()
            try:
                os.chdir(tmp)
                with (
                    patch.object(
                        sys,
                        "argv",
                        [
                            "distillrepo",
                            str(pkg),
                            "--review-mode",
                            "full",
                            "--no-jedi",
                            "--no-radon",
                            "--no-vulture",
                            "--no-ruff",
                            "--no-typecheck",
                            "--output",
                            str(out_path),
                        ],
                    ),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    code = cli.main()
                self.assertEqual(code, 0, stderr.getvalue())
                self.assertIn("Audit: OK", stdout.getvalue())

                stdout2 = io.StringIO()
                stderr2 = io.StringIO()
                with (
                    patch.object(
                        sys,
                        "argv",
                        [
                            "distillrepo",
                            str(pkg),
                            "--no-verify",
                            "--no-jedi",
                            "--no-radon",
                            "--no-vulture",
                            "--no-ruff",
                            "--no-typecheck",
                            "--output",
                            str(out_path),
                        ],
                    ),
                    redirect_stdout(stdout2),
                    redirect_stderr(stderr2),
                ):
                    code2 = cli.main()
                self.assertEqual(code2, 0, stderr2.getvalue())
                self.assertNotIn("Audit: OK", stdout2.getvalue())
            finally:
                os.chdir(prev)


class ReasoningUpgradesTests(unittest.TestCase):
    def test_subsystem_dependencies_cycles_boundaries_inferred_call_forest_and_pre_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "myapp"
            (pkg / "api").mkdir(parents=True)
            (pkg / "core").mkdir(parents=True)
            (pkg / "storage").mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "api" / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "core" / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "storage" / "__init__.py").write_text("", encoding="utf-8")

            # Subsystem cycle: myapp.api -> myapp.core -> myapp.api, plus myapp.core -> myapp.storage
            (pkg / "api" / "routes.py").write_text(
                "import os\n"
                "from myapp.core.engine import run_job\n\n"
                "class App:\n"
                "    def route(self, path):\n"
                "        return lambda fn: fn\n\n"
                "app = App()\n\n"
                "@app.route('/run')\n"
                "def handle(req):\n"
                "    token = os.environ.get('TOKEN')\n"
                "    # Arity mismatch: unexpected keyword 'bad_kw'\n"
                "    return run_job(token, bad_kw=1)\n",
                encoding="utf-8",
            )
            (pkg / "core" / "engine.py").write_text(
                "import subprocess\n"
                "import requests\n"
                "import yaml\n"
                "from myapp.storage.db import save_record\n"
                "from myapp.api import routes\n\n"
                "def run_job(token, items=[], *, mode='fast'):\n"
                "    callbacks = []\n"
                "    for idx in range(3):\n"
                "        callbacks.append(lambda: idx)\n"
                "        callbacks.append(lambda idx=idx: idx)\n"
                "    requests.get('https://example.com')\n"
                "    yaml.load('a: 1')\n"
                "    subprocess.run(['echo', str(token)])\n"
                "    # Arity mismatch: too many positional args (3 > 2)\n"
                "    return save_record(token, mode, 'extra')\n",
                encoding="utf-8",
            )
            (pkg / "storage" / "db.py").write_text(
                "import sqlite3\n"
                "from pathlib import Path\n\n"
                "def save_record(key, value):\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.execute('SELECT 1')\n"
                "    Path('out.txt').write_text(str(key))\n"
                "    return value\n",
                encoding="utf-8",
            )

            cfg = Config(
                package_root=pkg,
                package_name="myapp",
                entry_point_module="__init__.py",
                entry_point_function=None,
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="library",
            )
            res = analyze(cfg)
            rendered = render_bundle(res)

            # Independent audit passes with all new sections present
            report = audit_bundle(rendered, pkg)
            self.assertTrue(report.ok, report.issues)

            # 1. Subsystem Dependencies + subsystem cycle detected
            self.assertIn("# Subsystem Dependencies [OBSERVED]", rendered)
            self.assertIn("- myapp.api -> myapp.core", rendered)
            self.assertIn("- myapp.core -> myapp.api, myapp.storage", rendered)
            self.assertIn("- myapp.storage -> (leaf)", rendered)
            self.assertIn("- cycle: myapp.api -> myapp.core", rendered)

            # 2. Pattern-matched Boundaries & Sinks + multi-hop Source-to-Sink Paths
            self.assertIn("# Boundaries & Sinks [HEURISTIC]", rendered)
            self.assertIn("- entry:", rendered)
            self.assertIn("@app.route", rendered)
            self.assertIn("- env:", rendered)
            self.assertIn("os.environ", rendered)
            self.assertIn("- exec:", rendered)
            self.assertIn("subprocess.run", rendered)
            self.assertIn("- http:", rendered)
            self.assertIn("requests.get", rendered)
            self.assertIn("- db:", rendered)
            self.assertIn("sqlite3.connect", rendered)
            self.assertIn("conn.execute", rendered)
            self.assertIn("- deserialize:", rendered)
            self.assertIn("yaml.load", rendered)
            self.assertIn("- file-write:", rendered)
            self.assertIn("write_text", rendered)
            self.assertIn("# Source-to-Sink Paths [HEURISTIC]", rendered)
            self.assertIn("api/routes.py:handle -> core/engine.py:run_job -> storage/db.py:save_record", rendered)

            # 3. Inferred multi-root Call Forest (no single entry_point_function given!)
            call_graph = "\n".join(res.call_graph_lines)
            self.assertIn("myapp.api.routes:handle", call_graph)
            self.assertIn("myapp.core.engine:run_job", call_graph)
            self.assertIn("myapp.storage.db:save_record", call_graph)

            # 4. Deterministic Static Pre-Flags
            self.assertIn("# Static Pre-Flags [STATIC]", rendered)
            self.assertIn("mutable default argument ([])", rendered)
            self.assertIn("late-binding closure over loop variable 'idx'", rendered)
            self.assertIn("unexpected keyword 'bad_kw' [heuristic resolution]", rendered)
            self.assertIn("too many positional args (3 > 2) [heuristic resolution]", rendered)
            # Only the unbound lambda (not lambda idx=idx: idx) is flagged
            engine_flags = res.files["myapp.core.engine"].functions["run_job"].pre_flags
            closure_flags = [f for f in engine_flags if "late-binding closure" in f]
            self.assertEqual(len(closure_flags), 1)

    def test_arity_checker_missing_required_duplicate_and_starargs_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "mod.py").write_text(
                "def target(a, b, *, req_kw):\n"
                "    return (a, b, req_kw)\n\n"
                "def callers(args, kw):\n"
                "    target(1, a=2, req_kw=3)\n"
                "    target(1, 2)\n"
                "    target(1, req_kw=3)\n"
                "    target(*args, **kw)\n"
                "    target(1, 2, req_kw=3)\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="mod.py",
                entry_point_function="callers",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            res = analyze(cfg)
            flags = res.files["pkg.mod"].functions["callers"].pre_flags
            self.assertTrue(any("duplicate argument 'a'" in f for f in flags))
            self.assertTrue(any("missing required keyword-only arg(s): req_kw" in f for f in flags))
            self.assertTrue(any("missing required arg(s): b" in f for f in flags))
            self.assertEqual(len(flags), 3)

    def test_async_blocking_calls_and_syntax_error_pre_flags_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "worker.py").write_text(
                "import asyncio\n"
                "import requests\n"
                "import time\n\n"
                "async def fetch():\n"
                "    time.sleep(1)\n"
                "    requests.get('https://example.com')\n"
                "    await asyncio.to_thread(time.sleep, 1)\n"
                "    def inner_sync():\n"
                "        time.sleep(2)\n"
                "    return inner_sync\n",
                encoding="utf-8",
            )
            (pkg / "broken.py").write_text("def nope(:\n    pass\n", encoding="utf-8")
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="__init__.py",
                entry_point_function=None,
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="library",
            )
            res = analyze(cfg)
            rendered = render_bundle(res)
            self.assertIn("broken.py:<module> L1: SyntaxError:", rendered)
            self.assertIn("blocking call 'time.sleep' inside async def", rendered)
            self.assertIn("blocking call 'requests.get' inside async def", rendered)
            # Only direct calls inside async def (2), NOT asyncio.to_thread(time.sleep, 1) or nested sync def
            self.assertEqual(len(res.files["pkg.worker"].functions["fetch"].pre_flags), 2)
            # Independent audit passes (confirms SyntaxError was surfaced!)
            report = audit_bundle(rendered, pkg)
            self.assertTrue(report.ok, report.issues)
            # Removing the SyntaxError pre-flag causes audit_bundle to catch the suppressed compile error
            suppressed = rendered.replace("broken.py:<module> L1: SyntaxError:", "broken.py:<module> L1: note:")
            self.assertFalse(audit_bundle(suppressed, pkg).ok)

    def test_property_calls_unbound_init_and_redefined_symbol_audit_have_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir()
            (pkg / "base.py").write_text(
                "class Base:\n"
                "    def __init__(self, a, b):\n"
                "        self.a = a\n"
                "        self.b = b\n"
                "    @property\n"
                "    def edges(self):\n"
                "        return lambda data=False: data\n",
                encoding="utf-8",
            )
            (pkg / "child.py").write_text(
                "from . import base\n\n"
                "class Child(base.Base):\n"
                "    def __init__(self, a, b):\n"
                "        base.Base.__init__(self, a, b)\n"
                "    def inspect(self):\n"
                "        return self.edges(data=True)\n\n"
                "class _dual:\n"
                "    pass\n\n"
                "if False:\n"
                "    def _dual(x=None):\n"
                "        return x\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="child.py",
                entry_point_function=None,
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="library",
            )
            res = analyze(cfg)
            self.assertEqual(res.files["pkg.child"].functions["Child.__init__"].pre_flags, [])
            self.assertEqual(res.files["pkg.child"].functions["Child.inspect"].pre_flags, [])
            rendered = render_bundle(res)
            report = audit_bundle(rendered, pkg)
            self.assertTrue(report.ok, report.issues)

            # Architecture mode with trailing whitespace on disk passes audit cleanly
            (pkg / "spaced.py").write_text("def trailing():   \n\n\n\n    return 1\t\n", encoding="utf-8")
            arch_cfg = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="spaced.py",
                entry_point_function=None,
                review_mode="architecture",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="library",
            )
            arch_rendered = render_bundle(analyze(arch_cfg))
            self.assertTrue(audit_bundle(arch_rendered, pkg).ok)

            # Imported symbol (from cfg import logger; logger.debug(...)) must NOT resolve to sibling cfg.debug,
            # and decorated targets (@wrapper def cmd()) skip arity flags.
            (pkg / "cfgmod.py").write_text(
                "logger = object()\n"
                "def debug(flag=True):\n"
                "    return flag\n"
                "def wrapper(fn):\n"
                "    return fn\n"
                "@wrapper\n"
                "def cmd():\n"
                "    return 1\n",
                encoding="utf-8",
            )
            (pkg / "user.py").write_text(
                "from .cfgmod import cmd, logger\n\n"
                "def go():\n"
                "    logger.debug('msg', exc_info=True)\n"
                "    cmd(windows_expand_args=False)\n",
                encoding="utf-8",
            )
            cfg2 = Config(
                package_root=pkg,
                package_name="pkg",
                entry_point_module="user.py",
                entry_point_function="go",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            res2 = analyze(cfg2)
            self.assertEqual(res2.files["pkg.user"].functions["go"].pre_flags, [])
            resolved_names = [
                (rc.source_raw_name, rc.target_qualified_name)
                for rc in res2.files["pkg.user"].functions["go"].resolved_calls
            ]
            self.assertNotIn(("logger.debug", "debug"), resolved_names)


_IDENT = st.from_regex(r"[a-z][a-z0-9_]{1,8}", fullmatch=True).filter(
    lambda name: name not in {"if", "in", "is", "or", "as", "for", "def", "try", "not", "and", "del", "from", "pass", "else", "elif", "with", "none", "true", "false", "class", "raise", "while", "yield", "async", "await", "match", "break", "return", "import", "except", "global", "lambda", "assert"}
)


class PropertyBasedInvariantTests(unittest.TestCase):
    @settings(max_examples=20, deadline=None)
    @given(
        fn_names=st.lists(_IDENT, min_size=2, max_size=5, unique=True),
        blank_runs=st.lists(st.integers(min_value=1, max_value=5), min_size=2, max_size=5),
        unicode_tag=st.sampled_from(["ascii", "café", "naïve — 🚀", "日本語"]),
    )
    def test_generated_packages_satisfy_audit_determinism_and_monotonicity(
        self,
        fn_names: list[str],
        blank_runs: list[int],
        unicode_tag: str,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "genpkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            # Module 1: functions with variable blank runs and unicode literals
            lines_a = []
            for idx, name in enumerate(fn_names):
                gap = "\n" * blank_runs[idx % len(blank_runs)]
                lines_a.append(f"def {name}(x):\n    msg = {unicode_tag!r}\n    return (x, msg)\n{gap}")
            (pkg / "mod_a.py").write_text("".join(lines_a), encoding="utf-8")
            # Module 2: imports and calls every function in mod_a
            calls = "\n".join(f"    {name}({idx})" for idx, name in enumerate(fn_names))
            (pkg / "mod_b.py").write_text(
                f"from .mod_a import {', '.join(fn_names)}\n\n"
                f"def entry():\n{calls}\n    return 0\n",
                encoding="utf-8",
            )

            full_cfg = Config(
                package_root=pkg,
                package_name="genpkg",
                entry_point_module="mod_b.py",
                entry_point_function="entry",
                review_mode="full",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            full_1 = render_bundle(analyze(full_cfg))
            full_2 = render_bundle(analyze(full_cfg))
            # Determinism
            self.assertEqual(full_1, full_2)
            # Independent disk-truth audit passes
            report = audit_bundle(full_1, pkg)
            self.assertTrue(report.ok, f"Property audit failed: {report.issues}")
            # Full mode retains every generated symbol
            for name in fn_names:
                self.assertIn(f"mod_a.py:{name}", full_1)

            # Statistical monotonicity: architecture <= full
            arch_cfg = Config(
                package_root=pkg,
                package_name="genpkg",
                entry_point_module="mod_b.py",
                entry_point_function="entry",
                review_mode="architecture",
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
                use_ruff=False,
                use_pyright=False,
                analysis_kind="application",
            )
            arch_res = analyze(arch_cfg)
            render_bundle(arch_res)
            full_res = analyze(full_cfg)
            render_bundle(full_res)
            self.assertLessEqual(arch_res.bundle_tokens, full_res.bundle_tokens)


if __name__ == "__main__":
    unittest.main()
