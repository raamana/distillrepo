import tempfile
import unittest
from pathlib import Path

from distillrepo.api import analyze
from distillrepo.models import Config, FileInfo, FunctionInfo
from distillrepo.render import _signature_lines, _summary_lines, render_bundle


def _write_package(root: Path) -> None:
    package = root / "pkg"
    (package / "sub").mkdir(parents=True)
    (package / "__init__.py").write_text('"""Package."""\n', encoding="utf-8")
    (package / "helper.py").write_text(
        "def helper(value):\n    return value\n",
        encoding="utf-8",
    )
    (package / "models.py").write_text(
        "class Base:\n"
        "    def save(self):\n"
        "        return 1\n"
        "\n"
        "class Child(Base):\n"
        "    def save(self):\n"
        "        return 2\n",
        encoding="utf-8",
    )
    long_lines = [
        "def long_fn(token, user):",
        "    if user is None:",
        "        return 1",
        "    elif token is None:",
        "        return 2",
        "    else:",
        "        return token",
    ]
    long_lines.extend("    spare = 0" for _ in range(40))
    (package / "sub" / "__init__.py").write_text(
        "\n".join(long_lines) + "\n",
        encoding="utf-8",
    )
    (package / "cli.py").write_text(
        "from pkg.helper import helper\n"
        "from pkg.models import Child\n"
        "from pkg.sub import long_fn\n"
        "\n"
        "def main():\n"
        "    return helper(Child().save()) + long_fn(1, 2)\n",
        encoding="utf-8",
    )


def _config(root: Path, mode: str) -> Config:
    return Config(
        package_root=root / "pkg",
        package_name="pkg",
        entry_point_module="cli.py",
        entry_point_function="main",
        review_mode=mode,
        use_jedi=False,
        use_radon=False,
        use_vulture=False,
        use_ruff=False,
        use_pyright=False,
        analysis_kind="application",
    )


class ReviewLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        _write_package(self.root)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _bundle(self, mode: str) -> str:
        return render_bundle(analyze(_config(self.root, mode)))

    def test_structured_modes_share_the_review_layout(self) -> None:
        for mode in ("full", "architecture"):
            bundle = self._bundle(mode)
            self.assertIn("# Repo Map", bundle, mode)
            self.assertIn("# Start Here", bundle, mode)
            self.assertIn("# Midpoint", bundle, mode)
            self.assertIn("# Closing Index", bundle, mode)
            self.assertIn("# Review Notes", bundle, mode)
            self.assertNotIn("not instructions", bundle, mode)
            self.assertIn("# IMPORTS:", bundle, mode)
            self.assertIn("# SUBSYSTEM: pkg.sub", bundle, mode)
            self.assertEqual(bundle.count("# Repo Map"), 1, mode)
            self.assertEqual(bundle.count("# Hotspots [HEURISTIC]"), 1, mode)
            self.assertEqual(bundle.count("# Cycles [OBSERVED]"), 1, mode)
            self.assertNotIn("# SYMBOLS:", bundle, mode)
            self.assertGreaterEqual(bundle.count("helper.py:helper"), 3, mode)
            # Midpoint and Closing Index use compact map without full signature pipe
            midpoint_section = bundle.split("# Midpoint", 1)[1].split("# Files in the center", 1)[0]
            self.assertNotIn("| def ", midpoint_section, mode)
            closing_section = bundle.split("# Closing Index", 1)[1].split("# Observations", 1)[0]
            self.assertNotIn("| def ", closing_section, mode)

    def test_architecture_mode_omits_function_bodies_and_supplemental_bodies(self) -> None:
        arch = self._bundle("architecture")
        self.assertIn("# Repo Map", arch)
        self.assertIn("def helper(value): ...", arch)
        self.assertNotIn("return token", arch)
        self.assertNotIn("# Supplemental Files", arch)

    def test_full_mode_keeps_source_and_marks_long_functions(self) -> None:
        bundle = self._bundle("full")
        self.assertIn("def helper(value):", bundle)
        self.assertIn("return token", bundle)
        self.assertIn("# [distill] pkg.sub:long_fn", bundle)
        self.assertIn("# [distill] end long_fn:", bundle)
        self.assertIn("user unread on the elif", bundle)
        self.assertIn("Child.save ->", bundle)
        self.assertIn("[import-binding]", bundle)
        self.assertNotIn("# BRANCHES", bundle)
        self.assertNotIn("# DYNAMIC", bundle)

    def test_inline_marker_sits_before_decorator_and_tracks_collapsed_blanks(self) -> None:
        pkg = self.root / "dec" / "pkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        lines = [
            "def decorator(fn):",
            "    return fn",
            "",
            "",
            "",
            "",
            "class Service:",
            "    @decorator",
            "    def long_method(self, token, user):",
            "        if user is None:",
            "            return 1",
            "        elif token is None:",
            "            return 2",
            "        return token",
        ]
        lines.extend("        step = 0" for _ in range(38))
        (pkg / "cli.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
        cfg = Config(
            package_root=pkg,
            package_name="pkg",
            entry_point_module="cli.py",
            entry_point_function=None,
            review_mode="full",
            use_jedi=False,
            use_radon=False,
            use_vulture=False,
            use_ruff=False,
            use_pyright=False,
            analysis_kind="library",
        )
        bundle = render_bundle(analyze(cfg))
        self.assertIn("    # [distill] pkg.cli:Service.long_method", bundle)
        self.assertIn(
            "    # [distill] pkg.cli:Service.long_method | unread: token unread on the if at L10; user unread on the elif at L12\n    @decorator\n    def long_method",
            bundle,
        )
        self.assertIn("    # [distill] end Service.long_method:", bundle)

    def test_swallowed_exceptions_and_single_file_midpoint_and_fence_escaping(self) -> None:
        pkg = self.root / "single" / "pkg"
        pkg.mkdir(parents=True)
        (pkg / "only.py").write_text(
            "def main():\n    try:\n        return 1\n    except ValueError:\n        pass\n",
            encoding="utf-8",
        )
        cfg = Config(
            package_root=pkg,
            package_name="pkg",
            entry_point_module="only.py",
            entry_point_function="main",
            review_mode="full",
            use_jedi=False,
            use_radon=False,
            use_vulture=False,
            use_ruff=False,
            use_pyright=False,
            analysis_kind="application",
        )
        result = analyze(cfg)
        from distillrepo.models import SupplementalFile

        result.supplemental_files.append(
            SupplementalFile(
                path=pkg / "README.md",
                relative_path="README.md",
                text="# Title\n\n```python\nprint(1)\n```\n",
                size_bytes=35,
                estimated_tokens=9,
            )
        )
        bundle = render_bundle(result)
        self.assertIn("# SWALLOWED EXCEPTIONS", bundle)
        self.assertIn("except ValueError swallowed", bundle)
        self.assertNotIn("# HANDLERS", bundle)
        self.assertNotIn("# Midpoint", bundle)
        self.assertIn("````markdown", bundle)
        self.assertIn("````\n", bundle)

    def test_src_layout_git_mode_groups_subsystems_by_module_not_src_dir(self) -> None:
        import subprocess

        proj = self.root / "src_proj"
        pkg = proj / "src" / "myapp"
        (pkg / "auth").mkdir(parents=True)
        (pkg / "billing").mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "cli.py").write_text("from myapp.auth.login import check\ndef main():\n    return check()\n", encoding="utf-8")
        (pkg / "auth" / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "auth" / "login.py").write_text("def check():\n    return True\n", encoding="utf-8")
        (pkg / "billing" / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "billing" / "charge.py").write_text("def bill():\n    return 1\n", encoding="utf-8")
        subprocess.run(["git", "init"], cwd=proj, check=True, capture_output=True)
        subprocess.run(["git", "add", "src"], cwd=proj, check=True)
        cfg = Config(
            package_root=proj,
            package_name="myapp",
            module_root=pkg,
            entry_point_module="",
            entry_point_function=None,
            review_mode="full",
            include_git_tracked=True,
            use_jedi=False,
            use_radon=False,
            use_vulture=False,
            use_ruff=False,
            use_pyright=False,
            analysis_kind="selected_files",
        )
        bundle = render_bundle(analyze(cfg))
        self.assertNotIn("# SUBSYSTEM: myapp.src", bundle)
        self.assertIn("# SUBSYSTEM: myapp [OBSERVED]", bundle)
        self.assertIn("# SUBSYSTEM: myapp.auth [OBSERVED]", bundle)
        self.assertIn("# SUBSYSTEM: myapp.billing [OBSERVED]", bundle)

    def test_summary_and_signature_keep_every_symbol(self) -> None:
        functions = {}
        for index in range(15):
            functions[f"m{index}"] = FunctionInfo(
                name=f"m{index}",
                qualified_name=f"C0.m{index}",
                file_path=self.root / "pkg" / "wide.py",
                module_path="pkg.wide",
                lineno=index + 1,
                end_lineno=index + 2,
                is_method=True,
                class_name="C0",
                docstring=None,
                signature_text=f"def m{index}(self)",
            )
        for index in range(13):
            functions[f"f{index}"] = FunctionInfo(
                name=f"f{index}",
                qualified_name=f"f{index}",
                file_path=self.root / "pkg" / "wide.py",
                module_path="pkg.wide",
                lineno=100 + index,
                end_lineno=101 + index,
                is_method=False,
                class_name=None,
                docstring=None,
                signature_text=f"def f{index}()",
            )
        file_info = FileInfo(
            path=self.root / "pkg" / "wide.py",
            relative_path="wide.py",
            module_path="pkg.wide",
            source="",
            lines=1,
            sloc=1,
            module_docstring=None,
            classes=[f"C{index}" for index in range(9)],
            functions=functions,
            imports=[f"pkg.mod{index}" for index in range(6)],
        )
        rendered = "\n".join(_summary_lines(file_info) + _signature_lines(file_info))
        self.assertNotIn("omitted", rendered)
        for index in range(9):
            self.assertIn(f"class C{index}(", rendered)
        for index in range(15):
            self.assertIn(f"def m{index}(self)", rendered)
        for index in range(13):
            self.assertIn(f"def f{index}()", rendered)
        for index in range(6):
            self.assertIn(f"pkg.mod{index}", rendered)

    def test_full_mode_keeps_every_line_and_ignores_size_caps(self) -> None:
        package = self.root / "kept" / "pkg"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "spaced.py").write_text(
            "# ===== FILE: spaced.py\n\n\ndef kept():    \n    return 1\t\n\n\n\n\ndef next():\n    return 2\n",
            encoding="utf-8",
        )
        steps = [("a", "b"), ("b", "c"), ("c", "d"), ("d", "e"), ("e", "f")]
        chain = "\n".join(f"def {name}():\n    return {nxt}()\n" for name, nxt in steps)
        chain += "def f():\n    return 1\n"
        (package / "chain.py").write_text(chain, encoding="utf-8")
        (package / "cli.py").write_text(
            "from pkg.chain import a\n\ndef main():\n    return a()\n",
            encoding="utf-8",
        )
        full = _config(self.root / "kept", "full")
        full.max_tokens = 1
        full.max_chars = 1
        full.max_lines = 1
        full.max_files = 1
        full.call_graph_depth = 1
        bundle = render_bundle(analyze(full))
        # Default compact full mode drops boilerplate comments and excess blank lines,
        # while keeping every executable statement and ignoring size caps.
        self.assertNotIn("# ===== FILE: spaced.py", bundle)
        self.assertIn("def kept():", bundle)
        self.assertIn("def next():", bundle)
        self.assertIn("# FILE: spaced.py", bundle)
        self.assertIn("# FILE: chain.py", bundle)
        self.assertIn("# FILE: cli.py", bundle)
        self.assertIn("pkg.chain:f", bundle)
        # Verbatim mode keeps every raw character, comment, and blank line verbatim.
        full.compact = False
        verbatim_bundle = render_bundle(analyze(full))
        self.assertIn("# ===== FILE: spaced.py", verbatim_bundle)
        self.assertIn("def kept():    ", verbatim_bundle)
        self.assertIn("return 1\t\n\n\n\n\ndef next():", verbatim_bundle)
        arch = _config(self.root / "kept", "architecture")
        arch.call_graph_depth = 4
        arch_bundle = render_bundle(analyze(arch))
        self.assertNotIn("pkg.chain:f", arch_bundle)


if __name__ == "__main__":
    unittest.main()
