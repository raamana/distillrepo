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
        write_ir=False,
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
        for mode in ("full", "review", "architecture", "hotspots", "entrypath", "budgeted", "concat"):
            bundle = self._bundle(mode)
            self.assertIn("# Repo Map", bundle, mode)
            self.assertIn("# Start Here", bundle, mode)
            self.assertIn("# Midpoint", bundle, mode)
            self.assertIn("# Closing Index", bundle, mode)
            self.assertIn("# Review Instructions", bundle, mode)
            self.assertIn("# IMPORTS:", bundle, mode)
            self.assertIn("# SUBSYSTEM: pkg.sub", bundle, mode)
            self.assertEqual(bundle.count("# Repo Map"), 1, mode)
            self.assertGreaterEqual(bundle.count("helper.py:helper"), 3, mode)

    def test_plain_concat_stays_source_only(self) -> None:
        bundle = self._bundle("plain_concat")
        self.assertNotIn("# Repo Map", bundle)
        self.assertNotIn("# FILE:", bundle)
        self.assertIn("def helper(value):", bundle)
        self.assertIn("def main():", bundle)

    def test_full_mode_keeps_source_and_marks_long_functions(self) -> None:
        bundle = self._bundle("full")
        self.assertIn("def helper(value):", bundle)
        self.assertIn("return token", bundle)
        self.assertIn("# [distill HEURISTIC] pkg.sub:long_fn", bundle)
        self.assertIn("# [distill OBSERVED] end long_fn:", bundle)
        self.assertIn("user unread on the elif", bundle)
        self.assertIn("Child.save ->", bundle)
        self.assertIn("[import-binding]", bundle)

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
            cleaned_source="",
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
        self.assertIn("# ===== FILE: spaced.py", bundle)
        self.assertIn("def kept():    ", bundle)
        self.assertIn("return 1\t\n\n\n\n\ndef next():", bundle)
        self.assertIn("# FILE: spaced.py", bundle)
        self.assertIn("# FILE: chain.py", bundle)
        self.assertIn("# FILE: cli.py", bundle)
        self.assertIn("pkg.chain:f", bundle)
        review = _config(self.root / "kept", "review")
        review.call_graph_depth = 4
        review_bundle = render_bundle(analyze(review))
        self.assertNotIn("pkg.chain:f", review_bundle)


if __name__ == "__main__":
    unittest.main()
