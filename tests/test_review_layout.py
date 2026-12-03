import tempfile
import unittest
from pathlib import Path

from distillrepo.api import analyze
from distillrepo.models import Config
from distillrepo.render import render_bundle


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


if __name__ == "__main__":
    unittest.main()
