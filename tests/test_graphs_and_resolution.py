from __future__ import annotations

import builtins
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from distillrepo.analysis import analyze_files, estimate_complexity
from distillrepo.api import analyze
from distillrepo.graphs import (
    _MAX_CALL_GRAPH_LINES,
    build_import_graph,
    compute_reachability,
    detect_cycles,
    order_modules,
    render_call_graph,
    render_import_forest,
    render_import_tree,
)
from distillrepo.models import Config, FileInfo, FunctionInfo, ResolvedCall
from distillrepo.resolution import resolve_calls


def _fn(
    module: str,
    name: str,
    *,
    calls: list[ResolvedCall] | None = None,
    lineno: int = 1,
    class_name: str | None = None,
) -> FunctionInfo:
    qname = f"{class_name}.{name}" if class_name else name
    return FunctionInfo(
        name=name,
        qualified_name=qname,
        file_path=Path(f"{module.replace('.', '/')}.py"),
        module_path=module,
        lineno=lineno,
        end_lineno=lineno + 2,
        is_method=class_name is not None,
        class_name=class_name,
        docstring=None,
        resolved_calls=calls or [],
    )


def _file(
    module: str,
    *,
    imports: list[str] | None = None,
    functions: list[FunctionInfo] | None = None,
    importance: float = 0.0,
) -> FileInfo:
    rel = f"{module.replace('.', '/')}.py"
    return FileInfo(
        path=Path(rel),
        relative_path=rel,
        module_path=module,
        source="",
        lines=10,
        sloc=8,
        module_docstring=None,
        imports=list(imports or []),
        functions={fn.qualified_name: fn for fn in (functions or [])},
        importance_score=importance,
    )


class GraphTests(unittest.TestCase):
    def test_import_graph_cycles_reachability_and_ordering(self) -> None:
        files = {
            "pkg.entry": _file("pkg.entry", imports=["pkg.a"], importance=10.0),
            "pkg.a": _file("pkg.a", imports=["pkg.b", "pkg.util"], importance=8.0),
            "pkg.b": _file("pkg.b", imports=["pkg.a"], importance=6.0),
            "pkg.util": _file("pkg.util", imports=[], importance=5.0),
            "pkg.orphan": _file("pkg.orphan", imports=[], importance=1.0),
        }
        graph = build_import_graph(files)
        self.assertEqual(files["pkg.a"].fan_in, 2)
        self.assertEqual(files["pkg.util"].imported_by, ["pkg.a"])

        cycles = detect_cycles(graph)
        self.assertEqual(cycles, [["pkg.a", "pkg.b"]])

        reachable, unreachable, root_reach = compute_reachability(files, graph, ["pkg.entry", "pkg.missing"])
        self.assertEqual(reachable, 4)
        self.assertEqual(unreachable, 1)
        self.assertEqual(root_reach, {"pkg.entry": 4})
        self.assertEqual(files["pkg.orphan"].depth_from_entry, -1)
        self.assertEqual(files["pkg.entry"].depth_from_entry, 0)
        self.assertEqual(files["pkg.a"].depth_from_entry, 1)

        # Empty roots edge case
        r0, u0, rr0 = compute_reachability(files, graph, ["pkg.nonexistent"])
        self.assertEqual((r0, u0, rr0), (0, 5, {}))

        ordered = order_modules(files, graph)
        self.assertEqual(set(ordered), set(files))
        # pkg.util has no deps, so it comes before dependents in topological order
        self.assertLess(ordered.index("pkg.util"), ordered.index("pkg.a"))

    def test_import_tree_and_forest_handle_cycles_revisits_and_missing(self) -> None:
        files = {
            "pkg.root": _file("pkg.root", imports=["pkg.a", "pkg.b"]),
            "pkg.a": _file("pkg.a", imports=["pkg.shared", "pkg.root"]),
            "pkg.b": _file("pkg.b", imports=["pkg.shared"]),
            "pkg.shared": _file("pkg.shared", imports=[]),
        }
        graph = build_import_graph(files)
        tree = "\n".join(render_import_tree(graph, files, "pkg.root"))
        self.assertIn("pkg.root (cycle)", tree)
        self.assertIn("pkg.shared (see above)", tree)

        self.assertEqual(render_import_tree(graph, files, "pkg.missing"), ["- missing entry module: pkg.missing"])
        self.assertEqual(render_import_forest(graph, files, ["pkg.missing"]), ["- missing root modules"])
        forest = "\n".join(render_import_forest(graph, files, ["pkg.root", "pkg.a", "pkg.b", "pkg.shared"]))
        # Shared visited expands each node once instead of repeating subtrees per root
        self.assertEqual(forest.count("- pkg.shared ["), 1)

    def test_call_graph_cycles_sinks_depth_missing_and_truncation(self) -> None:
        files = {
            "pkg.cli": _file(
                "pkg.cli",
                functions=[
                    _fn(
                        "pkg.cli",
                        "main",
                        calls=[
                            ResolvedCall("step", "pkg.work", "step", "jedi", 0.95),
                            ResolvedCall("len", None, None, "unresolved", 0.0),
                            ResolvedCall("items.append", None, None, "unresolved", 0.0),
                            ResolvedCall("db.execute", None, None, "unresolved", 0.0),
                            ResolvedCall("requests.get", None, None, "unresolved", 0.0),
                            ResolvedCall("open", None, None, "unresolved", 0.0),
                            ResolvedCall("eval", None, None, "unresolved", 0.0),
                            ResolvedCall("os.remove", None, None, "unresolved", 0.0),
                        ],
                    )
                ],
            ),
            "pkg.work": _file(
                "pkg.work",
                functions=[
                    _fn(
                        "pkg.work",
                        "step",
                        calls=[ResolvedCall("main", "pkg.cli", "main", "jedi", 0.95)],
                    )
                ],
            ),
        }
        rendered = "\n".join(render_call_graph(files, "pkg.cli", "main", max_depth=None))
        self.assertIn("- pkg.cli:main", rendered)
        self.assertIn("  - pkg.work:step", rendered)
        self.assertIn("    - pkg.cli:main (cycle)", rendered)
        # Non-builtin and side-effect sinks kept; pure builtins/container methods suppressed
        self.assertIn("  - db.execute (unresolved)", rendered)
        self.assertIn("  - requests.get (unresolved)", rendered)
        self.assertIn("  - open (unresolved)", rendered)
        self.assertIn("  - eval (unresolved)", rendered)
        self.assertIn("  - os.remove (unresolved)", rendered)
        self.assertNotIn("len (unresolved)", rendered)
        self.assertNotIn("items.append (unresolved)", rendered)

        # Missing entry module / entry function
        self.assertEqual(
            render_call_graph(files, "pkg.nope", "main", 2),
            ["- missing entry module: pkg.nope"],
        )
        self.assertEqual(
            render_call_graph(files, "pkg.cli", "nope", 2),
            ["- missing entry function: nope in pkg.cli"],
        )

        # Full mode (max_depth=None) is uncapped; bounded mode (max_depth=4) truncates at _MAX_CALL_GRAPH_LINES
        big_calls = [
            ResolvedCall(f"ext.sink_{i}", None, None, "unresolved", 0.0)
            for i in range(_MAX_CALL_GRAPH_LINES + 50)
        ]
        big_files = {
            "pkg.big": _file("pkg.big", functions=[_fn("pkg.big", "entry", calls=big_calls)]),
        }
        uncapped_lines = render_call_graph(big_files, "pkg.big", "entry", max_depth=None)
        self.assertGreater(len(uncapped_lines), _MAX_CALL_GRAPH_LINES)
        self.assertFalse(any("truncated" in line for line in uncapped_lines))
        capped_lines = render_call_graph(big_files, "pkg.big", "entry", max_depth=4)
        self.assertTrue(any("truncated" in line for line in capped_lines))
        self.assertLessEqual(len(capped_lines), _MAX_CALL_GRAPH_LINES + 1)


class ResolutionAndAnalysisEdgeTests(unittest.TestCase):
    def test_heuristic_resolution_handles_self_imports_classes_and_avoids_ambiguous_guesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "__init__.py").write_text("", encoding="utf-8")
            (root / "alpha.py").write_text("def dup():\n    return 1\n\ndef unique_fn():\n    return 2\n", encoding="utf-8")
            (root / "beta.py").write_text(
                "def dup():\n    return 3\n\n"
                "class Engine:\n"
                "    def __init__(self):\n"
                "        self.ready = True\n"
                "    def start(self):\n"
                "        return 1\n",
                encoding="utf-8",
            )
            (root / "caller.py").write_text(
                "from . import beta\n"
                "from .beta import Engine\n\n"
                "class Runner:\n"
                "    def helper(self):\n"
                "        return 1\n"
                "    def go(self):\n"
                "        self.helper()\n"
                "        beta.dup()\n"
                "        Engine()\n"
                "        unique_fn()\n"
                "        dup()\n"
                "        local_fn()\n\n"
                "def local_fn():\n"
                "    return 0\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="caller.py",
                entry_point_function=None,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files(sorted(root.rglob("*.py")), cfg)
            warnings = resolve_calls(files, cfg)
            self.assertEqual(warnings, [])
            calls = {c.source_raw_name: c for c in files["pkg.caller"].functions["Runner.go"].resolved_calls}

            self.assertEqual((calls["self.helper"].target_qualified_name, calls["self.helper"].resolution_kind), ("Runner.helper", "self-method"))
            self.assertEqual((calls["beta.dup"].target_module_path, calls["beta.dup"].target_qualified_name), ("pkg.beta", "dup"))
            self.assertEqual((calls["Engine"].target_module_path, calls["Engine"].target_qualified_name), ("pkg.beta", "Engine.__init__"))
            self.assertEqual((calls["local_fn"].target_module_path, calls["local_fn"].resolution_kind), ("pkg.caller", "same-module"))
            self.assertEqual((calls["unique_fn"].target_module_path, calls["unique_fn"].resolution_kind), ("pkg.alpha", "same-name-heuristic"))
            # Ambiguous bare dup() exists in both alpha and beta -> must stay unresolved, NOT guess alpha
            self.assertEqual(calls["dup"].resolution_kind, "unresolved")

    def test_jedi_unavailable_and_project_init_failure_emit_clean_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="a.py",
                entry_point_function="f",
                use_jedi=True,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files([root / "a.py"], cfg)

            real_import = builtins.__import__

            def fake_import(name, *args, **kwargs):
                if name == "jedi":
                    raise ImportError("no jedi")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=fake_import):
                warnings = resolve_calls(files, cfg)
            self.assertTrue(any("Jedi unavailable" in w for w in warnings))

            class BrokenJedi:
                @staticmethod
                def Project(path: str):
                    raise RuntimeError("boom")

            with patch("distillrepo.resolution._load_jedi", return_value=BrokenJedi):
                warnings = resolve_calls(files, cfg)
            self.assertTrue(any("Jedi project initialization failed" in w for w in warnings))

    def test_analysis_edge_cases_syntax_error_collisions_match_globals_async_and_nested_defs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            (root / "sub").mkdir(parents=True)
            (root / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            (root / "features.py").write_text(
                "STATE = 0\n\n"
                "class Base:\n"
                "    if True:\n"
                "        async def fetch(self, x):\n"
                "            global STATE\n"
                "            STATE = x\n"
                "            def inner():\n"
                "                if x and x > 1:\n"
                "                    inner_only_call()\n"
                "            match x:\n"
                "                case 1:\n"
                "                    raise ValueError('one')\n"
                "                case _:\n"
                "                    if x > 2 and x < 10:\n"
                "                        return inner()\n"
                "            try:\n"
                "                outer_call()\n"
                "            except RuntimeError:\n"
                "                raise\n",
                encoding="utf-8",
            )
            # Duplicate module_path collision: sub.py and sub/__init__.py both map to pkg.sub
            (root / "sub.py").write_text("def a():\n    return 1\n", encoding="utf-8")
            (root / "sub" / "__init__.py").write_text("def b():\n    return 2\n", encoding="utf-8")

            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="features.py",
                entry_point_function=None,
                use_jedi=False,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files(sorted(root.rglob("*.py")), cfg)
            self.assertIsNotNone(files["pkg.bad"].parse_error)
            self.assertEqual(files["pkg.bad"].maintainability_index, 0.0)

            # Both sub.py and sub/__init__.py preserved without silent overwrite, and fn.module_path stays in sync
            self.assertIn("pkg.sub", files)
            collided_key = next(k for k in files if k.startswith("pkg.sub@"))
            for fn in files[collided_key].functions.values():
                self.assertEqual(fn.module_path, collided_key)

            fetch = files["pkg.features"].functions["Base.fetch"]
            self.assertTrue(fetch.is_async)
            self.assertEqual(fetch.declared_globals, ["STATE"])
            self.assertIn("ValueError", fetch.raises)
            self.assertIn("bare", fetch.raises)
            # Nested inner() call must NOT leak into Base.fetch raw_calls
            self.assertIn("outer_call", fetch.raw_calls)
            self.assertNotIn("inner_only_call", fetch.raw_calls)
            # Complexity counts match_case + if + BoolOp + ExceptHandler, excluding nested inner()
            self.assertGreaterEqual(fetch.cyclomatic_complexity, 5)

    def test_analysis_and_resolution_additional_branches(self) -> None:
        from distillrepo.analysis import _normalize_to_known_module, resolve_import_from, safe_unparse
        from distillrepo.resolution import _closest_module, _find_target_qualified_name

        self.assertEqual(safe_unparse(None), "")
        self.assertIsNone(resolve_import_from("top_only", 1, "x", is_package=False))
        self.assertIsNone(_normalize_to_known_module("unknown.mod", {"pkg.a"}))
        self.assertIsNone(_closest_module({}, "unknown.mod"))
        self.assertIsNone(_find_target_qualified_name({}, "pkg.missing", "fn"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "__init__.py").write_text("", encoding="utf-8")
            (root / "dep.py").write_text(
                "class Worker:\n"
                "    def __init__(self):\n"
                "        self.v = 1\n"
                "    def run(self):\n"
                "        return self.v\n",
                encoding="utf-8",
            )
            long_body = [
                "import pkg.dep as dep_alias",
                "from .dep import *",
                "",
                "def outer(*args, **kwargs) -> int:",
                "    x = 1",
                "    def inner():",
                "        nonlocal x",
                "        x = 2",
                "    class LocalCls:",
                "        pass",
                "    if args:",
                "        def nested_in_if():",
                "            return 0",
                "        val = args[0]",
                "    else:",
                "        val = kwargs.get('k', 0)",
                "    err = RuntimeError('x')",
                "    if val < 0:",
                "        raise err",
                "    try:",
                "        return dep_alias.Worker().run()",
                "    except ValueError:",
                "        'ignored docstring'",
                "        pass",
            ]
            long_body.extend("    pad = 0" for _ in range(30))
            (root / "main.py").write_text("\n".join(long_body) + "\n", encoding="utf-8")
            # Long function with zero parameters exercises _unread_branch_notes early return
            no_param = ["def no_params():"] + ["    a = 1" for _ in range(42)]
            (root / "noparam.py").write_text("\n".join(no_param) + "\n", encoding="utf-8")

            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="main.py",
                entry_point_function="outer",
                use_jedi=True,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files(sorted(root.rglob("*.py")), cfg)
            self.assertIn("pkg.dep", files["pkg.main"].imports)
            self.assertEqual(files["pkg.main"].import_bindings.get("dep_alias"), "pkg.dep")
            outer = files["pkg.main"].functions["outer"]
            self.assertIn("-> int", outer.signature_text or "")
            self.assertIn("err", outer.raises)
            self.assertTrue(any("except ValueError swallowed" in s for s in outer.swallowed_handlers))
            self.assertTrue(any("kwargs unread on the if" in n for n in outer.unread_notes))
            self.assertEqual(files["pkg.noparam"].functions["no_params"].unread_notes, [])

            # _find_target_qualified_name finds method by simple name
            self.assertEqual(_find_target_qualified_name(files, "pkg.dep", "run"), "Worker.run")

            # Jedi resolves class instantiation to Worker.__init__ and tolerates Script/goto exceptions
            resolve_calls(files, cfg)
            jedi_targets = {(c.target_module_path, c.target_qualified_name) for c in outer.resolved_calls if c.resolution_kind == "jedi"}
            try:
                import jedi  # noqa: F401
                self.assertIn(("pkg.dep", "Worker.__init__"), jedi_targets)
            except ImportError:
                pass

            class BrokenScriptJedi:
                class Project:
                    def __init__(self, path: str) -> None:
                        self.path = path

                @staticmethod
                def Script(**kwargs):
                    raise RuntimeError("script fail")

            with patch("distillrepo.resolution._load_jedi", return_value=BrokenScriptJedi):
                self.assertEqual(resolve_calls(files, cfg), [])

            class BrokenGotoJedi:
                class Project:
                    def __init__(self, path: str) -> None:
                        self.path = path

                class Script:
                    def __init__(self, **kwargs) -> None:
                        pass

                    def goto(self, **kwargs):
                        raise RuntimeError("goto fail")

            with patch("distillrepo.resolution._load_jedi", return_value=BrokenGotoJedi):
                self.assertEqual(resolve_calls(files, cfg), [])

    def test_non_ascii_jedi_column_override_method_span_and_root_init_module_path(self) -> None:
        from distillrepo.analysis import module_path_for_file

        self.assertEqual(module_path_for_file(Path("__init__.py"), ""), "__init__")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "__init__.py").write_text("", encoding="utf-8")
            (root / "base.py").write_text(
                "class Base:\n"
                "    x = 1\n"
                "    y = 2\n"
                "    def save(self):\n"
                "        return 1\n",
                encoding="utf-8",
            )
            # Unrelated class also named Base in an unimported module must NOT match Child(Base)
            (root / "unrelated.py").write_text(
                "class Base:\n"
                "    def save(self):\n"
                "        return 999\n",
                encoding="utf-8",
            )
            (root / "child.py").write_text(
                "from .base import Base\n\n"
                "class Child(Base):\n"
                "    def save(self):\n"
                "        return 2\n\n"
                "def call_unicode():\n"
                "    svc = Child()\n"
                "    return 'café — 🚀' + str(svc.save())\n",
                encoding="utf-8",
            )
            cfg = Config(
                package_root=root,
                package_name="pkg",
                entry_point_module="child.py",
                entry_point_function="call_unicode",
                use_jedi=True,
                use_radon=False,
                use_vulture=False,
            )
            files = analyze_files(sorted(root.rglob("*.py")), cfg)
            overrides = files["pkg.child"].functions["Child.save"].overrides
            # Points to base method lines L4-5 (not base class L1-5) and excludes unimported pkg.unrelated
            self.assertEqual(overrides, ["pkg.base:Base.save L4-5"])

            resolve_calls(files, cfg)
            try:
                import jedi  # noqa: F401
            except ImportError:
                return
            jedi_targets = {
                (c.target_module_path, c.target_qualified_name)
                for c in files["pkg.child"].functions["call_unicode"].resolved_calls
                if c.resolution_kind == "jedi"
            }
            self.assertIn(("pkg.child", "Child.save"), jedi_targets)


if __name__ == "__main__":
    unittest.main()
