# distillrepo

**Deterministic Python static analysis and disk-verified packaging for long-context LLM code reviews.**

`distillrepo` turns a Python repository into a single, structured, disk-audited review bundle (`distilled.<package>.<MMMDDYYYY>.py` or `.txt`) so frontier LLMs (Gemini, Claude, GPT) spend their attention on *semantic* bugs, race conditions, and design flaws instead of playing human `grep`.

---

## Why `distillrepo` Exists (and How It Differs from `repomix` / `gitingest`)

Generic bundlers like `repomix` and `gitingest` concatenate files into a flat text dump. They don't understand Python imports, call graphs, security sinks, or bugs that are deterministically catchable before an LLM reads line 1 — and they don't verify that their output matches disk.

Recent empirical research on LLM code review (2024–2026) highlights three failure modes that flat repo dumps walk straight into:

1. **Pure LLMs miss mechanical & cross-file bugs (high stochastic variance):**
   Single-pass LLM reviews routinely miss subtle inter-procedural dataflows and vary from run to run. Hybrid neuro-symbolic pipelines (*IRIS* ICLR 2025, *LLMDFA* NeurIPS 2024, *RepoAudit* ICML 2025) consistently show the winning pattern: **run deterministic symbolic static analysis first** to extract call chains, source-to-sink paths, and static findings, then hand those grounded facts to the LLM to reason about semantics and filter false positives.
2. **Long-context models still suffer from "Lost in the Middle":**
   Even with 200k–1M token context windows, LLM recall follows a U-shaped curve — strong at the beginning and end, degraded in the middle. When a bug spans a route handler at the top, a helper in the middle, and a sink at the bottom, flat concatenation puts the connecting logic into the attention dead zone.
3. **Cross-model second opinions beat any single model:**
   Empirical code-review benchmarks show single models catch ~50–64% of subtle defects, while feeding the *exact same* deterministic bundle to 2–3 frontier models pushes cumulative recall past 85%.

`distillrepo` is built around **100% deterministic Python analysis (zero local LLM / probabilistic layers)** and **independent disk-truth verification on every run**.

---

## How Bundle Shaping Defeats "Lost in the Middle"

Instead of a raw file dump, every bundle is shaped for U-shaped attention:

```text
[ BEGINNING — High-Attention Zone ]
  # Distillrepo Review Bundle        (mode, analyzers, observed vs heuristic trust boundary)
  # Start Here                       (entry point, highest fan-in module, Hotspots, Cycles)
  # Static Pre-Flags [STATIC]        (SyntaxErrors, mutable defaults, loop closures, async blocking calls; arity checks marked [heuristic resolution])
  # Boundaries & Sinks [HEURISTIC]   (pattern-matched entry, env, exec, http, db, deserialize, file-write sites)
  # Source-to-Sink Paths [HEURISTIC] (call-graph BFS chains from entry/env -> sensitive sink patterns)
  # Repo Map                         (every class/function with disk-verified Lstart-end, refs, signatures)
  # Subsystem Dependencies [OBSERVED](inter-subsystem edges + subsystem cycles)
  # Import Dependency Tree           (static module import graph)
  # Call Graph                       (entrypoint or inferred multi-root call forest)

[ SOURCE — Subsystem-Grouped, Verbatim in `full` Mode ]
  # SUBSYSTEM: ...                   (related modules kept adjacent; per-file callers, overrides, swallowed exceptions)
  # [distill] ... Lstart-end         (inline scope anchors + unread-param notes + end signatures on >=40-line functions)

[ MIDDLE — Re-Anchoring Checkpoint ]
  # Midpoint                         (compact path:symbol Lstart-end index + middle-third files callout)

[ END — High-Attention Zone ]
  # Closing Index                    (compact repository index repeated at the end)
  # Observations [HEURISTIC]
  # Analyzer Findings [STATIC]       (Ruff + ty/Pyrefly/BasedPyright findings)
  # Review Notes                     (neutral reporting guidance)
```

---

## What It Catches Deterministically (Before the LLM Reads Line 1)

Every run executes built-in AST + graph analysis **and automatically runs fast external analyzers when installed** (no opt-in flags to remember; gracefully skipped if not installed):

- **Compile / `SyntaxError` checks:** Broken Python files are surfaced at the top of `# Static Pre-Flags` and in CLI stdout — never silently ignored.
- **Built-in AST bug pre-flags (`# Static Pre-Flags [STATIC]`):**
  - In-repo call-site argument & keyword mismatches (tagged `[heuristic resolution]`; caught real runtime `TypeError`s in Google's `adk-python` and `auto-sklearn`).
  - Blocking calls inside `async def` (`time.sleep`, `requests.*`, `subprocess.run`, `urllib.request.urlopen`, `os.system`).
  - Mutable default arguments (`def f(x=[]):`) and late-binding loop closures (`lambda: i` inside `for i in ...`).
- **Per-file bug signals:** Swallowed exceptions (`bare except`, `except ...: pass`), unread parameters on long functions, method overrides, and cross-file callers.
- **Architectural & security structure:** Import cycles, subsystem dependency cycles, `# Boundaries & Sinks [HEURISTIC]`, and multi-hop `# Source-to-Sink Paths [HEURISTIC]` traced over the call graph.
- **Automatic external analyzers (when installed in `PATH`):**
  - **Ruff** (`F, B, PLE, S, BLE, selected TRY, ASYNC` — Flake8, Bugbear, Pylint errors in Rust, Bandit security, blind-except, async rules). Disable with `--no-ruff`.
  - **Type checker** (auto-detects `ty` → `pyrefly` → `basedpyright` → `pyright`). Disable with `--no-typecheck`.
  - **Jedi** (cross-file call resolution), **Radon** (cyclomatic complexity & maintainability), **Vulture** (unused-code candidates). Disable with `--no-jedi`, `--no-radon`, `--no-vulture`.
- **Independent disk-truth verification (ON by default):**
  - After writing the bundle, [audit.py](file:///Users/Reddy/dev/distillrepo/src/distillrepo/audit.py) independently re-parses the bundle against files on disk (without sharing code with the analyzer or renderer) to verify byte-for-byte `full`-mode source fidelity, exact AST line spans across all three maps, valid `# Static Pre-Flags` line numbers, `SyntaxError` reporting, `# IMPORTS` ↔ `# IMPORTED BY` symmetry, and secret/path confinement. Disable with `--no-verify`.

---

## Two Modes

`distillrepo` deliberately offers only **two** modes — both select the exact same files:

1. **`full` (default everywhere):** Every source line preserved verbatim (disk-audited) plus the full static-analysis scaffolding and supplemental text files. Use this for bug hunting, security audits, refactor reviews, and cross-model second opinions.
2. **`architecture` (`--review-mode architecture`):** Structure-only view containing all maps, graphs, subsystem cycles, boundaries, source-to-sink paths, static pre-flags, and module/class/function signatures + docstrings — with zero function bodies and no supplemental body dumps (typically 5x–20x smaller). Ideal for onboarding onto a 1M+ token repo or doing Pass 1 before running `full` on a specific `--include-path` subsystem.

---

## Installation

```bash
pip install distillrepo
```

Core static analyzers (**Ruff**, **Jedi**, **Radon**, and **Vulture**) are installed automatically with `distillrepo`.

For automatic static type checking as well (strongly recommended):

```bash
pip install "distillrepo[typecheck]"   # installs Astral's `ty`
# or install `pyrefly` / `basedpyright` in PATH — auto-detected automatically
```

---

## Quick Start

```bash
# Distill the current repo in `full` mode (auto-uses Git-tracked files when in a Git repo; verified by default)
distillrepo

# Distill a specific repository path in `full` mode
distillrepo path/to/repo

# Structure-only pass for a huge repo (Pass 1)
distillrepo path/to/repo --review-mode architecture

# Focus on specific subsystems or exclude noisy data/docs directories
distillrepo path/to/repo --include-path src/api src/core
distillrepo path/to/repo --exclude-paths docs fixtures autosklearn/metalearning/files

# Python-package-only / entrypoint-scoped analysis (skips Git supplemental files; optionally keep only reachable code)
distillrepo path/to/repo --no-git
distillrepo path/to/repo --entry-point-module cli.py --entry-point-function main --exclude-unreachable
```

---

## Unified File Selection & Safety Rules

By default, `distillrepo` automatically selects **Git-tracked files** whenever the target is inside a Git repository with tracked files (falling back to Python package discovery outside Git or when `--no-git` / `--entry-point-module` is specified). Both Git and `--include-path` follow the exact same predictable safety and noise denylist:

- **Always excluded by default:**
  - Secrets: `.env`, `.env.*` (except `.example`/`.sample`/`.template`), `*.key`, `*.pem`, `*.p12`, `*.pfx`, SSH private keys.
  - Unsafe / unusable: escaping or broken symlinks, generated `distilled.*` bundles, binary/non-UTF-8 files, files > 1 MB, compiled/archive/media suffixes (`.pyc`, `.so`, `.png`, `.pdf`, `.zip`, etc.).
  - Non-code bulk: `.ipynb` notebooks, lockfiles (`poetry.lock`, `uv.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, etc.), `.svg`, `.map`, `.min.js`, `.min.css`.
  - Tests (`test/`, `tests/`, `test_*.py`, `*_test.py`) unless `--include-tests` is passed (or a test path is explicitly named via `--include-path`).
- **`--no-git` / non-Git package mode** selects Python files (`.py`) only.
- **100% Token-Share & Skew Diagnostics:** Every run prints a 100.0% per-file token share, 100.0% per-directory share, `Token distribution:` (`median`, `p90`, `max`, `top-5`), `Bundle composition:` (`full` mode), and automatic `Token skew:` alerts when unusually large files or long-tail data directories dominate the bundle — so you know immediately what to pass to `--exclude-paths`.

---

## Real-World Verification Benchmarks

Verified across **45 diverse open-source Python repositories (89 runs)** passing independent disk-truth auditing with zero stderr:

| Repo | Shape | Mode | Time | Files / Symbols | Original → Bundle Tokens | Overhead / Compression | Audit |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| `simple-evals` | Eval suite | `--git` (`full`, Jedi on) | 6.2s | 18 / 101 | 65,226 → 77,788 | +19.3% overhead | OK |
| `rich` | Utility library | `full` (Jedi on) | 10.9s | 100 / 833 | 295,361 → 386,191 | +30.8% overhead | OK |
| `hatch` | CLI / packaging (`src/`) | `--git` (`full`) | 2.2s | 155 / 767 | 210,886 → 296,302 | +40.5% overhead | OK |
| `seaborn` | Plotting library | `--git` (`full`) | 1.4s | 68 / 418 | 228,751 → 277,764 | +21.4% overhead | OK |
| `adk-python` | Namespace pkg (`src/google/`) | `--git` (`full`) | 2.3s | 263 / 844 | 309,386 → 478,951 | +54.8% overhead | OK |
| `pydantic-ai` | Monorepo SDK | `--git` (`full`) | 6.2s | 279 / 2,410 | 1,059,099 → 1,491,989 | +40.9% overhead | OK |
| `openai-agents-python` | Agent SDK (`src/`) | `--git` (`full`) | 5.4s | 305 / 2,190 | 1,119,026 → 1,477,416 | +32.0% overhead | OK |
| `networkx` | Large API library | `full` | 6.4s | 288 / 1,973 | 1,008,946 → 1,250,153 | +23.9% overhead | OK |
| `dipy` | Cython/Python science lib | `--git` (`full`) | 4.3s | 257 / 1,649 | 922,790 → 1,114,128 | +20.7% overhead | OK |
| `xgboost` | Polyglot C++/R/Py repo | `--git` (`full`) | 0.7s | 41 / 141 | 981,661 → 1,009,952 | +2.9% overhead | OK |

---

## Trust Boundaries

- **`[OBSERVED]`:** File paths, line spans, signatures, static imports, import cycles, subsystem dependencies/cycles, and swallowed exception handlers.
- **`[STATIC]`:** `SyntaxError`s, local AST pre-flags (mutable defaults, late-binding loop closures, blocking calls in `async def`), and Ruff / type-checker findings. (Call-site arity flags depend on static call resolution and are marked `[heuristic resolution]`.)
- **`[HEURISTIC]`:** Reference counts, callers, call graph, pattern-matched `# Boundaries & Sinks`, `# Source-to-Sink Paths`, hotspot scores, overrides, unread parameters, root reachability ("not reached" is not dead code), and Vulture unused candidates. Dynamic imports, lazy exports, and runtime plugin registries may not appear statically.

---

## Python API

```python
from pathlib import Path
from distillrepo import Config, analyze, audit_bundle, bundle

config = Config(
    package_root=Path("src/my_pkg"),
    package_name="my_pkg",
    entry_point_module="__init__.py",
    entry_point_function=None,
    review_mode="full",
    analysis_kind="library",
)
result = analyze(config)
text = bundle(config)
report = audit_bundle(text, config.package_root)
assert report.ok, report.issues
```

## License

Apache-2.0
