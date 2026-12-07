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
  # Repo Map                         (every class/function with disk-verified path:symbol, refs, signatures)
  # Subsystem Dependencies [OBSERVED](inter-subsystem edges + subsystem cycles)
  # Import Dependency Tree           (static module import graph)
  # Call Graph                       (entrypoint or inferred multi-root call forest)

[ SOURCE — Subsystem-Grouped, AST-Equivalent Compact by Default (`--verbatim` for Raw) ]
  # SUBSYSTEM: ...                   (related modules kept adjacent; per-file callers, overrides, swallowed exceptions)
  # [distill] module:symbol          (inline scope anchors + unread-param notes + end signatures on >=40-line functions)

[ MIDDLE — Re-Anchoring Checkpoint ]
  # Midpoint                         (compact path:symbol index + middle-third files callout)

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
  - **Ruff** (`F, B, PLE, S, BLE, ASYNC` with `B006, B023, S101` ignored — real bug, security, blind-except, and async checks without stylistic `TRY*` spam; repeated identical findings per file are consolidated into a single line listing all line numbers). Disable with `--no-ruff`.
  - **Type checker** (auto-detects `ty` → `pyrefly` → `basedpyright` → `pyright`). Disable with `--no-typecheck`.
  - **Jedi** (cross-file call resolution), **Radon** (cyclomatic complexity & maintainability), **Vulture** (unused-code candidates). Disable with `--no-jedi`, `--no-radon`, `--no-vulture`.
- **Independent disk-truth verification (ON by default):**
  - After writing the bundle, [`audit.py`](src/distillrepo/audit.py) independently re-parses the bundle against files on disk (without sharing code with the analyzer or renderer) to verify:
    - **`full` mode:** **node-for-node AST equivalence** in default compact mode (including folded constant-table counts and boundary items) or byte-for-byte equality under `--verbatim`, `path:symbol` consistency across all three maps, valid `# Static Pre-Flags` line numbers (including consolidated multi-line entries), `SyntaxError` reporting, `# IMPORTS` ↔ `# IMPORTED BY` symmetry, and secret/path confinement.
    - **`architecture` mode:** 100% class/function symbol fidelity and completeness for every included module block against disk AST, `# Class Hierarchy [OBSERVED]` accuracy, `# Parse Errors [STATIC]` reporting, `# IMPORTS` ↔ `# IMPORTED BY` symmetry, and absence of redundant map sections. Disable with `--no-verify`.

---

## Two Modes & AST-Preserving Compaction

`distillrepo` deliberately offers only **two** modes — both select the exact same files:

1. **`full` (default everywhere):** 100% of executable Python statements preserved (independently AST-audited against disk) plus the full static-analysis scaffolding and supplemental text files. By default, `full` mode applies **AST-preserving source compaction** that cuts 10%–58% of tokens on comment- and docstring-heavy repos without dropping a single line of control-flow logic:
   - Collapses multi-line docstrings to their **first complete sentence** (≤140 chars, never chopped mid-sentence; drops docstrings with no complete sentence, emitting `pass` if sole statement). Already-concise single-line docstrings are kept intact.
   - Strips license headers, boilerplate banners, and narration comments while **keeping** high-signal directives and developer markers (`# type: ignore`, `# noqa`, `# pragma`, `# ruff:`, `# mypy:`, `# pyright:`, `# fmt:`, `# TODO`, `# FIXME`, `# HACK`, `# XXX`, `# BUG`, `# WARNING`, `# INVARIANT`, `# SAFETY`, `#!` shebangs, and PEP 263 `coding:` cookies).
   - Folds giant pure-constant data containers (`dict`/`list`/`tuple`/`set` with ≥40 items and ≥1 KB) to their first 2 + `"__distill_omitted__": N` + last 1 item — valid Python syntax, zero loss of code logic.
   - Collapses excess blank lines and trailing whitespace outside string and f-string literals.
   - Pass **`--verbatim`** to disable compaction and preserve every character, comment, and docstring verbatim.
2. **`architecture` (`--review-mode architecture`):** A **linear, single-pass architectural blueprint** (typically **4×–33× smaller** than raw source, with zero 4× symbol-map duplication and no lint spam). Informed by static-analysis Code Property Graph & Software Architecture Recovery research, it surfaces:
   - **`# Architectural Coupling [OBSERVED]`:** Core/foundation modules (`Ca` fan-in) and orchestrators (`Ce` fan-out) with Robert Martin instability (`I = Ce / (Ca + Ce)`).
   - **`# External Dependencies [OBSERVED]`:** Third-party packages mapped to subsystems (excluding stdlib & internal modules).
   - **`# Class Hierarchy [OBSERVED]`:** Explicit inheritance relationships across the codebase.
   - **Data Models & Schemas:** Typed fields on `@dataclass`, Pydantic `BaseModel`, `TypedDict`, `NamedTuple`, `Enum`, and ORM models rendered inside each class signature (up to 12 fields per class).
   - **Topology & Flows:** Top-20 `# Hotspots`, `# Cycles`, `# Subsystem Dependencies`, `# Import Dependency Tree`, consolidated `# Boundaries & Sinks`, `# Source-to-Sink Paths`, `# Call Graph`, and one linear subsystem-grouped pass of module signatures & 1-line docstrings.
   - Prints a **100.0% section-by-section `Bundle composition`** in the CLI so you can see where every token goes. Ideal for onboarding onto a 1M+ token repo or doing Pass 1 before running `full` on a specific `--include-path` subsystem.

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

# Distill a specific repository path in `full` mode (AST-equivalent compact by default)
distillrepo path/to/repo

# Keep every comment, docstring, and blank line verbatim
distillrepo path/to/repo --verbatim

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

Verified across **106 real open-source Python repositories** passing independent disk-truth auditing with zero stderr (`scipy`, `numpy`, `scikit-learn`, `statsmodels`, `matplotlib`, `networkx`, `pydicom`, `nilearn`, `dipy`, `rich`, `adk-python`, `pydantic-ai`, `openai-agents-python`, `giskard`, `the-algorithm`, `hatch`, `datalad`, `xgboost`, `auto-sklearn`, etc.):

### `full` Mode (AST-Equivalent Compact Default vs Verbatim) & `architecture` Mode

| Repo | Original Tokens | `full` (Verbatim) | `full` (Compact Default) | `architecture` Blueprint | `architecture` Compression | Audit (`full` & `arch`) |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `pydicom` | 897,554 | 985,215 | 405,738 (**−58.8%**) | 27,109 | **33.1×** (3.0%) | OK |
| `rich` | 839,324 | 949,685 | 790,184 (**−16.8%**) | 44,057 | **19.1×** (5.2%) | OK |
| `networkx` | 1,350,300 | 1,638,353 | 979,350 (**−40.2%**) | 84,143 | **16.0×** (6.2%) | OK |
| `dipy` | 923,908 | 1,114,937 | 870,242 (**−21.9%**) | 63,089 | **14.6×** (6.8%) | OK |
| `scikit-learn` | 2,420,134 | — | 2,114,395 | 175,256 | **13.8×** (7.2%) | OK |
| `nilearn` | 630,702 | 757,659 | 572,315 (**−24.5%**) | 47,507 | **13.3×** (7.5%) | OK |
| `openai-agents-python` | 946,994 | — | 1,189,247 | 127,973 | **7.4×** (13.5%) | OK |
| `pydantic-ai` | 1,059,099 | 1,493,176 | 1,296,515 (**−13.2%**) | 170,902 | **6.2×** (16.1%) | OK |
| `distillrepo` | 63,356 | 89,510 | 88,324 (**−1.3%**) | 10,803 | **5.8×** (17.2%) | OK |
| `adk-python` | 309,386 | 478,996 | 385,018 (**−19.6%**) | 76,608 | **4.0×** (24.8%) | OK |

---

## Trust Boundaries

- **`[OBSERVED]`:** File paths, symbols, signatures, static imports, import cycles, subsystem dependencies/cycles, and swallowed exception handlers.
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
