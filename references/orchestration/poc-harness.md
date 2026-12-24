# Orchestration — PoC Harness Selection & Evidence Tiers

> **Load when:** building an executable proof-of-concept or a fix patch — i.e. running `/auditor:poc` or `/auditor:patch`, choosing a harness framework for a confirmed finding, or recording a `[PoC-*]` / `[FIX-*]` evidence tier.

A PoC turns an **asserted** finding into a **demonstrated** one. It never invents a
finding — Rule 5b (`OUTPUT-RULES.md`) must already have confirmed the finding with a
filled Reachability + Math/State-Bounds block (Attacker-Model for N ≥ 7). This
reference decides *which* harness reproduces it and *what tier* the result earns.

**Templates:** the crate the `poc-engineer` fills lives at
`<auditor-skill root>/templates/poc/` (feature-gated `vulnerable`/`fixed` arms,
`tests/exploit.rs` + `tests/fixed_blocked.rs`, `shared-test-utils`, `run.sh`). The patch
templates live at `<auditor-skill root>/templates/patch/`. `<auditor-skill root>` is the
absolute installation path the invoking command or skill gave you, never the working
directory, which is usually the audited repo (`OUTPUT-RULES.md` Rule 11e): copy the
scaffold from there, never from a relative `templates/` path.

**One rule above all:** *executable evidence outranks prose, but prose is never
removed.* An unbuildable or un-forkable target still yields a complete finding — you
downgrade the **evidence tier**, never the **severity**. A named blocker with the
prose PoC intact is honest; a fabricated green test is not.

---

## 1. Toolchain gates (detect — never assume)

Probe what is actually installed before choosing a framework. A missing tool is a
*blocker to name in the report*, not a reason to skip the finding or fake a result.

**Execution gate ([`OUTPUT-RULES.md` Rule 11a](../../OUTPUT-RULES.md#rule-11-operating-safety)).**
Building a PoC runs code — the build scripts and proc-macros of its dependencies, then
its tests — and the crate can carry target code or crates taken from the target's
manifest. So every PoC runs in the execution mode in force: the one intake recorded (for an
incident, the mode the ledger header records), written as one word (`isolated`
inside the isolated runner, `native`, or `none`) to `<R>/exec-mode`, and native when
nothing is recorded. `"<auditor-skill root>/templates/poc/run.sh" --crate <R>/poc/<ID>`
takes the stricter of `AUDITOR_EXEC_MODE`, strict mode (`OUTPUT-RULES.md` Rule 11f,
which makes it isolated at least) and the `exec-mode` of every run directory its
arguments name, `none` being the strictest; a copy inside the crate, run as
`./run.sh`, reads `AUDITOR_EXEC_MODE`, `AUDITOR_STRICT` and its own `<R>/exec-mode` and
`<R>/strict`. With `none`, or with a `--mode` that names another mode, it exits 3
before it compiles anything, which makes the PoC `[PoC-ATTEMPTED]`; with nothing
recorded it builds natively and a `>> note:` line says so. The agent can write
`<R>/exec-mode`, so for a source you do not trust start Claude Code with the strict
launch line (Rule 11f), whose `AUDITOR_STRICT=1` and `AUDITOR_EXEC_MODE=isolated` no
file can loosen. In isolated mode `run.sh`
first checks that no key, cloud or registry credential is readable and no agent
socket reachable (`scripts/lib/isolation.sh`), and stops if one is or if the check
cannot finish; in native mode it prints their kinds and counts as a `>> warning:`
line, which the report records as it stands. Every cargo call and test binary then
runs in a cleaned environment with a throwaway `HOME` and Solana keypair, and every
build and test runs offline, after the downloads. Nothing asks for the mode after
intake: the command reads `<R>/exec-mode`, writes there a mode only an older run
directory's `intake.md` §8 or one-word ledger header records (never a ledger's
`in force:` part), and hands the mode on;
`poc-engineer` and `patch-engineer` use the mode the command hands them and never ask. Build and test the crate only through `run.sh`. As a second layer, `run.sh`
never builds inside the target tree: cargo reads `.cargo/config*` and rustup reads `rust-toolchain*` from every
parent directory, so a crate built under `audit_<n>/poc/` or `incident_<n>/poc/`
would pick up the target's rustc wrapper, runner, linker, `[env]` and toolchain.
`run.sh` copies the crate to a scratch directory outside the tree and builds it there
with a pinned toolchain; it refuses a crate holding a symbolic link, a `.cargo/`
directory, a `rust-toolchain*` file, a version manager's file (`.tool-versions`,
`.python-version`, `.prototools`, mise's config) or a name that is not printable ASCII,
and a `path` dependency on target crates must be absolute. It also refuses the crate's own build-time code, in either mode and
before anything compiles: from `cargo metadata --no-deps` in the scratch copy, a build
script (`build = false` turns one off), a proc-macro package, a `Cargo.toml` inside
the crate that is not a member of its workspace, a workspace root other than the crate
itself, or a target other than the library and the tests (a bin, an example, a bench, a
`dylib` or `staticlib`); from the manifests, a `[patch]` or `[replace]` table or a
`cargo-features` key; and from the crate's own Rust code, a crate-level
`#![feature(...)]`, inline assembly or the `link` attribute (not what a dependency's macro writes: a name it pastes together from pieces, as the `paste` crate's `[<glo bal_as m>]` becomes `global_asm`, passes). Code generated at build time is checked into the crate instead. A
`path` dependency outside the crate is not refused: its build script runs in the
recorded mode. Before its final line `run.sh` names the non-registry code in the
build: the path and git dependencies in the resolved `Cargo.lock` and those from a
registry other than crates.io, and each file from outside the crate that rustc's
dep-info lists for the crate's own units (a `#[path]` module, an `include!`,
`include_str!` or `include_bytes!` file), in the test build and in each arm's SBF
build (a build that left no dep-info where cargo up to 1.99 or cargo 1.100 keeps it stops the run, exit 3); what a dependency's proc macro reads on its own is not listed, nor what inline assembly that a dependency's macro writes reads. `run.sh` builds both arms and their test binaries before either test runs, so nothing a test writes in the scratch copy reaches a build. Since the vulnerable arm's builds run its dependencies' build scripts and proc macros there, it checks the crate again right before the fixed arm builds, and stops when the checks now refuse it or `cargo metadata` gives other packages, targets, features or dependencies than at first, or when a test build compiled a target of the crate that the first `cargo metadata` did not list; an arm's bytes or test binary that changed after its build stop it too. What the vulnerable arm's test leaves behind can still reach the fixed arm's test, though no build: a process it leaves running can still act while the fixed test runs, and on Linux a shared library it writes into the test binaries' `deps/` directory, the one above it or the toolchain's target library directory loads into the fixed arm's test binary in place of the system's copy (the template's `README.md` says why). Building the target itself (for example `cargo build-sbf` /
`anchor build` on the client tree to get its `.so`) runs target code in the same mode.
An incident whose root cause is supply chain / CI is never built natively, and its PoC
never builds or links the target's crates in any mode, since they may be the payload:
it runs on the dumped program bytes alone (`run.sh` prebuilt mode), with the
template's own crates. In native mode no PoC runs while the `INCIDENTS.json` of any of the auditor's own incident directories in the working directory (an `incident_<n>` as `rundir.sh` makes it, its `.gitignore` holding exactly `*`) records such an incident or cannot be read; another `Incident*` folder, such as a client's in an archive, is passed over with a note. If the recorded mode cannot run the PoC, record
`[PoC-ATTEMPTED]` with the blocker "no isolated runner" and keep the prose PoC.

**Build cache.** `run.sh` builds every run in a fresh scratch directory, so each run
compiles the whole dependency graph from cold. To reuse compiled dependencies between
runs of one engagement, create the cache once per engagement with
`"<auditor-skill root>/templates/poc/run.sh" --new-cache` — inside the isolated runner in
isolated mode — and record the path it prints next to the execution mode (`intake.md`
§8, or for an incident the ledger header). Pass it to every `run.sh` call as `--cache
<dir>` (`CARGO_TARGET_DIR` for `./run.sh`), and delete it when the engagement ends;
`--cache` takes only a directory `--new-cache` made. Never point `CARGO_TARGET_DIR` or
`CARGO_BUILD_TARGET_DIR` inside the target tree or at a directory you did not create:
cargo trusts the build outputs it finds there. The `.so` files stay in the scratch copy
(`SBF_OUT_DIR`). PoC crates of one engagement often share a package name, so their
artifacts land on the same cache paths: `run.sh` holds a lock inside the directory
cargo builds into (cargo metadata's `target_directory`, which a `target-dir` in the
user's own cargo config also sets) from its first build until its last test exits, and
re-stamps its scratch copy under it. A run waits up to `POC_LOCK_WAIT` seconds (default 900) for the
lock, then exits 3, and a run that finds one of its own units reported as already
built, without having built it, exits 3.

**Dependency pins.** The template ships a `Cargo.lock` that pins its whole dependency
graph at releases published at least 14 days before the template shipped, and sets
`rust-version` with resolver 3, so a crate it does not pin yet resolves to a release
the platform-tools rustc builds. An unmodified template resolves to that lock, and a
PoC that adds crates keeps every pin it does not need to move. Copy the template with
its lock, never delete the lock, and when cargo reports a conflict with a pinned
release, move only that pin through `run.sh`: `--update-pins "<crate>@<pinned version>"`
runs `cargo update -p` in the scratch copy before the build, and the moved lock comes
back with the crate. `run.sh` prints a line when a crate has no `Cargo.lock`.

**Runners you write.** `templates/poc/run.sh` is the runner for the template's crate. A
Trident or cargo-fuzz target or a Surfpool scenario has no template, so `poc-engineer`
writes its `run.sh` in its crate, `<R>/poc/<ID>/run.sh`, and that runner keeps both rules
above. It starts with these lines verbatim (`agents/poc-engineer.md` gives them with the
installation's path filled in). Like `run.sh --crate`, they find `<R>` from the runner's
own path, wherever the runner is started from, and take the stricter of `<R>/exec-mode`,
`AUDITOR_EXEC_MODE` and strict mode (`AUDITOR_STRICT`, read as Rule 11f reads it, or a
`strict` entry in their own `<R>`), native when none of them says anything. They stop the run when `exec-mode` is not a regular file holding one
word, none, isolated or native, and at most one newline after it, as `run.sh` reads it; an
`AUDITOR_EXEC_MODE` other than none, isolated or native is left as it is, and `run.sh`'s
mode gate, which they apply next, stops on it. In isolated mode they then run the credential
self-check through `probe.sh --only isolation`. Each stop is an exit 3 before the runner
copies or builds anything:

```bash
RUN_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P) || exit 3
RUN_DIR=${RUN_DIR%/poc/*}
AUDITOR_ROOT='<auditor-skill root>'
RECORDED=
if [ -e "$RUN_DIR/exec-mode" ] || [ -L "$RUN_DIR/exec-mode" ]; then
  if [ -f "$RUN_DIR/exec-mode" ] && [ ! -L "$RUN_DIR/exec-mode" ]; then RECORDED=$(head -c 10 "$RUN_DIR/exec-mode" 2>/dev/null || true); fi
  case "$RECORDED" in none|isolated|native) [ "$(wc -c < "$RUN_DIR/exec-mode")" -le $(( ${#RECORDED} + 1 )) ] || RECORDED= ;; esac
  case "$RECORDED" in
    none|isolated|native) ;;
    *)
      echo "[PoC-ATTEMPTED] blocker: ${RUN_DIR##*/}/exec-mode is not a regular file holding one word, none, isolated or native — nothing was copied or built." >&2
      exit 3
      ;;
  esac
fi
STRICT=
case "${AUDITOR_STRICT:-}" in
  ''|0|[Ff][Aa][Ll][Ss][Ee]|[Nn][Oo]|[Oo][Ff][Ff]) ;;
  1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]) STRICT=isolated ;;
  *)
    STRICT=isolated STRICT_SHOWN=${AUDITOR_STRICT//[[:cntrl:]]/?}
    [ "${#STRICT_SHOWN}" -le 200 ] || STRICT_SHOWN="${STRICT_SHOWN:0:200}..."
    echo ">> note: AUDITOR_STRICT is '$STRICT_SHOWN', read as on"
    ;;
esac
if [ -e "$RUN_DIR/strict" ] || [ -L "$RUN_DIR/strict" ]; then STRICT=isolated; fi
case "${AUDITOR_EXEC_MODE:-none}" in
  none|isolated|native)
    case " $RECORDED ${AUDITOR_EXEC_MODE:-} $STRICT " in
      *" none "*) AUDITOR_EXEC_MODE=none ;;
      *" isolated "*) AUDITOR_EXEC_MODE=isolated ;;
      *) AUDITOR_EXEC_MODE=native ;;
    esac
    ;;
esac
case "${AUDITOR_EXEC_MODE:-}" in
  isolated|native) ;;
  *)
    echo "[PoC-ATTEMPTED] blocker: AUDITOR_EXEC_MODE is '${AUDITOR_EXEC_MODE:-}', not isolated or native — nothing was copied or built." >&2
    echo "Building this crate runs code (dependency build scripts and proc-macros, then the tests), so AUDITOR_EXEC_MODE holds isolated, inside the isolated runner, or native, on this host (the report then states that the PoC build ran on this host); unset, it means native, or isolated in strict mode (OUTPUT-RULES.md Rules 11a and 11f, QUESTIONS.md Q46)." >&2
    exit 3
    ;;
esac
if [ "$AUDITOR_EXEC_MODE" = isolated ] && [ "$("$AUDITOR_ROOT/scripts/runner/probe.sh" --only isolation 2>/dev/null)" != 'isolation: none of the credentials the self-check reads is readable' ]; then
  echo "[PoC-ATTEMPTED] blocker: isolated mode, but this is not the isolated runner (scripts/runner/probe.sh --only isolation lists what is readable) — nothing was copied or built." >&2
  exit 3
fi
```

Then it builds and runs from a scratch copy outside the target tree, as `run.sh` does:
a directory from `mktemp -d "${TMPDIR:-/tmp}/auditor-poc.XXXXXX"`, the crate copied in
without `target/`, refusing a symbolic link, a `.cargo/` directory or a
`rust-toolchain*` file; `RUSTUP_TOOLCHAIN` pinned; every `cargo`, `trident` or
`surfpool` command started from that copy; a `path` dependency on target crates
absolute. A runner without both is not a PoC runner, and the tier is `[PoC-ATTEMPTED]`.
Such a runner is code the agent wrote, so no command pre-approves it: each run asks for approval.

**Run the probes below through `"<auditor-skill root>/scripts/runner/probe.sh"`,
never from inside the target tree** (Rule 11a). It asks each tool for its version from a
scratch directory outside it, with `RUSTUP_TOOLCHAIN` pinned. Inside the target tree,
the target's `.cargo/config*` can define an `[alias]` named `build-sbf` or `fuzz` that
shadows the real subcommand (cargo only warns), and a parent `rust-toolchain*` that
names a `path` toolchain runs even on a bare `cargo --version`. Its `isolation:` line
says whether this machine passes the isolated runner's credential check.

| Gate | Detect | Enables | If absent |
|------|--------|---------|-----------|
| **`cargo build-sbf`** (platform-tools ≥ **v1.54** / cargo ≥ **1.85**) | `cargo build-sbf --version`, probe.sh's `cargo-build-sbf` line; check the bundled cargo ≥ 1.85 (default bundle is v1.51/cargo 1.84 and **cannot** parse the edition2024 manifests in the modern `mollusk-svm`/`litesvm` dep tree — pass `--tools-version v1.54`) | Mollusk **and** LiteSVM PoCs (both load a compiled `.so`) | No on-chain executable PoC → `[PoC-ATTEMPTED]`, keep prose. Name it: "install Agave platform-tools ≥ v1.54". |
| **Surfpool** (CLI + MCP) | `surfpool --version` on PATH; the surfpool MCP reachable | mainnet-fork economic/oracle/MEV reproduction with a real P/L. The fork loads state from the RPC datasource it is started with (`--rpc-url` / `--network`), which receives the program ids and account addresses it fetches: the report lists that provider and what it was sent (`OUTPUT-RULES.md` Rule 11b) | No fork simulation → fall back to Mollusk/LiteSVM if the logic is modelable, else `[PoC-ATTEMPTED]`. Name it: "surfpool CLI + MCP unreachable / fork state unavailable". |
| **Trident** (stateful SVM fuzzer) | `trident --version` on PATH | coverage-guided multi-instruction fuzzing → crash/invariant artifact | Try `cargo fuzz` (below); if neither, keep the prose invariant argument → `[PoC-ATTEMPTED]`. |
| **cargo-fuzz** (libFuzzer unit fuzz) | `cargo fuzz --version` on PATH, probe.sh's `cargo-fuzz` line | fuzzing a single pure function (parse/deser/math) → crashing input | If absent, a hand-written failing unit test on the boundary value is the fallback; else `[PoC-ATTEMPTED]`. |

Record which gates passed in the finding's PoC block. `run.sh` in `templates/poc/`
self-detects `cargo-build-sbf` and exits `3` with a named blocker when it is missing —
mirror that discipline for the other tools.

---

## 2. Framework-selection matrix (finding type → harness)

Pick by what the bug actually *is*. The cheapest harness that faithfully reproduces
the flaw wins — do not reach for a mainnet fork when a single-instruction Mollusk test
proves it deterministically.

| Finding type | Harness | Why | Tier on success |
|--------------|---------|-----|-----------------|
| logic / access-control / **signer** / **owner** / **PDA** / **CPI-target** / arithmetic contained in **one instruction** | **Mollusk** (single `process_instruction`) | fastest, deterministic, in-process; one crafted ix against one `.so` | `[PoC-REPRODUCED]` |
| **multi-step lifecycle** — init → mutate → withdraw; **reinit**; **close → revival**; any bug living in cross-instruction state | **LiteSVM** stateful sequence | replays an ordered instruction sequence and carries state between them, which a single-ix runner cannot | `[PoC-REPRODUCED]` |
| **economic / oracle / MEV / first-depositor** — value depends on live pool/oracle state or ordering | **Surfpool mainnet-fork** | reproduce deposit → manipulate → withdraw against forked real state for a concrete net **P/L** figure | `[PoC-SIM-REPRODUCED]` |
| **parse / deser / math** that is **fuzz-discoverable** (the crashing input is not obvious) | **Trident stateful** (default) or **cargo-fuzz unit** (pure function) | let the fuzzer *find* the input; emit the crashing artifact as the proof | `[PoC-FUZZ-REPRODUCED]` |
| **off-chain** TS/Rust client, indexer, keeper, backend | **cargo-fuzz** / **vitest** / **proptest** on the off-chain code | the bug is not on-chain; prove it where it lives | `[PoC-FUZZ-REPRODUCED]` (fuzz) or `[PoC-REPRODUCED]` (deterministic test) |

Escalation discipline (from `boundary-map.md` §"FV / harness delegation gates"): a
**stateful Trident sequence is the primary bug-finder** for non-trivial programs —
proptest-on-pure-functions is a cheap first probe, not the destination. Do **not**
escalate to deductive FV (Certora/Kani) for a property a stateful fuzzer surfaces in
minutes, and **skip FV entirely when the instruction's outcome is decided by a CPI
into untrusted/foreign code** — mock that boundary adversarially in Trident instead
and note the abstention in the report's Assumptions & Simplifications.

---

## 3. Evidence-tier fallback ladder

Award the **highest tier the available tooling actually reached**, then stop. Each
rung down is a real, reportable finding — the ladder degrades gracefully to prose.

```
[PoC-REPRODUCED]       Mollusk (or LiteSVM) executed the exploit: it SUCCEEDS on the
   (strongest)         vulnerable arm and is REJECTED on the fixed arm. Deterministic.
        │
[PoC-SIM-REPRODUCED]   Reproduced on a Surfpool mainnet-fork with a recorded net P/L
        │              (economic / oracle / MEV — value needs live forked state).
        │
[PoC-FUZZ-REPRODUCED]  A Trident / cargo-fuzz target produced the crashing or
        │              invariant-breaking input; the corpus/crash artifact is saved.
        │
[PoC-ATTEMPTED]        A required tool was absent (no cargo build-sbf, surfpool
        │              unreachable, fork state unavailable), the recorded execution
        │              mode could not run it (no isolated runner — Rule 11a), run.sh
        │              exited 3 ("PoC re-run needed"; a harness error after one
        │              repair pass), OR the flaw could not be minimized into a
        │              standalone crate. Name the exact blocker, KEEP the prose PoC,
        │              record what a maintainer must install/provide.
        │
[PoC-PROSE]            No executable attempt applicable/possible; the structured
   (weakest, still      attacker-narrative PoC (actor → capability → steps → guard
    a valid finding)    bypassed → quantified outcome) stands on its own. A prose PoC
                        is a first-class Rule 5b proof form.
```

**Never fabricate a passing test to climb the ladder.** An asserted-only-in-prose
finding recorded as `[PoC-PROSE]`/`[PoC-ATTEMPTED]` is honest; a faked green test is
not. Downgrading the tier never downgrades the finding's severity or removes its prose.

**The contract assertions.** `tests/exploit.rs` asserts the effect with
`assert_exploit_effect!` (the account the attack changes, how to read the field, and the
concrete value the attack leaves there, which the account did not hold before), and
`tests/fixed_blocked.rs` asserts the guard's exact error with
`assert_exploit_rejected_with!` (a value compared with `==`, never a pattern). Each
macro, the any-result `assert_exploit_succeeds!` / `assert_exploit_rejected!` of a
model included, runs the attack itself and returns its result: on Mollusk, the runner,
one instruction and its account list; on LiteSVM, the runner and one signed legacy
`Transaction`, with any setup sent before it. A Mollusk PoC is one instruction; a
sequence goes to LiteSVM, whose PoC adds `litesvm = "0.13"` and loads the program
through `litesvm_for!`. For a fix the team deployed, whose error is not known in
advance, the fixed arm uses `assert_exploit_blocked!` instead, with a positive control
that the macro runs on the same runner (on LiteSVM, on a clone of it): a legitimate
call (the instruction the finding concerns, with valid accounts and signers), to the
same program and from the same state of the account the attack targets, goes through
and changes that account, and the attack then fails with an error that is not a
harness error and leaves that account unchanged. A control for another program, from
another state, that fails or that changes nothing makes the run inconclusive. When no
legitimate call can show the change on those bytes (a hotfix that turned the
instruction off), pin the hotfix's error with `assert_exploit_rejected_with!` instead:
a failure alone is never a block. That swap changes the assertion, so it is a new
check, reported with its reason, never part of a harness repair.

Each assertion leaves a marker once its attack has run and another when it holds, each
tagged with the test that ran it. A failed test is a verdict (exit 1 or 2) only when an
assertion of that arm ran and did not hold, and one test's inconclusive result does not
hide another test's failed assertion. It is inconclusive, exit 3, when it failed before
any assertion ran (the program did not load, the setup panicked) or the harness could
not decide: a harness error such as `Custom(4100)` or a short account list, on either
arm, an effect the account already held before the attack, a read that does not fit the
account, or a control that failed. In a model run as on prebuilt bytes, `run.sh`
accepts an arm only with a held assertion of that arm, and only when every program the
runner helpers (`mollusk_for`, `litesvm_for!`) loaded is the `.so` `run.sh` placed,
unchanged after the test (each load records its path and zero-trimmed sha256): load
the program under test only through them, by name. In every macro the attack must
also target one of those loaded program ids — an instruction or transaction aimed at
the System program or an added helper is inconclusive, since its outcome did not come
from the placed bytes — and a LiteSVM transaction that failed in an instruction for
another program is inconclusive too. On prebuilt bytes the vulnerable
arm counts only on `assert_exploit_effect!` and the fixed arm only on
`assert_exploit_rejected_with!` or `assert_exploit_blocked!`. When the pinned error is
itself harness-class (a fix that now needs an extra account), it holds, and the run's
`fixed arm:` line (on prebuilt bytes with `--fixed-so`) says so: the positive control is
then the vulnerable arm, which runs the byte-identical attack and shows it fits the
program. The markers are a floor, not proof: whoever reads the PoC still checks that
the assertion states the finding's effect and the guard's error.

**Exit 3: flag every one, repair a harness error once.** Every `run.sh` exit 3 decides
nothing, and none is filed silently. The finding block and, for an incident,
`LEDGER.md` record `[PoC-ATTEMPTED]` with `run.sh`'s blocker line verbatim as the
reason and the flag "PoC re-run needed", which stays until a re-run decides. A harness
error also gets at least one repair-and-retry pass from `poc-engineer`. A harness error
is an inconclusive arm (`… arm is inconclusive: …`: a wrong program id, a missing or
misordered account, a harness that does not match the program), or a test that no
longer builds against the refreshed harness copy. The pass fixes only the PoC's
harness setup — mirrored in both test files, so the two attacks stay byte-identical —
and re-runs through `run.sh`. The repair never changes the assertions, the expected
error or effect, or the target, and its diff is kept next to the PoC as
`harness-repair.diff`. Any other exit 3 (the execution mode `none`, no toolchain, a bad
input, a refused crate, the build lock) gets no repair pass: the PoC is re-run once what
its line names is fixed. If the repaired re-run is still inconclusive, the finding stays
`[PoC-ATTEMPTED]` with the error and the flag.

**Checking the harness copy.** Every marker comes from code inside the PoC crate, so
before a command trusts an `OK` line it compares the crate's `shared-test-utils/` with
the installation's (only the version requirements in `shared-test-utils/Cargo.toml` may
differ), and, for a `./run.sh` run, the crate's `run.sh` with the installation's
`templates/poc/run.sh` byte for byte (`run.sh --crate` runs the installation's own). A
re-run — `/auditor:patch`, re-audit step 4b, an incident's `--fixed-so` run — first
refreshes `shared-test-utils/src/` from the installation. A copy
that differs is not evidence: refresh it, re-run, and record the difference. `run.sh`
itself binds the build to that copy: it exits 3 when the crate does not depend on
`<crate>/shared-test-utils` under the import name `shared_test_utils`, when another
dependency takes that import name (spelled with `-` or `_`), or when an arm's build
compiles a `shared_test_utils` from anywhere else, or none. Read the run's
non-registry line as well: it names any path, git or other-registry dependency and
each file from outside the crate that the build's dep-info lists.

**Leg 3 of an incident** (`references/detection-response/README.md`) is met only by a
`run.sh` run on prebuilt bytes that ends with

```
OK: reproduced on prebuilt bytes — vulnerable sha256=<64 hex> → [PoC-REPRODUCED]
```

(with `--fixed-so`, the same line also names `fixed sha256=<…>` and how the fixed arm
held), where `<64 hex>` is the zero-trimmed sha256 recorded for the incident snapshot
or the hash-matched build. `--vulnerable-so incident_<n>/bin/<program>.so` alone is
enough for Leg 3: no fix needs to exist yet. A LiteSVM PoC reaches the same line when
it loads the program through `litesvm_for!` and asserts with the macros' LiteSVM forms. A run of the crate's own
arms, a model, prints another line and never satisfies Leg 3, whatever its tier.

**Migrating a 7.6.0 or earlier PoC.** A PoC written against those macros fails to build
once a re-run refreshes its harness copy — each old form that took the result, such as
`assert_exploit_effect!(outcome, before: …)` or `assert_exploit_succeeds!(outcome, …)`,
is now a `compile_error!` that names the new one. Rewriting each call into the
form that runs the attack itself, keeping the same `account`, `read`, `expect` /
`error` and `why`, is a harness repair (it changes how the attack runs, not what is
asserted): about five lines per test, recorded in `harness-repair.diff`.

---

## 4. Fix tiers (the patch side)

After a PoC exists, `/auditor:patch` proposes a minimal idiomatic diff and proves it by
re-running that PoC. The verdict maps to the report's **Auditor Verification** field
(templates: `templates/patch/patch.md` + `VERIFICATION.md`).

```
[FIX-VERIFIED]      Diff applied to a SCRATCH clone, rebuilt, and the finding's PoC
   (strongest)      re-ran and now REVERTS — closure shown by execution. Optional
        │           mewt-mutation / blast-radius clean.
        │
[FIX-INSUFFICIENT]  The diff does not fully close the bound: the PoC still exploits a
        │           residual path, a mutant survives on the patched line, or an
        │           adjacent path regressed (blast-radius). State what remains open.
        │
[FIX-PROPOSED]      A minimal idiomatic diff re-derived from the code closes the cited
   (weakest)        bound, but NO executable PoC was available to run the revert.
                    Verified by reasoning, flagged not-yet-executed — never silently
                    promoted to [FIX-VERIFIED].
```

A cosmetic patch ≠ FIXED. `[FIX-VERIFIED]` requires an *executed* revert of the
finding's own exploit — a diff that merely reads plausibly is `[FIX-PROPOSED]` at most.
The scratch-worktree rebuild runs target-controlled code (Rule 11a): it uses the
execution mode recorded at intake, and when that mode cannot run it the patch stays
`[FIX-PROPOSED]`.
Opt-in Trail of Bits `post-patch-validation` (`/auditor:patch --post-patch-validation`,
isolated mode only, on a disposable clone) is optional evidence that can only lower a
tier: a finding in its result turns `[FIX-VERIFIED]` into `[FIX-INSUFFICIENT]`, with that
check as the reason; a `[FIX-PROPOSED]` or `[FIX-INSUFFICIENT]` patch keeps its tier and
records the finding under Residual, and nothing else in its result changes a tier.
The patch is a **proposal**: the auditor stays read-only on the client tree and hands
back the diff plus this verification record for the client to apply and re-test.

**Re-detonating against the target's own build.** The PoC proves the patch either on
the minimized model or on the target itself. On the minimized model the crate's
`fixed.rs` is its `vulnerable.rs` with the patch transplanted, and `run.sh` with no
overrides must exit 0 (`VERIFICATION.md` §2; re-audit step 4b checks a client's fix the
same way). On the target itself, `run.sh` runs with `--vulnerable-so` set to the
unpatched build and `--fixed-so` to the patched one, each a file under a run
directory's `exec/` or `bin/`. That is prebuilt mode: `run.sh`
exits 3 unless both files are ELF programs and each arm's contract assertion ran and
held on the bytes `run.sh` placed, `assert_exploit_effect!` on the unpatched bytes and
`assert_exploit_rejected_with!` on the patched ones. Our patch is shown only by a line ending in `(rejected with the
pinned error) → [PoC-REPRODUCED]`; a `(blocked: …)` line comes from the check of a fix
the team deployed and is reported apart, never as evidence for our patch. An exit 2 says
in its final line whether the patched arm accepted the attack or rejected it with
another error than the pinned one; neither is a revert. The PoC must also use the
program's real id (an Anchor program checks its own `declare_id!`), which
`run.sh` does not check. The run needs the recorded mode like any other, and the
crate's `shared-test-utils/src/` is refreshed from the installation before it (§3,
"Checking the harness copy"). Exit 3 decides nothing: record its blocker
line with "PoC re-run needed" (a harness error also gets the repair pass), never a
broken fix. `VERIFICATION.md` records which target the PoC re-ran against in its
*Re-detonated against* field.

**Re-running against the client's fix (`/auditor:re-audit` step 4b).** The same prebuilt
run, with `--vulnerable-so` set to the build of the audited commit and `--fixed-so` to the
build of the head commit, records one field per finding, in the words of *Re-detonated
against*: `PoC re-run @ <head sha> (Re-detonated against: patched target build |
minimized model; AUDITOR_EXEC_MODE=<mode>): reverts | still succeeds | inconclusive
(<reason>) | not run (<reason>)` (`<auditor-skill root>/templates/re-audit.md`).
`reverts` needs exit 0 and names how the fixed arm held: `(rejected with the pinned
error)`, `(blocked: …)` for the client's own error, checked with
`assert_exploit_blocked!` and its positive control, or the model line on the minimized
model. An exit 2 is `still succeeds` only when the fixed arm accepted the attack or
failed it while the account changed; one that rejected it with another error than the
pinned one is `inconclusive`, and so is every exit 3. A FIXED status without a
`reverts` re-run is flagged, not downgraded.

---

## 5. Where this sits in the flow

1. Rule 5b confirms the finding (`OUTPUT-RULES.md`).
2. `/auditor:poc` → detect gates (§1) → pick framework (§2) → `poc-engineer` fills a
   copy of `<auditor-skill root>/templates/poc/` (`run.sh --init`) → `run.sh --crate` →
   award the highest tier reached (§3).
3. `/auditor:patch` → `patch-engineer` writes `templates/patch/` diff → apply to a
   scratch clone → re-run the PoC → award a fix tier (§4).
4. `audit-cycle` / `re-audit` fold both tiers back into the finding block; the report's
   **Auditor Verification** line carries the fix verdict, and `RE-AUDIT.md` the step-4b
   PoC re-run of each finding (§4).

Build/toolchain failures that block any of this are troubleshooting, not findings —
resolve via `references/framework-idioms/build-and-tooling.md` (GLIBC floors, the
`edition2024` / platform-tools pin, the LiteSVM → bankrun/Mollusk GLIBC fallback).
