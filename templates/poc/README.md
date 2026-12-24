# PoC — {FINDING_ID}: {ONE_LINE_TITLE}

Runnable proof-of-concept for finding **{FINDING_ID}** ({SEVERITY}, `{FILE}:{LINE}`),
pinned to audited commit `{COMMIT}`. One feature-gated crate: the exploit lands on
the `vulnerable` arm and is turned away on the `fixed` arm.

## Attack narrative

Fill every field. This is the prose the executable proves — it must map 1:1 onto
`tests/exploit.rs`. Vocabulary matches the Rule 5b **Attacker-Model** block in
`OUTPUT-RULES.md`, so it drops straight into the finding.

- **Actor:** {WHO — permissionless caller | one depositor | co-signer | compromised admin}
- **Capability / setup cost:** {what they start with — public keys only | one deposit | flash-loanable capital | ~$X + N accounts}
- **Guard bypassed:** {the single check that is missing or wrong — e.g. `is_signer` never verified on `authority` at `{FILE}:{LINE}`}

**Steps** (each maps to lines in `tests/exploit.rs`):

1. {e.g. attacker reads the public `authority` pubkey from the on-chain config}
2. {e.g. builds `update_authority` with that key supplied but UNSIGNED, self as the only signer}
3. {e.g. submits the tx — the program compares keys, skips `is_signer`, and accepts}
4. {e.g. config authority is now attacker-controlled}

- **Quantified outcome:** {the damage, with a number — "drains the full vault balance (up to u64 deposits)" | "mints unbacked tokens 1:1 with attacker capital" | "griefing: permanent DoS, no direct profit"}
- **Atomicity:** {single-tx | multi-tx | multi-slot}
- **Net:** {profitable | griefing-only | requires-privilege — privilege caps severity per Rule 1}

## Reproduce

From the working directory under audit, with the installation's copy and this crate
as an argument:

```bash
# <R>: the run directory, audit_<n> or incident_<n>
"<auditor-skill root>/templates/poc/run.sh" --crate <R>/poc/{FINDING_ID}
```

or, inside this crate, with its inputs in the environment:

```bash
AUDITOR_EXEC_MODE=isolated ./run.sh   # or native; with neither, native unless strict mode is on
```

Building this crate runs code — dependency build scripts and proc-macros, then the
tests — so every run names the execution mode it runs in (`OUTPUT-RULES.md` Rule
11a): `isolated` inside a container, VM or sandbox with no keys mounted, or `native`
on this machine, which the report then states. `run.sh` takes the stricter of
`AUDITOR_EXEC_MODE`, `<R>/exec-mode` (one word, `none`, `isolated` or `native`: the
human's answer to `QUESTIONS.md` Q46 at intake, or the `native` that
`/auditor:intake --auto` records, so a `native` there need not be the human's choice)
and strict mode (Rule 11f), which counts as
`isolated`; `none` is the strictest. When none of them says anything, it runs
natively and a `>> note:` line says so. The installation's copy reads the `exec-mode`
of every run directory its arguments name, and strict mode from `AUDITOR_STRICT` and
a `strict` entry in any run directory of the working directory; `./run.sh` reads
`AUDITOR_STRICT` and the `exec-mode` and `strict` entry of the run directory this
crate sits in. A `--mode <mode>` must name the mode that results. With `none`, or
with a `--mode` that names another, `run.sh` exits `3` before it copies or compiles
anything. The agent writes `<R>/exec-mode`; for a source you do not trust, strict
mode started with the launch line holds isolated mode where no file can loosen it
(Rule 11f). `--mode` catches a mode that changed without you, not an agent that
writes both.

**The installation's copy** is the form a command pre-approves, so it checks every
argument before it copies anything, and refuses what does not fit (exit `3`, on one
`run.sh refused:` line). `--crate` takes `<R>/poc/<ID>` in a run directory
(`audit_<n>` or `incident_<n>`, as `scripts/rundir.sh` makes it), `--vulnerable-so`
and `--fixed-so` a file under a run directory's `bin/` or `exec/`, `--update-pins` the
pins in one argument, and `--cache` only a directory `--new-cache` made. In isolated
mode it first runs the credential self-check of `scripts/lib/isolation.sh`: a readable
key, cloud or registry credential, or a reachable agent socket stops the run, since
this is then not the isolated runner, and so does a check that cannot finish. That
blocker ends with what you change to build natively instead (`AUDITOR_EXEC_MODE`, the
`exec-mode` file, or both), or, in strict mode, says that strict mode builds only on an
isolated runner. In native mode it prints, as a warning, what is readable by kind and
count, never a path.
Every cargo call and test binary runs in a cleaned environment, with a throwaway
`HOME` holding a fresh Solana keypair, so no token, `RPC_URL`, SSH agent or default
wallet reaches this crate's code. The dependencies are downloaded first
(`cargo fetch`, and `cargo update` for a pin), which run no build script, and every
build and test after them runs offline, without the proxy variables.
`cargo build-sbf` installs its platform tools once, building nothing, with the real
`HOME`, where they live, and the proxy, then builds each arm in the throwaway one. A
`cargo build-sbf` that lacks any of `--install-only`, `--skip-tools-install` and
`--offline` (an older Agave release) cannot split the install from the build: with it,
each arm builds with the real `HOME` and the proxy variables, and `run.sh` prints a
line saying so; prebuilt bytes (below) need no `cargo build-sbf`. Two
more forms help: `--init <R>/poc/<ID>` makes a new crate, the template's files byte
for byte, and `--new-cache` makes a build cache (below) and prints its path.

**Toolchains.** `"<auditor-skill root>/scripts/runner/probe.sh"` reports the
toolchains these runs need and whether this machine passes the self-check.

Build and test only through `run.sh`. It builds both arms with `cargo build-sbf`
(platform-tools >= v1.54) and both arms' test binaries before either test runs, then
runs each with that arm's bytes in `SBF_OUT_DIR` — never inside the audited repo. A
test runs this crate's code with the scratch copy as `CARGO_MANIFEST_DIR`, so nothing
it writes there is compiled, and an arm's bytes or test binary that changed after its
build stop the run (exit `3`). What the vulnerable arm's test leaves behind can still
reach the fixed arm's test, though no build, since every build is done by then: a
process it leaves running can still act while the fixed test runs, and on Linux a shared
library it writes into the test binaries' `deps/` directory, the one above it or the
toolchain's target library directory (such as `libgcc_s.so.1`) loads into the fixed
arm's test binary in place of the system's copy, since the library path `run.sh` sets
as `cargo test` does (`LD_LIBRARY_PATH`) lists those directories first, and the
binary's hash covers the binary alone. macOS reads its fallback library path only for
a library missing from its install path.
The crate is copied to a scratch
directory under `$TMPDIR` (printed; `--keep`, or `KEEP_POC_BUILD=1` for `./run.sh`,
keeps it) and built there with the toolchain pinned, so the target's `.cargo/config*`
and `rust-toolchain*` never apply. Refused before anything compiles, in either mode:
a symbolic link, a `.cargo/` directory or a `rust-toolchain*` file in the crate;
a version manager's file in the crate (`.tool-versions`, `.python-version`,
`.prototools`, and `mise.toml` with mise's other config files and directories, from
which an asdf, mise, pyenv or proto shim picks the `cargo`, `rustc` or `python3` it
runs);
a file or directory whose name is not printable ASCII (a filesystem that folds case,
as macOS does, can read such a name as one of the above);
a crate that is not its own workspace root (a `workspace` key under `[package]` that
joins an outside workspace, whose manifest these checks do not read);
a target other than the library (also a `cdylib`, for the crate itself) and the tests:
a bin, an example or a bench, or a `dylib` or `staticlib`, which cargo builds outside
the directory whose dep-info `run.sh` reads (a bin, with every integration test);
build-time code of the crate's own — a build script (`build = false` turns one off), a
proc-macro package, a `Cargo.toml` inside the crate that is not a member of its
workspace, a `[patch]` or `[replace]` table,
a `cargo-features` key (with which a nightly cargo lets the manifest pick a linker or
rustflags) — so check generated code into the crate
instead;
in the crate's own Rust code (every `.rs` file and each target's source; comments
and strings aside), a crate-level `#![feature(...)]`, with which a nightly or
platform-tools rustc lets the source pick linker arguments, inline assembly, whose
`.incbin` and `.include` directives read files rustc's dep-info never lists, and the
`link` attribute, which links a native library that the dep-info does not list
either, named directly or as a macro's argument (what a macro that a dependency
exports writes is not read, so a name such a macro pastes together from pieces
passes: the `paste` crate turns `[<glo bal_as m>]` into `global_asm`);
and a `tests/fixtures/{PROGRAM_NAME}.so`, which mollusk would load in place of
the arm. These checks run again on the scratch copy right before the fixed arm builds,
since the vulnerable arm's builds run its dependencies' build scripts and proc macros
there, and `cargo metadata` is read again: a crate they now refuse, or whose manifests
now give other packages, targets, features or dependencies than before the first build,
stops the run (exit `3`), and so does a test build that compiled a target of the crate
that the first `cargo metadata` did not list.

Exit `0` means the exploit reproduced on `vulnerable` **and**, when the fixed arm
runs, was blocked on `fixed`; `1` / `2` mean a contract assertion of that arm ran and
did not hold — see its message, and for `2` the final line, which says whether the
fixed arm accepted the attack, rejected it with another error than the pinned one, or
failed it while the account still changed; `3` is a named blocker (the execution mode `none`,
no SBF toolchain, bad inputs, a build that failed, build-time code in the crate) or an
inconclusive arm (no contract assertion ran, the test failed outside them, the
harness could not decide — a harness error such as a wrong program id or a short
account list, on either arm — or the test loaded other bytes than the placed arm). On
every `3` the finding's prose PoC still stands: record `[PoC-ATTEMPTED]` with the
blocker line, and mark the finding "PoC re-run needed" with that line as the reason.
Only a harness error (an inconclusive arm, or a test that no longer builds against the
refreshed harness copy) gets a repair pass: repair the harness setup once, never the
assertions or the target, and re-run (`references/orchestration/poc-harness.md` §3).
Before its final line, `run.sh` names the non-registry code in the build: the path and
git dependencies in the resolved `Cargo.lock` and those from a registry other than
crates.io, a target whose source lies outside the crate (a `[lib] path`), and each file
from outside the crate that rustc's dep-info lists for the crate's own units, in the
test build and in each arm's SBF build: a `#[path]` module, a file an `include!`,
`include_str!` or `include_bytes!` read. It finds the dep-info where cargo up to 1.99
keeps it and where cargo 1.100 does, and exits 3 when a build left none. Every file of the crate that the build read,
under any name (an `include!` of a `.txt` file too), is read again once the builds are
done, before any test runs, for inline assembly and the `link` attribute, refused as
above, and so is a build that read one of `run.sh`'s own files in the scratch copy
(`markers/`). What a dependency's proc macro reads on its own is not listed, nor what a
file the line names reads in turn, nor what inline assembly that a dependency's macro
writes reads (a pasted name, above): against a crate written to hide such code, this
line and the checks above prove nothing.

`run.sh` and `shared-test-utils/` are the installation's copies; leave them as they
are. Before a command trusts an `OK` line it compares them with the installation's
`templates/poc/` (only the version requirements in `shared-test-utils/Cargo.toml` may
differ), and a re-run first refreshes `run.sh` and `shared-test-utils/src/` from it.
The installation's copy runs its own `run.sh`, so for it only `shared-test-utils/`
needs that check. `run.sh` itself refuses a crate that does not depend on its own
`shared-test-utils/` under the import name `shared_test_utils`, one where another
dependency takes that import name (spelled with `-` or `_`), and a build that compiles
a `shared_test_utils` from anywhere else.

**Dependencies.** Framework crates by default, as in the template. A crate copied
from the target's manifest runs its build script in the recorded mode, so add one
only when the PoC needs it, and read what the manifest pulls in. A `path`
dependency on target crates must be an absolute path: the build runs from the
scratch copy, not from this directory. Such a dependency is not refused: its build
script runs in the recorded mode, and the non-registry line names it. The exception is
an incident whose root cause is `supply_chain_or_ci` (below).

**Pins.** `Cargo.lock` pins the whole dependency graph at releases published at
least 14 days before the template shipped, so an unmodified crate resolves to the
same versions on every run. Keep it with the crate; `run.sh` prints a line when it
is missing. A crate you add keeps every pin it does not need to move. When cargo
reports a conflict with a pinned release, move that pin alone:
`--update-pins "<crate>@<pinned version>"`, or
`AUDITOR_EXEC_MODE=<mode> UPDATE_PINS="<crate>@<pinned version>" ./run.sh`, runs
`cargo update -p` in the scratch copy and brings the moved lock back. Never run
`cargo update` in this directory: inside the target tree it would read the target's
`.cargo/config*`.

**Build cache.** Each run compiles every dependency from cold in its fresh scratch
directory. To reuse compiled dependencies between runs of one engagement, create the
cache once per engagement with `run.sh --new-cache`, or for `./run.sh` with
`mktemp -d "${TMPDIR:-/tmp}/auditor-poc-target.XXXXXX"` — inside the isolated runner in
isolated mode — record its path next to the execution mode, pass it to every run as
`--cache` (`CARGO_TARGET_DIR` for `./run.sh`), and delete it when the engagement ends.
`--cache` takes only a directory `--new-cache` made: in `$TMPDIR`, yours, mode `0700`,
holding its marker file. Never point `CARGO_TARGET_DIR` or `CARGO_BUILD_TARGET_DIR`
inside the target tree or at a directory you did not create: cargo trusts the build
outputs it finds there. PoC crates of one engagement often share a package name, so
their artifacts land on the same paths in the cache: `run.sh` holds a lock inside the
directory cargo builds into (a `target-dir` in your own cargo config counts too) from
its first build until its last test exits, and re-stamps its scratch copy under the
lock so cargo rebuilds the crate's own code. A run waits up to `POC_LOCK_WAIT` seconds
(default 900) for the lock, then stops with exit 3. A run that still finds one of its
own units reported as already built, without having built it, stops with exit 3
instead of running it.

## Contract

| Arm | Test | Asserts | Meaning |
|-----|------|---------|---------|
| `vulnerable` | `tests/exploit.rs` | `assert_exploit_effect!` | the flaw is real — the attack goes through and leaves a concrete value in the account it targets, which that account did not hold before |
| `fixed` | `tests/fixed_blocked.rs` | `assert_exploit_rejected_with!` | the fix closes it — the same attack is turned away with the guard's exact error |

Each macro runs the attack itself and returns its result: on Mollusk, the runner, one
instruction and its account list (`mollusk, ix: &ix, accounts: &accounts`); on
LiteSVM, the runner and one signed legacy `Transaction`, with any setup sent before
it (`svm, tx: tx`). Load the program under test through `mollusk_for`, or, for a
LiteSVM PoC (add `litesvm = "0.13"`), through `litesvm_for!`. `src/fixed.rs` is
`src/vulnerable.rs` with only the cited guard restored — it is the patch
(`templates/patch/patch.md`) made runnable.

The expected error is a value compared with `==`, never a pattern. A harness error —
the attack as written does not fit the program, or the runtime could not run it — is
inconclusive on either arm, and so is an effect the account already held before the
attack. When the guard's error is itself harness-class (a fix that now needs an extra
account, say), pin it all the same: the vulnerable arm, running the byte-identical
attack, is its positive control, and the `fixed arm:` line (on prebuilt bytes with
`FIXED_SO`) says so. To check a fix the team already deployed, whose error you cannot
know in advance, swap in the commented lines in `tests/fixed_blocked.rs`:
`assert_exploit_blocked!` with its positive control, which the macro runs on the same
runner. It passes when a legitimate call (the same instruction, as its rightful caller
makes it, to the same program and from the same state of the account) goes through and
changes the account, and the attack then fails with an error that is not a harness
error and leaves the account unchanged. A control that targets another program, starts
from another state, fails or changes nothing is inconclusive; when no legitimate call
can show the change on those bytes, pin the fix's error with
`assert_exploit_rejected_with!` instead, as a new check, not a harness repair.
`assert_exploit_succeeds!` / `assert_exploit_rejected!` take the same runner and
attack, accept any `Ok` / any error that is not a harness error, and fit an audit-time
model only.

**Migrating a PoC from 7.6.0 or earlier.** A PoC written against those macros (which
took the `process_instruction` result, and for the 7.6.0 effect and blocked forms a
`before:` list) no longer builds once its harness copy is refreshed; the build fails
with a `compile_error!` naming the new form. Rewriting each call into the new form —
the runner, the instruction and its account list (or the LiteSVM runner and the
transaction), with the same `account`, `read`, `expect` / `error` and `why` — is a
harness repair: it changes how the attack is run, not what is asserted, so record it
in `harness-repair.diff` like any other repair.

**Markers.** Each contract assertion leaves a marker once its attack has run and
another when it holds, each tagged with its test. An arm counts — in a model run as on
prebuilt bytes — only with a held assertion of that arm, and only when every program
the runner helpers loaded is the `.so` `run.sh` placed, still unchanged after the
test, and the attack targeted one of them; a LiteSVM attack that failed in an
instruction for another program decides nothing. A failed assertion in one test is a
verdict even when another test is inconclusive; a test that fails before any contract
assertion ran (the program did not load, the setup panicked) exits `3`
(inconclusive), not `1` or `2`. The markers are a floor, not proof: read the
assertion all the same.

**Prebuilt bytes.** `VULNERABLE_SO=<.so>` runs the exploit arm alone on those bytes;
adding `FIXED_SO=<.so>` runs the fixed arm on others. The installation's copy takes
them as `--vulnerable-so` and `--fixed-so`, for example the snapshot in
`incident_<n>/bin/` or a build a runner put in `<R>/exec/`. On prebuilt bytes the
vulnerable arm counts only on `assert_exploit_effect!`, and the fixed arm only on
`assert_exploit_rejected_with!` or `assert_exploit_blocked!`. Success prints the only
line that can stand for Leg 3 of an incident, naming the bytes that ran:

```
OK: reproduced on prebuilt bytes — vulnerable sha256=<zero-trimmed sha256> → [PoC-REPRODUCED]
```

With `FIXED_SO`, the line also names `fixed sha256=<…>` and how the fixed arm held:
`(rejected with the pinned error)` or `(blocked: failed, account unchanged)`. A LiteSVM
PoC reaches the same line when it loads the program through `litesvm_for!` and asserts
with the macros' LiteSVM forms. A run of this crate's own arms prints a different
line: a model is never Leg 3.

For an incident's crate (`incident_<n>/poc/INC-<n>.<k>`), the installation's copy first
reads the incident's `root_cause_class` from `incident_<n>/INCIDENTS.json`, and stops
(exit `3`) when the file, the incident or its class cannot be read. When the class is
`supply_chain_or_ci` the target's crates may be the payload (`OUTPUT-RULES.md` Rule
11a): the run must be isolated and on prebuilt bytes (`--vulnerable-so`), and a
dependency on a path outside the crate, on git or from a registry other than crates.io,
a target built from outside it, or a build that compiled code from outside it stops the
run, the dependencies before anything compiles (the resolved `Cargo.lock` is read again
after the downloads) and the build before any test runs.
In native mode no crate runs, an audit's included, while the `INCIDENTS.json` of any
run directory the auditor made in the working directory (`incident_<n>`, with the
`.gitignore` of `*` that `scripts/rundir.sh` writes) records a `supply_chain_or_ci`
incident or cannot be read: any PoC can build the target's crates. A run directory
without that file, or whose file records no incident, counts for nothing. Any other
`incident_*` folder, in any letter case (a client's `Incident_Response/`, a run moved
aside), is passed over, and a `>> note:` line names those that hold an `INCIDENTS.json`.
`./run.sh` does not read `INCIDENTS.json`.

## Evidence tier

A green run earns **`[PoC-REPRODUCED]`** for this finding (Mollusk, one
instruction; or LiteSVM, one transaction). Record it on the finding block. An exit `3`
is `[PoC-ATTEMPTED]` with `run.sh`'s blocker line and "PoC re-run needed". Other tiers
and the fallback ladder — Surfpool `[PoC-SIM-REPRODUCED]`, fuzz `[PoC-FUZZ-REPRODUCED]`, `[PoC-ATTEMPTED]`,
`[PoC-PROSE]` — are defined in `references/orchestration/poc-harness.md`. A downgraded
tier never downgrades the finding's severity; prose is never removed.
