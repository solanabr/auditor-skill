#!/bin/bash
# One-command proof-of-concept runner for a PoC crate.
#
#   "<auditor-skill root>/templates/poc/run.sh" --crate <R>/poc/<ID> [--vulnerable-so <file>]
#       [--fixed-so <file>] [--update-pins "<pin> ..."] [--cache <dir>] [--keep] [--mode <mode>]
#   "<auditor-skill root>/templates/poc/run.sh" --init <R>/poc/<ID>   a new crate from this template
#   "<auditor-skill root>/templates/poc/run.sh" --new-cache           a new build cache; prints its path
#   ./run.sh                                                          the crate this copy sits in
#
# The installation's copy, run directly by its quoted absolute path from the working
# directory under audit, takes the crate and its inputs as arguments (ARGUMENTS below):
# that is the form a command pre-approves. A copy inside a crate, run as ./run.sh, builds
# the crate it sits in and reads its inputs from the environment: AUDITOR_EXEC_MODE,
# AUDITOR_STRICT, VULNERABLE_SO, FIXED_SO, UPDATE_PINS, CARGO_TARGET_DIR and
# KEEP_POC_BUILD (and, for a crate at <R>/poc/<ID>, <R>/exec-mode and <R>/strict). Both
# read TOOLS_VERSION and POC_LOCK_WAIT from the environment.
#
# Reproduces the finding from a clean checkout of THIS crate. It builds both arms to SBF
# and both test binaries first, then:
#   1. runs tests/exploit.rs       on the `vulnerable` arm → exploit must SUCCEED
#   2. runs tests/fixed_blocked.rs on the `fixed` arm      → same attack must be REJECTED
# Exit 0: the exploit reproduces on `vulnerable` and, when the fixed arm runs, is
# blocked on `fixed` — the evidence that earns [PoC-REPRODUCED]. Exit 1: the exploit
# did not reproduce. Exit 2: the fixed arm did not block it; the final line says
# whether that arm accepted the attack, rejected it with another error than the
# pinned one, or failed it while the account still changed. Exits 1 and 2 need a
# contract assertion of that arm (shared-test-utils) that ran and did not hold.
# Exit 3: a named blocker (toolchain, inputs, a build that failed, the execution
# mode below, build-time code in the crate) or an inconclusive arm (no contract
# assertion ran, the test failed outside them, the harness could not decide — a
# harness error such as a wrong program id or a short account list, on either arm
# — or other bytes ran). Record every exit 3 as [PoC-ATTEMPTED] with that line, mark
# the finding "PoC re-run needed" with that line as the reason, and keep the prose
# PoC. Only a harness error gets a repair pass, on the harness setup alone, never on
# the assertions or the target (references/orchestration/poc-harness.md §3).
#
# This file is the installation's templates/poc/run.sh, unedited: nothing in it is
# filled in (the program name comes from Cargo.toml), so a copy can be compared
# with the installation's byte for byte before an OK line is trusted, and
# refreshed from it before a re-run.
#
# Why each arm's bytes are kept aside: both arms compile to the SAME `.so` filename
# (<crate>.so), so they cannot coexist in SBF_OUT_DIR, and Mollusk loads the `.so`,
# never the host test binary. Every build comes first, each arm's SBF build (or its
# prebuilt bytes) kept aside with its hash and each arm's test binary built, then the
# check of what they compiled, and only then the tests, each arm's bytes placed in
# SBF_OUT_DIR right before its own. A test runs the PoC's code with the scratch copy
# as CARGO_MANIFEST_DIR, so nothing it writes there is ever compiled; an arm's bytes
# or test binary that changed after its build stop the run (exit 3). The vulnerable
# arm's builds run its dependencies' build scripts and proc macros in the scratch
# copy, so the checks of the crate (WHERE IT BUILDS below) run there again right
# before the fixed arm builds, and cargo metadata is read again: a crate they now
# refuse, or whose manifests now give other packages, targets, features or
# dependencies than before the first build, stops the run (exit 3). So does a test
# build that compiled a target of the crate that the first cargo metadata did not
# list: the reading of what the builds compiled (HOW AN ARM IS DECIDED) works from
# that list.
#
# What the vulnerable arm's test leaves behind can still reach the fixed arm's test,
# though no build, since every build is done by then: a process it leaves running
# can still act while the fixed test runs, and on Linux a shared library it writes
# into the test binaries' deps directory, the one above it or the toolchain's target
# library directory (SYSROOT_LIB; libgcc_s.so.1, say) loads into the fixed arm's test
# binary in place of the system's copy, since the library path run_tests sets as
# cargo test does (LD_LIBRARY_PATH) lists those directories first, and the binary's
# digest covers the binary alone. macOS reads DYLD_FALLBACK_LIBRARY_PATH only for a
# library missing from its install path.
#
# Toolchain: cargo-build-sbf's default bundle is platform-tools v1.51 / cargo 1.84,
# which cannot parse the edition2024 manifests in the mollusk-svm dep tree. We pin
# --tools-version v1.54 (cargo >= 1.85) to build the graph with no dependency edits.
# Override via TOOLS_VERSION=... if the target repo standardizes on a newer one.
#
# ARGUMENTS. The installation's copy checks every argument before anything is copied or
# built. Refused input is a blocker (exit 3) on one line, "[PoC-ATTEMPTED] blocker:
# run.sh refused: <reason> — nothing was copied or built.", flagged "PoC re-run needed"
# like every exit 3:
#   * <R> is a run directory as scripts/rundir.sh makes it: audit_<n> or incident_<n>
#     in the working directory, holding no symbolic link, tracked by no repository,
#     with a .gitignore of *. <ID> is F-<1-4 digits> or INC-<1-6 digits>.<1-4 digits>.
#     --crate names an existing crate there. --init makes one: the template's files,
#     byte for byte, in a new or empty <R>/poc/<ID>, to fill in with the Write and Edit
#     tools; it prints the crate's path and exits 0.
#   * --vulnerable-so and --fixed-so stand for VULNERABLE_SO and FIXED_SO (PREBUILT
#     BYTES below). Each names a regular file under a run directory's bin/ or exec/ (a
#     snapshot, or a build a runner made), by a relative path with no symbolic link.
#   * --update-pins stands for UPDATE_PINS (DEPENDENCY PINS below): one argument, the
#     pins separated by spaces, at most 32 of them in 1024 bytes. --keep stands for
#     KEEP_POC_BUILD=1.
#   * --cache stands for CARGO_TARGET_DIR (the build cache below) and takes only a
#     directory --new-cache made: $TMPDIR/auditor-poc-target.XXXXXX, outside the
#     working directory, yours, mode 0700, holding the marker file .auditor-poc-cache.
#     --new-cache prints its path and exits 0; record it next to the execution mode.
#   * the execution mode is the stricter of AUDITOR_EXEC_MODE, the exec-mode of each
#     run directory an argument names (one word, none, isolated or native: the human's
#     answer to Q46 at intake, or the native /auditor:intake --auto records, so native
#     may not be the human's choice; the crate's <R>, and that of --vulnerable-so and
#     --fixed-so) and strict mode, which counts as isolated (OUTPUT-RULES.md Rule 11f:
#     AUDITOR_STRICT, or a strict entry in a run directory of the working directory,
#     as scripts/lib/confine.sh reads them). none is the strictest and native the
#     least; when none of them says anything the mode is native, and a >> note: line
#     says so. With none, or with a --mode that names another mode than that, run.sh
#     exits 3 before it copies anything; --mode catches a mode that changed without
#     the human.
#   * in isolated mode the credential self-check of scripts/lib/isolation.sh runs
#     first: a readable key, cloud or registry credential, or a reachable agent socket
#     means this is not the isolated runner, and the run stops with exit 3, as it does
#     when the check cannot finish. The blocker ends with what the human changes to
#     build natively instead (AUDITOR_EXEC_MODE, an exec-mode file, or both), or, in
#     strict mode, says that strict mode builds only on an isolated runner. Variables
#     of run.sh's own environment whose names look like credentials get a warning
#     line. In native mode the same check prints, as a warning, what the code this run
#     builds can read, by kind and count; neither line names a path.
#   * every cargo call and test binary runs under env -i with only what
#     scripts/lib/isolation.sh passes: a throwaway HOME holding a fresh Solana keypair,
#     TMPDIR in the scratch copy, the cleaned PATH and the user's CARGO_HOME and
#     RUSTUP_HOME. No token, RPC_URL, SSH agent or default wallet reaches the crate's
#     code. The dependencies are downloaded first, by cargo update and cargo fetch,
#     which run no build script, and every build and test after them runs offline,
#     without the proxy variables. cargo build-sbf installs its platform tools once,
#     with --install-only, which builds nothing: that call alone gets the real HOME
#     (where they live), and the proxy as well. Each arm then builds with
#     --skip-tools-install --offline in the throwaway HOME, whose .cache/solana links
#     to the real one. A cargo build-sbf without those options builds each arm with
#     the real HOME and the proxy variables, as before, and run.sh prints a line
#     saying so.
#     VULNERABLE_SO, FIXED_SO, UPDATE_PINS, KEEP_POC_BUILD, CARGO_TARGET_DIR,
#     CARGO_BUILD_TARGET_DIR and RUSTC are not read from the environment, and
#     TOOLS_VERSION must be v<n>.<n> or v<n>.<n>.<n>.
# ./run.sh in the installation's own template refuses to run: it is not a PoC crate.
#
# EXECUTION MODE. Building this crate runs code on the machine that builds it: the
# build scripts and proc-macros of every dependency, then the tests. So every run
# names the execution mode it runs in (OUTPUT-RULES.md Rule 11a, QUESTIONS.md Q46):
# isolated inside the isolated runner, or native on this host, which the report then
# states. The installation's copy takes the stricter of AUDITOR_EXEC_MODE, <R>/exec-mode
# and strict mode (ARGUMENTS), and so does ./run.sh in a crate at <R>/poc/<ID>, which
# reads strict mode from AUDITOR_STRICT and a strict entry in its own <R> (a crate
# anywhere else reads the environment alone); none stops either. When nothing is
# recorded and strict mode is off, the mode is native: the >> execution mode: line
# says so, and a >> note: line after it. The agent writes <R>/exec-mode and could
# write another word there; for a source the human does not trust, strict mode
# started with the launch line holds isolated mode where no file can loosen it
# (OUTPUT-RULES.md Rule 11f).
#
# WHERE IT BUILDS. This crate normally sits inside the audited repo
# (audit_<n>/poc/…, incident_<n>/poc/…). Built there, cargo would read the target's
# .cargo/config* from every parent directory (rustc-wrapper, runner, linker,
# rustflags, an alias that shadows `build-sbf`), and rustup its rust-toolchain*
# (which can name a `path` toolchain, i.e. any binaries). So, in either mode:
#   * a crate that holds a symbolic link, a .cargo/ directory, a rust-toolchain*
#     file or a version manager's file, in any letter case (a filesystem that
#     ignores case lets cargo and rustup read .CARGO/ as .cargo/), is refused (exit
#     3): the copy below never takes them. The version managers' files are those a
#     shim of asdf, mise, pyenv or proto reads in the directory it starts in, to pick
#     the cargo, rustc or python3 it runs (asdf's `path:` version names any program):
#     .tool-versions, .python-version, mise.toml, .mise.toml and their .local and
#     environment forms (mise.<name>.toml), .miserc*, a mise/, .mise/ or .config/
#     directory, and .prototools*. So is any file or directory whose name is not
#     printable ASCII: a filesystem that folds case reads such a name as another, as
#     macOS reads .tool-versions with a long s (U+017F) in place of an s as
#     .tool-versions.
#   * the crate is copied, without a target/ directory in any letter case, into a
#     fresh scratch directory,
#     `mktemp -d "${TMPDIR:-/tmp}/auditor-poc.XXXXXX"`, and built and tested there
#     with RUSTUP_TOOLCHAIN pinned to the caller's value, else rustup's default. The
#     directory is printed, and removed on exit unless KEEP_POC_BUILD=1 (--keep); the
#     resolved Cargo.lock is copied back next to the crate's manifest, in place of a
#     regular file only, never through a link. A `path` dependency that leaves
#     the crate must therefore be absolute.
#   * the crate's own build-time code is refused (exit 3) before anything compiles:
#     `cargo metadata --no-deps`, run in the scratch copy, lists the crate's packages
#     (the crate, shared-test-utils, any other member), and a build script (`build =
#     false` turns one off), a proc-macro package, a Cargo.toml inside the crate that
#     is not a member, or a [patch] or [replace] table in a manifest stops the run.
#     So does a cargo-features key: on a nightly cargo it lets the manifest choose a
#     linker, rustflags or a codegen backend.
#     The crate's packages build a library and tests only (the crate's own library
#     also as a cdylib): a bin, example or bench target, a dylib or a staticlib, and a
#     cdylib of another member stop the run, in either mode, since cargo builds a bin
#     with every integration test, and places a bin, a dylib or a staticlib outside the
#     directories whose dep-info run.sh reads (below).
#     The crate's own Rust code is read as well, every .rs file in it and each
#     target's source, comments and literals aside: a crate-level #![feature(...)],
#     with which a nightly or platform-tools rustc lets the source pick linker
#     arguments, inline assembly (the asm macros), whose .incbin and .include
#     directives read files that rustc's dep-info never lists, and the link
#     attribute, which links a native library that it does not list either, each stop
#     the run in either mode, a macro argument that names one included. What a macro
#     that a dependency exports writes is not read, so a name such a macro pastes
#     together from pieces passes: the paste crate turns [<glo bal_as m>] into
#     global_asm.
#     The crate must be its own workspace root, as the template's [workspace] makes
#     it: a `workspace` key under [package] that joins an outside workspace stops the
#     run too, since these checks never read that workspace's manifest (its [patch]
#     included) and cargo would build into its target directory.
#     A path dependency outside the crate is not refused: its build script runs in the
#     recorded mode, and the non-registry line names it. Check code that is
#     generated at build time into the crate instead. The contract macros must come
#     from the harness copy that was checked, so the crate depends on its own
#     shared-test-utils/ under the import name shared_test_utils; a crate without
#     that dependency, one that imports it under another name, another dependency
#     imported as shared_test_utils (with - or _), and a build that compiles a
#     shared_test_utils from anywhere else, or none, stop it too.
#   * the harness copy: the installation's copy checks the crate's shared-test-utils/
#     before anything is copied. It must hold only Cargo.toml and src/lib.rs (target/
#     and .git/ aside), and its Cargo.toml may differ from the installation's only in
#     the version requirements of its dependencies; otherwise the run stops (exit 3).
#     The build then compiles the installation's src/lib.rs whatever the crate holds,
#     and a `>> harness:` line says whether the crate's copy matched. ./run.sh checks
#     none of this.
#   * the build cache: to reuse compiled dependencies between runs of one
#     engagement, create a directory once per engagement with run.sh --new-cache, or
#     for ./run.sh with `mktemp -d "${TMPDIR:-/tmp}/auditor-poc-target.XXXXXX"` (inside
#     the isolated runner in isolated mode), record it next to the execution mode, and
#     pass it to every run as --cache or CARGO_TARGET_DIR. Never point CARGO_TARGET_DIR or
#     CARGO_BUILD_TARGET_DIR inside the target tree or at a directory you did not
#     create: cargo trusts the build outputs it finds there. Two crates of the same
#     name resolve to the same cached artifact path, so run.sh holds a lock inside
#     the directory cargo builds into (cargo metadata's target_directory, which a
#     target-dir in cargo's own config sets too) from its first build until its last
#     test exits, and re-stamps the scratch copy under the lock; cargo then rebuilds
#     this crate's own code and the cache serves only its dependencies. A run waits up
#     to POC_LOCK_WAIT seconds (default 900) for the lock, then stops with exit 3.
#     If a stale artifact is handed over anyway, the fresh check in `harness
#     checkbuild` makes the run a blocker, not a verdict. SBF_OUT_DIR stays in the
#     scratch copy either way.
#   * mollusk looks for <crate>.so in tests/fixtures/ and BPF_OUT_DIR before
#     SBF_OUT_DIR, so run.sh unsets BPF_OUT_DIR and refuses a crate holding
#     tests/fixtures/<crate>.so: the bytes that run are the arm run.sh placed.
#
# DEPENDENCY PINS. The template ships a Cargo.lock; keep it with the crate (run.sh
# prints a line when the crate has none, and cargo then resolves every dependency
# to its newest compatible release). A crate the PoC adds keeps every pin it does
# not need to move. When cargo reports a conflict with a pinned release, name that
# pin and run.sh moves it alone, in the scratch copy, before it builds:
#     AUDITOR_EXEC_MODE=<mode> UPDATE_PINS="solana-program@3.0.0" ./run.sh   # cargo update -p solana-program@3.0.0
# or --update-pins "solana-program@3.0.0" for the installation's copy (several pins:
# separate them with spaces). The moved lock comes back next to the crate's manifest
# with the rest. Never run cargo update in the crate itself: inside the target
# tree it would read the target's .cargo/config*.
#
# HOW AN ARM IS DECIDED, in either mode:
#   * each arm's test binary is built with `cargo test --no-run`, before either test
#     runs, and then run directly, from the package root with CARGO_MANIFEST_DIR and
#     the dynamic library path set as `cargo test` sets them. Only that run gets
#     AUDITOR_POC_MARKERS, a fresh directory per arm; an inherited value is cleared.
#   * every contract assertion leaves markers tagged with the test that ran it. An
#     arm counts only on a contract assertion of that arm that RAN AND HELD, and only
#     when every program the runner helpers (mollusk_for, litesvm_for!) loaded is the
#     .so run.sh placed, unchanged after the test, and the attack targeted one of
#     those programs (exit 3 otherwise): load the program under test only through
#     them. A test that passes without one exits 3.
#   * an assertion of the arm that ran and did not hold, in any test, is a verdict
#     (exit 1 or 2), whatever another test left. A test that failed before any
#     assertion ran, after every one held, or between an assertion's start and its
#     result (the process died mid-assertion), and an assertion that could not decide
#     (a harness error, on either arm), exit 3. The markers are a floor, not proof:
#     read the assertion all the same.
#   * before the final line, run.sh prints the non-registry code in the build: the
#     path and git dependencies in the resolved Cargo.lock and those from a registry
#     other than crates.io, a target of the crate's own workspace whose source lies
#     outside the crate (a `[lib] path`), and each file from outside the crate that
#     rustc's dep-info (.d) lists for a unit of that workspace, in the test build and
#     in each arm's SBF build: a `#[path]` module, a file an include!, include_str!
#     or include_bytes! read, by an absolute or a relative path. Every file inside
#     the crate that the build read, under any name (an include! or #[path] of a
#     .txt file too), is read again once the builds are done, before any test runs,
#     for inline assembly and the link attribute (a .rs file for a crate-level
#     feature as well), refused as above; so is a build that read one of run.sh's
#     own files in the scratch copy (markers/). Not listed: what a dependency's
#     proc macro reads on its own, what a file the line names reads in turn, and
#     what inline assembly that a dependency's macro writes reads (a pasted name,
#     WHERE IT BUILDS): against a crate written to hide such code, the line proves
#     nothing.
#
# PREBUILT BYTES (incidents under references/detection-response/, or a re-run
# against the target's own builds). Leg 3 of `confirmed_exploited` needs the exploit
# to run on the REAL program bytes, not on this crate's minimized arms:
#     VULNERABLE_SO=/path/to/deployed-or-vulnerable.so ./run.sh
# runs the exploit arm alone on those bytes, and adding
#     FIXED_SO=/path/to/patched-or-current.so
# also runs the fixed arm, on the FIXED_SO bytes. FIXED_SO without VULNERABLE_SO
# exits 3. The installation's copy takes them as --vulnerable-so and --fixed-so.
#   * a bad path, a file without the ELF magic, or a missing `cargo` or `python3`
#     exits 3 (a named precondition failure, never a bare `cp` error).
#   * the vulnerable arm counts only on assert_exploit_effect!, and the fixed arm
#     only on assert_exploit_rejected_with! (our fix: the guard's exact error) or
#     assert_exploit_blocked! (a fix the team deployed, checked against a
#     legitimate call on the same bytes); the any-result forms count in a model run
#     only.
#   * success prints the one line that can stand for Leg 3, naming the zero-trimmed
#     sha256 of the bytes that ran:
#       OK: reproduced on prebuilt bytes — vulnerable sha256=<64 hex> → [PoC-REPRODUCED]
#     or, with FIXED_SO, "... vulnerable sha256=<…> fixed sha256=<…> (<how the
#     fixed arm held>) → [PoC-REPRODUCED]". A build of this crate's own arms prints
#     another line, and a model is never Leg 3.
#   * an incident whose root cause is supply chain / CI is never built natively, and
#     its PoC never builds or links the target's crates in any mode (they may be the
#     payload): it runs on the dumped ELF here, with the template's own crates
#     (OUTPUT-RULES.md Rule 11a). The installation's copy holds a crate at
#     incident_<n>/poc/INC-<n>.<k> to it: it reads that incident's root_cause_class
#     from incident_<n>/INCIDENTS.json (a regular file of at most 4 MiB) and stops
#     (exit 3) when the file, the incident or its class cannot be read. For
#     supply_chain_or_ci it refuses native mode, a run without --vulnerable-so, a
#     dependency on a path outside the crate, on git or from a registry other than
#     crates.io, and a target whose source lies outside the crate; it reads the
#     resolved Cargo.lock again after the downloads, before anything compiles; and it
#     stops before a test runs when the build compiled code from outside the crate.
#     In native mode it builds no crate, an audit's included, while the INCIDENTS.json
#     of any run directory the auditor made in the working directory (incident_<n>,
#     with the .gitignore of * that scripts/rundir.sh writes) records a
#     supply_chain_or_ci incident or cannot be read, or the working directory cannot be
#     listed: any PoC can build the target's crates. A run directory without that file,
#     or whose file records no incident, counts for nothing. Any other incident_* folder,
#     in any letter case (a client's Incident_Response/, a run moved aside), is passed
#     over, and a >> note: line names those that hold an INCIDENTS.json.
#     ./run.sh does not read INCIDENTS.json.

set -Eeuo pipefail
# Only an assertion that ran and did not hold gives a verdict (exit 1 or 2). Any
# other command that fails — an unreadable input, a failed path resolution, a step
# that errors under set -e — is a blocker, never a verdict: this trap turns it into
# exit 3. The explicit `exit 1` / `exit 2` below are the only verdicts. Inside a
# command substitution (bash 3.2 runs the trap there too) it only passes the status
# up, and the caller names the blocker.
trap 'rc=$?; [ "${BASH_SUBSHELL:-0}" -gt 0 ] && exit "${rc}"; echo "[PoC-ATTEMPTED] blocker: run.sh could not finish (unexpected error, status ${rc}); this run decides nothing." >&2; exit 3' ERR
# Every way out ends in on_exit. It drops the build lock this run holds and the
# scratch copy, keeping the resolved Cargo.lock with the crate. A run that stops
# anywhere but at a verdict (VERDICT names the exit 0, 1 or 2 taken) or a named
# blocker (exit 3) exits 3 as well: an unset variable under set -u, say, which bash
# 3.2 hands this trap as status 0.
VERDICT=""
BUILD_DIR=""
LOCK_HELD=0
# keep_lock: the resolved Cargo.lock goes back next to the crate's manifest, written to a
# new file and renamed over the old one, and only in place of a regular file: a link or
# a directory there is left as it is, and so is a crate directory that no longer
# resolves to where it was.
keep_lock() {
  local dst="${HERE}/Cargo.lock" tmp="${HERE}/.Cargo.lock.$$"
  [[ "$(cd "${HERE}" 2>/dev/null && pwd -P)" == "${HERE}" ]] || return 0
  if [[ -L "${dst}" ]] || { [[ -e "${dst}" ]] && [[ ! -f "${dst}" ]]; }; then return 0; fi
  if ( set -C; cat "${BUILD_DIR}/Cargo.lock" > "${tmp}" ) 2>/dev/null; then
    mv -f "${tmp}" "${dst}" 2>/dev/null || rm -f "${tmp}" 2>/dev/null || true
  fi
  return 0
}
on_exit() {
  local rc="$1"
  if [[ "${LOCK_HELD}" == 1 ]]; then release_lock; fi
  if [[ -n "${BUILD_DIR}" ]]; then
    if [[ -f "${BUILD_DIR}/Cargo.lock" ]]; then keep_lock; fi
    case "${BUILD_DIR}" in
      */auditor-poc.*) if [[ "${KEEP_POC_BUILD:-0}" != 1 ]]; then rm -rf "${BUILD_DIR}" || true; fi ;;
    esac
  fi
  if [[ "${rc}" != 3 && "${rc}" != "${VERDICT}" ]]; then
    echo "[PoC-ATTEMPTED] blocker: run.sh stopped before a verdict (status ${rc}); this run decides nothing." >&2
    exit 3
  fi
  exit "${rc}"
}
trap 'on_exit "$?"' EXIT

# ── How run.sh was called (see ARGUMENTS above) ─────────────────────────────────
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# 1 for the installation's copy: every child runs in the cleaned environment.
CLEAN=0
# 1 for an incident whose root_cause_class is supply_chain_or_ci (incident_rule).
SUPPLY_CHAIN=0
PINS_FROM=UPDATE_PINS
CACHE_MARK=.auditor-poc-cache
# The template's files, the ones --init copies.
TEMPLATE_FILES="Cargo.toml Cargo.lock README.md run.sh shared-test-utils/Cargo.toml shared-test-utils/src/lib.rs src/lib.rs src/vulnerable.rs src/fixed.rs tests/exploit.rs tests/fixed_blocked.rs"
USAGE="--crate <R>/poc/<ID> [--vulnerable-so <file>] [--fixed-so <file>] [--update-pins <pins>] [--cache <dir>] [--keep] [--mode <mode>], --init <R>/poc/<ID>, or --new-cache"
# The pins to move (see DEPENDENCY PINS above): each a crate name, optionally
# @<the version Cargo.lock pins>, and nothing else.
PIN_SPEC='^[A-Za-z][A-Za-z0-9_-]*(@[0-9][0-9A-Za-z.+-]*)?$'
TOOLS_SPEC='^v[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?$'

blocker() {  # blocker <text>: a named blocker, exit 3
  echo "[PoC-ATTEMPTED] blocker: $1" >&2
  exit 3
}
refuse() {  # refuse <reason>: refused input, a blocker named before anything is copied or built
  blocker "run.sh refused: $1 — nothing was copied or built."
}
digits() {  # digits <s> <n>: status 0 when <s> is 1 to <n> digits
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [[ "${#1}" -le "$2" ]]
}

# crate_arg <option> <path> dir|new: <path> is <R>/poc/<ID> in a run directory, and an
# existing crate (dir) or a place for a new one (new: nothing there, or an empty
# directory). Sets CRATE_REL and CRATE_RUN.
crate_arg() {
  local opt="$1" want="$3" shown rel kind id n entries
  confine_shown "$2"; shown="${CONFINE_SHOWN}"
  confine_path "$2" "${opt}" any
  rel="${CONFINE_REL}"; kind="${CONFINE_TYPE}"
  id="${rel#*/poc/}"
  case "${id}" in
    F-*) digits "${id#F-}" 4 || id="" ;;
    INC-*.*) n="${id#INC-}"; { digits "${n%%.*}" 6 && digits "${n#*.}" 4; } || id="" ;;
    *) id="" ;;
  esac
  if [[ -z "${id}" || "${rel}" != "${rel%%/*}/poc/${id}" ]]; then
    refuse "${opt} takes <R>/poc/<ID>, with <ID> F-<n> or INC-<n>.<k>, not ${shown}"
  fi
  confine_rundir "${rel%%/*}" "the run directory of ${opt}"
  case "${want}:${kind}" in
    dir:dir|new:none) ;;
    new:dir)
      entries="$(find "${WT}/${rel}" -mindepth 1 -maxdepth 1 -print 2>/dev/null)" || refuse "${shown} cannot be listed"
      [[ -z "${entries}" ]] || refuse "${opt} makes a crate in a new or empty directory, and ${shown} holds files" ;;
    dir:*) refuse "${opt} is not an existing crate directory: ${shown}" ;;
    *) refuse "${opt} makes a crate in a new or empty directory, and ${shown} is a file" ;;
  esac
  CRATE_REL="${rel}"; CRATE_RUN="${CONFINE_RUN}"
}

# so_arg <option> <path>: a regular file under a run directory's bin/ or exec/. Sets
# SO_PATH to its physical path and SO_RUN to that run directory.
so_arg() {
  local opt="$1" shown rel kind
  confine_shown "$2"; shown="${CONFINE_SHOWN}"
  confine_path "$2" "${opt}" any
  rel="${CONFINE_REL}"; kind="${CONFINE_TYPE}"
  case "${rel#*/}" in
    bin/?*|exec/?*) ;;
    *) refuse "${opt} takes a file under a run directory's bin/ or exec/, not ${shown}" ;;
  esac
  confine_rundir "${rel%%/*}" "the run directory of ${opt}"
  [[ "${kind}" == file ]] || refuse "${opt} is not an existing regular file: ${shown}"
  SO_PATH="${WT}/${rel}"; SO_RUN="${CONFINE_RUN}"
}

tmp_base() {  # tmp_base: TMP_BASE is TMPDIR (else /tmp), physical, and outside the working directory
  local t="${TMPDIR:-/tmp}"
  while [[ "${t}" == */ && "${t}" != / ]]; do t="${t%/}"; done
  confine_phys "${t}" || refuse "TMPDIR cannot be resolved: $(confine_text "${t}")"
  TMP_BASE="${CONFINE_PHYS}"
  case "${TMP_BASE}/" in
    "${WT%/}/"*) refuse "TMPDIR lies inside the working directory; point it outside the tree under audit" ;;
  esac
}

# cache_arg <dir>: a build cache --new-cache made, in TMPDIR, yours, mode 0700, holding
# the marker. Sets CACHE_DIR.
cache_arg() {
  local v="$1" shown name parent size
  confine_shown "${v}"; shown="${CONFINE_SHOWN}"
  [[ "${#v}" -le 1024 ]] || refuse "--cache takes a directory --new-cache made, \$TMPDIR/auditor-poc-target.XXXXXX, not ${shown}"
  name="${v##*/}"; parent="${v%/*}"
  case "${v}:${name}" in
    *[[:cntrl:]]*) refuse "--cache holds a control character: ${shown}" ;;
    /*:auditor-poc-target.??????) ;;
    *) refuse "--cache takes a directory --new-cache made, \$TMPDIR/auditor-poc-target.XXXXXX, not ${shown}" ;;
  esac
  case "${name#auditor-poc-target.}" in
    *[!A-Za-z0-9]*) refuse "--cache takes a directory --new-cache made, \$TMPDIR/auditor-poc-target.XXXXXX, not ${shown}" ;;
  esac
  tmp_base
  { confine_phys "${parent:-/}" && [[ "${CONFINE_PHYS}" == "${TMP_BASE}" ]]; } ||
    refuse "--cache is not in TMPDIR, where --new-cache makes it: ${shown}"
  [[ -d "${v}" && ! -L "${v}" ]] || refuse "--cache is not a directory --new-cache made: ${shown}"
  [[ -O "${v}" ]] || refuse "--cache is not yours: ${shown}"
  [[ -n "$(find "${v}" -prune -perm 0700 -print 2>/dev/null)" ]] || refuse "--cache is not mode 0700: ${shown}"
  { [[ -f "${v}/${CACHE_MARK}" && ! -L "${v}/${CACHE_MARK}" ]] && size="$(wc -c < "${v}/${CACHE_MARK}")" &&
    [[ "${size//[!0-9]/}" == 19 && "$(cat -- "${v}/${CACHE_MARK}")" == "auditor-poc-target" ]]; } ||
    refuse "--cache holds no ${CACHE_MARK} marker, so --new-cache did not make it: ${shown}"
  CACHE_DIR="${TMP_BASE%/}/${name}"
}

# mode_file <run directory> <its name>: MODE_TEXT is the one word its exec-mode holds
# (none, isolated or native), or empty when it has none; anything else is refused.
mode_file() {
  local file="$1/exec-mode" size text=""
  MODE_TEXT=""
  [[ -e "${file}" || -L "${file}" ]] || return 0
  [[ -f "${file}" && ! -L "${file}" ]] || refuse "$2/exec-mode is not a regular file"
  size="$(wc -c < "${file}")" || refuse "$2/exec-mode cannot be read"
  size="${size//[!0-9]/}"
  if [[ "${size}" -le 9 ]]; then text="$(cat -- "${file}")" || refuse "$2/exec-mode cannot be read"; fi
  case "${text}" in
    none|isolated|native) [[ "${size}" -le $(( ${#text} + 1 )) ]] || text="" ;;
    *) text="" ;;
  esac
  [[ -n "${text}" ]] || refuse "$2/exec-mode holds something other than one word, none, isolated or native"
  MODE_TEXT="${text}"
}

# resolve_mode <words> <AUDITOR_EXEC_MODE> <why strict mode is on, or nothing>: MODE becomes
# the stricter of the words (the exec-mode of each run directory read), the variable and
# strict mode, which counts as isolated (none, then isolated, then native), and native when
# none of them says anything (MODE_DEFAULT=1). MODE_SOURCES gains the variable and strict
# mode. none stops here.
resolve_mode() {
  local words="$1" env="$2" why="$3"
  MODE_SOURCES="${MODE_SOURCES}AUDITOR_EXEC_MODE: ${env:-unset}; strict mode: off"
  if [[ -n "${why}" ]]; then MODE_SOURCES="${MODE_SOURCES%off}on (${why})"; words="${words} isolated"; fi
  MODE_DEFAULT=0
  case " ${words} ${env} " in
    *" none "*) MODE=none ;;
    *" isolated "*) MODE=isolated ;;
    *" native "*) MODE=native ;;
    *) MODE=native; MODE_DEFAULT=1 ;;
  esac
  if [[ "${MODE}" == none ]]; then
    blocker "the recorded execution mode is none (${MODE_SOURCES}): no target code is built or run for this engagement (OUTPUT-RULES.md Rule 11a) — nothing was copied or built."
  fi
}

# say_mode: the mode line, and a note when nothing was recorded.
say_mode() {
  echo ">> execution mode: ${MODE} (the stricter of ${MODE_SOURCES}; native when none is recorded)"
  if [[ "${MODE_DEFAULT}" == 1 ]]; then
    echo ">> note: no execution mode is recorded, so this PoC builds and runs natively, on this machine (OUTPUT-RULES.md Rule 11a)"
  fi
}

# exec_mode <--mode value or nothing>: MODE becomes the stricter of AUDITOR_EXEC_MODE, the
# exec-mode of every run directory an argument names and strict mode (resolve_mode), and
# must be --mode when that is given. GO_NATIVE says what the human changes to build
# natively instead, for the self-check's blockers.
exec_mode() {
  local want="$1" run seen=" " words="" files=""
  ENV_MODE="${AUDITOR_EXEC_MODE:-}"; MODE_SOURCES=""; GO_NATIVE=""; STRICT_WHY=""
  case "${ENV_MODE}" in
    ''|none|isolated|native) ;;
    *) refuse "AUDITOR_EXEC_MODE is '$(confine_text "${ENV_MODE}")', not none, isolated or native" ;;
  esac
  for run in "${CRATE_RUN}" "${VSO_RUN}" "${FSO_RUN}"; do
    [[ -n "${run}" && "${seen}" != *" ${run} "* ]] || continue
    seen="${seen}${run} "
    mode_file "${WT}/${run}" "${run}"
    words="${words} ${MODE_TEXT}"
    MODE_SOURCES="${MODE_SOURCES}${run}/exec-mode: ${MODE_TEXT:-absent}; "
    if [[ "${MODE_TEXT}" == isolated ]]; then files="${files:+${files} and }${run}/exec-mode"; fi
  done
  if [[ "${ENV_MODE}" == isolated ]]; then GO_NATIVE="unsets AUDITOR_EXEC_MODE where Claude Code runs"; fi
  if [[ -n "${files}" ]]; then GO_NATIVE="${GO_NATIVE:+${GO_NATIVE} and }writes native to ${files}"; fi
  if [[ "${CONFINE_STRICT}" == 1 ]]; then STRICT_WHY="${CONFINE_MODE_WHY}"; fi
  resolve_mode "${words}" "${ENV_MODE}" "${STRICT_WHY}"
  if [[ -n "${want}" && "${want}" != "${MODE}" ]]; then
    blocker "--mode is ${want}, but the recorded execution mode is ${MODE} (${MODE_SOURCES}); the mode changes only when the human answers again — nothing was copied or built."
  fi
}

# incident_rule: a crate at incident_<n>/poc/INC-<n>.<k> runs only once incident_<n>/INCIDENTS.json
# records that incident's root_cause_class (OUTPUT-RULES.md Rule 11a). supply_chain_or_ci refuses
# native mode and a run without --vulnerable-so, and sets SUPPLY_CHAIN for the checks of the
# crate and of each build (see PREBUILT BYTES above). In native mode native_rule then reads the
# INCIDENTS.json of every incident_* directory in the working directory, whatever run directory the
# crate is in.
incident_rule() {
  local id="${CRATE_REL##*/}" json="${CRATE_RUN}/INCIDENTS.json" out rc=0
  case "${CRATE_RUN}" in
    incident_*)
      command -v python3 >/dev/null 2>&1 ||
        blocker "python3 is not on PATH, so run.sh cannot tell whether ${CRATE_RUN} holds an INCIDENTS.json, or read the root_cause_class one records (OUTPUT-RULES.md Rule 11a) — nothing was copied or built."
      iso_incident_class "${WT}/${json}" "${id}" || rc=$?
      out="${ISO_CLASS}"
      if [[ "${rc}" -ne 0 ]]; then
        [[ "${rc}" -eq 3 && -n "${out}" ]] || out="cannot be read"
        blocker "${json} ${out}: an incident's PoC runs only once ${json} records its root_cause_class (OUTPUT-RULES.md Rule 11a, references/detection-response/incidents-schema.md) — nothing was copied or built."
      fi
      echo ">> incident ${id}: root_cause_class ${out} (${json})"
      if [[ "${out}" == supply_chain_or_ci ]]; then
        if [[ "${MODE}" == native ]]; then
          blocker "the root_cause_class of ${id} is supply_chain_or_ci, and such an incident is never built natively (OUTPUT-RULES.md Rule 11a); run it in isolated mode — nothing was copied or built."
        fi
        if [[ -z "${VULNERABLE_SO}" ]]; then
          blocker "the root_cause_class of ${id} is supply_chain_or_ci, so its PoC runs only on the dumped program bytes (OUTPUT-RULES.md Rule 11a): give --vulnerable-so ${CRATE_RUN}/bin/<program>.so — nothing was copied or built."
        fi
        SUPPLY_CHAIN=1
      fi ;;
  esac
  if [[ "${MODE}" == native ]]; then native_rule; fi
  return 0
}

# native_rule: natively nothing from the working directory is built, whichever run directory the
# crate is in, while the INCIDENTS.json of a run directory the auditor made there records a
# supply_chain_or_ci incident or cannot be read: any PoC can build the target's crates, which may
# then be the payload (OUTPUT-RULES.md Rule 11a). target.sh applies the same rule, through the same
# iso_incident_runs of scripts/lib/isolation.sh: a run directory without INCIDENTS.json, or whose
# file records no incident (a hunt that ruled everything out), counts for nothing, a directory that
# cannot be searched is read, so that its refusal stops the run, and any other incident_* folder is
# passed over, with a note naming those that hold an INCIDENTS.json.
native_rule() {
  local rc=0
  iso_incident_runs "${WT}" || rc=$?
  case "${rc}:${ISO_CLASS}" in
    0:supply_chain_or_ci)
      blocker "${ISO_INCIDENTS} records an incident whose root_cause_class is supply_chain_or_ci, so nothing from this working directory is built natively, for an audit run or an incident run (OUTPUT-RULES.md Rule 11a); run it in isolated mode — nothing was copied or built." ;;
    0:*)
      [[ -z "${ISO_PASSED:-}" ]] ||
        echo ">> note: the incident rule counts only the run directories the auditor made (incident_<n>, with a .gitignore of exactly *), so it passed over ${ISO_PASSED} (Rule 11a)" ;;
    2:*) blocker "python3 is not on PATH, so run.sh cannot tell whether ${ISO_INCIDENTS%/INCIDENTS.json} holds an INCIDENTS.json, or read the root_cause_class one records (OUTPUT-RULES.md Rule 11a) — nothing was copied or built." ;;
    '3:cannot be listed') blocker "the working directory cannot be listed, so run.sh cannot tell whether an incident_* directory in it records a supply_chain_or_ci incident, and nothing from it is built natively until it can be listed (OUTPUT-RULES.md Rule 11a) — nothing was copied or built." ;;
    *) blocker "${ISO_INCIDENTS} ${ISO_CLASS}: nothing from this working directory is built natively until every incident_*/INCIDENTS.json in it records the root_cause_class of each of its incidents (OUTPUT-RULES.md Rule 11a, references/detection-response/incidents-schema.md) — nothing was copied or built." ;;
  esac
  return 0
}

# self_check: in isolated mode nothing the credential check reads may be readable, and
# variables of run.sh's own environment that look like credentials are named; in native
# mode what is readable is printed as a warning. An isolated-mode blocker ends by saying
# how the human builds natively instead or, in strict mode, that strict mode builds only
# on an isolated runner.
self_check() {
  local rc=0 ending=""
  iso_credentials || rc=$?
  if [[ -n "${STRICT_WHY}" ]]; then
    ending=". Strict mode is on (${STRICT_WHY}), so this PoC builds only on an isolated runner (Rule 11f)"
  elif [[ -n "${GO_NATIVE}" ]]; then
    ending=". To build natively instead, on this machine, the human ${GO_NATIVE}"
  fi
  case "${MODE}:${rc}" in
    *:0) ;;
    isolated:1) blocker "isolated mode, but these are readable here: ${ISO_KINDS}; this is not the isolated runner (Rule 11a), and scripts/runner/probe.sh --only isolation lists them${ending} — nothing was copied or built." ;;
    isolated:*) blocker "isolated mode, but the credential self-check could not finish (${ISO_WHY}), so run.sh cannot tell that this is the isolated runner (Rule 11a)${ending} — nothing was copied or built." ;;
    *:1) echo ">> warning: native mode, and these are readable here, to the code this run builds and runs too: ${ISO_KINDS} (Rule 11a)" ;;
    *) echo ">> warning: native mode, and the credential check could not finish (${ISO_WHY}), so what the code this run builds can read here is not known (Rule 11a)" ;;
  esac
  [[ "${MODE}" == isolated ]] || return 0
  iso_cred_names
  if [[ -n "${ISO_NAMES}" ]]; then
    echo ">> warning: isolated mode, and these variables of run.sh's own environment look like credentials: ${ISO_NAMES}. No child of run.sh gets them, but code running as this user can read another process's environment (on Linux, in /proc/<pid>/environ) (Rule 11a)"
  fi
}

new_cache() {  # new_cache: a build cache in TMPDIR, with its marker; prints its path
  local dir
  tmp_base
  dir="$(mktemp -d "${TMP_BASE%/}/auditor-poc-target.XXXXXX" 2>/dev/null)" ||
    blocker "cannot create a build cache in $(confine_text "${TMP_BASE}"); nothing was made."
  confine_phys "${dir}" || blocker "cannot resolve the new build cache $(confine_text "${dir}")."
  dir="${CONFINE_PHYS}"
  confine_new_file "${dir}/${CACHE_MARK}" "auditor-poc-target"$'\n' || blocker "could not write ${CACHE_MARK} in ${dir}."
  echo "${dir}"
  VERDICT=0; exit 0
}

init_crate() {  # init_crate <R>/poc/<ID>: the template's files, byte for byte, in a new run subpath
  local f d
  crate_arg --init "$1" new
  set -f
  for f in ${TEMPLATE_FILES}; do
    [[ -f "${SELF}/${f}" && ! -L "${SELF}/${f}" ]] || blocker "the installation's template has no regular file ${f}; nothing was copied."
  done
  if [[ ! -d "${WT}/${CRATE_RUN}/poc" ]]; then confine_mkdir "${WT}/${CRATE_RUN}/poc" || refuse "cannot create ${CRATE_RUN}/poc"; fi
  if [[ ! -d "${WT}/${CRATE_REL}" ]]; then confine_mkdir "${WT}/${CRATE_REL}" || refuse "cannot create ${CRATE_REL}"; fi
  for d in src tests shared-test-utils shared-test-utils/src; do
    confine_mkdir "${WT}/${CRATE_REL}/${d}" || blocker "could not create ${CRATE_REL}/${d}; remove ${CRATE_REL} and run --init again."
  done
  for f in ${TEMPLATE_FILES}; do
    ( set -C; exec 9>"${WT}/${CRATE_REL}/${f}" && cat -- "${SELF}/${f}" >&9 ) 2>/dev/null ||
      blocker "could not copy ${f} into ${CRATE_REL}; remove ${CRATE_REL} and run --init again."
  done
  set +f
  chmod 700 "${WT}/${CRATE_REL}/run.sh" 2>/dev/null || true
  echo "${CRATE_REL}"
  VERDICT=0; exit 0
}

# take_args <argument>...: the installation's copy. Every argument is checked before
# anything is copied or built, then the inputs the steps below read are set from the
# arguments and <R>/exec-mode, never from the environment's VULNERABLE_SO and the rest.
take_args() {
  local root opt seen=" " crate="" vso="" fso="" pins="" cache="" mode="" init="" keep=0 spec n=0
  case "${SELF}" in
    */templates/poc) root="${SELF%/templates/poc}" ;;
    *) refuse "only the installation's copy, <auditor-skill root>/templates/poc/run.sh, takes arguments; in a crate, run ./run.sh" ;;
  esac
  [[ -f "${root}/scripts/lib/confine.sh" && -f "${root}/scripts/lib/isolation.sh" ]] ||
    refuse "only the installation's copy, <auditor-skill root>/templates/poc/run.sh, takes arguments: scripts/lib/ is not beside this one"
  . "${root}/scripts/lib/confine.sh" || refuse "scripts/lib/confine.sh cannot be read"
  . "${root}/scripts/lib/isolation.sh" || refuse "scripts/lib/isolation.sh cannot be read"
  confine_refuse() { refuse "$1"; }
  confine_init run.sh "${root}"
  WT="${CONFINE_WT}"
  while [[ $# -gt 0 ]]; do
    opt="$1"; shift
    case "${opt}" in
      --crate|--vulnerable-so|--fixed-so|--update-pins|--cache|--mode|--init)
        [[ $# -gt 0 ]] || refuse "${opt} needs a value" ;;
      --keep|--new-cache) ;;
      *) refuse "$(confine_text "${opt}") is not an argument run.sh takes (${USAGE})" ;;
    esac
    case "${seen}" in *" ${opt} "*) refuse "give ${opt} once" ;; esac
    seen="${seen}${opt} "
    case "${opt}" in
      --crate) crate="$1"; shift ;;
      --vulnerable-so) vso="$1"; shift ;;
      --fixed-so) fso="$1"; shift ;;
      --update-pins) pins="$1"; shift ;;
      --cache) cache="$1"; shift ;;
      --mode) mode="$1"; shift ;;
      --init) init="$1"; shift ;;
      --keep) keep=1 ;;
    esac
  done
  case "${seen}" in
    " --new-cache ") new_cache ;;
    *" --new-cache "*) refuse "--new-cache takes no other argument" ;;
    " --init ") init_crate "${init}" ;;
    *" --init "*) refuse "--init takes no other argument" ;;
    *" --crate "*) ;;
    *) refuse "give --crate, --init or --new-cache (${USAGE})" ;;
  esac
  crate_arg --crate "${crate}" dir
  VULNERABLE_SO=""; FIXED_SO=""; VSO_RUN=""; FSO_RUN=""
  case "${seen}" in
    *" --fixed-so "*) case "${seen}" in *" --vulnerable-so "*) ;; *) refuse "--fixed-so needs --vulnerable-so: the fixed bytes are checked against the exploit on the vulnerable ones" ;; esac ;;
  esac
  case "${seen}" in *" --vulnerable-so "*) so_arg --vulnerable-so "${vso}"; VULNERABLE_SO="${SO_PATH}"; VSO_RUN="${SO_RUN}" ;; esac
  case "${seen}" in *" --fixed-so "*) so_arg --fixed-so "${fso}"; FIXED_SO="${SO_PATH}"; FSO_RUN="${SO_RUN}" ;; esac
  case "${seen}" in
    *" --update-pins "*)
      [[ "${#pins}" -le 1024 ]] || refuse "--update-pins holds more than 1024 bytes"
      case "${pins}" in *[[:cntrl:]]*) refuse "--update-pins holds a control character" ;; esac
      set -f
      for spec in ${pins}; do
        [[ "${spec}" =~ ${PIN_SPEC} ]] || refuse "--update-pins entry '$(confine_text "${spec}")' is not <crate> or <crate>@<pinned version>"
        n=$((n + 1))
        [[ "${n}" -le 32 ]] || refuse "--update-pins names more than 32 pins"
      done
      set +f
      [[ "${n}" -gt 0 ]] || refuse "--update-pins names no pin" ;;
  esac
  CACHE_DIR=""
  case "${seen}" in *" --cache "*) cache_arg "${cache}" ;; esac
  case "${seen}" in
    *" --mode "*)
      case "${mode}" in
        none|isolated|native) ;;
        *) refuse "--mode takes none, isolated or native, not '$(confine_text "${mode}")'" ;;
      esac ;;
  esac
  if [[ -n "${TOOLS_VERSION:-}" && ! "${TOOLS_VERSION}" =~ ${TOOLS_SPEC} ]]; then
    refuse "TOOLS_VERSION is '$(confine_text "${TOOLS_VERSION}")', not v<n>.<n> or v<n>.<n>.<n>"
  fi
  exec_mode "${mode}"
  say_mode
  incident_rule
  self_check
  HERE="${WT}/${CRATE_REL}"
  AUDITOR_EXEC_MODE="${MODE}"
  UPDATE_PINS="${pins}"
  PINS_FROM=--update-pins
  KEEP_POC_BUILD="${keep}"
  unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR RUSTC BPF_OUT_DIR SBF_OUT_DIR
  CLEAN=1
}

# strict_env: STRICT_WHY is AUDITOR_STRICT=<its value> when that variable turns strict mode
# on (OUTPUT-RULES.md Rule 11f), as scripts/lib/confine.sh reads it for the installation's
# copy: 1, true, yes or on, in any letter case, turn it on; 0, false, no or off, an empty
# value or none at all leave it off; any other value turns it on too, shown as
# confine_shown shows a value, and a note on stderr says so, as confine.sh's does.
strict_env() {
  local LC_ALL=C v="${AUDITOR_STRICT:-}"
  STRICT_WHY=""
  case "${v}" in
    ''|0|[Ff][Aa][Ll][Ss][Ee]|[Nn][Oo]|[Oo][Ff][Ff]) ;;
    1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]) STRICT_WHY="AUDITOR_STRICT=${v}" ;;
    *)
      v="${v//[[:cntrl:]]/?}"
      if [[ "${#v}" -gt 200 ]]; then v="${v:0:200}..."; fi
      STRICT_WHY="AUDITOR_STRICT=${v}"
      echo "run.sh: note: AUDITOR_STRICT is '${v}', read as on" >&2 ;;
  esac
}

# crate_mode: ./run.sh. In a crate at <R>/poc/<ID>, with <R> and <ID> as --crate takes them,
# it reads <R>/exec-mode and a strict entry in <R> as well; a crate anywhere else reads
# the environment alone. The mode is the stricter of them (resolve_mode), native when none
# of them says anything (see EXECUTION MODE above). An AUDITOR_EXEC_MODE that is not none,
# isolated or native is left to the mode gate below, which stops on it.
crate_mode() {
  local run="${HERE%/poc/*}" id="${HERE##*/}" name env="${AUDITOR_EXEC_MODE:-}" n
  name="${run##*/}"
  [[ "${HERE}" == "${run}/poc/${id}" ]] || name=""
  case "${name}" in
    audit_*|incident_*) digits "${name#*_}" 6 || name="" ;;
    *) name="" ;;
  esac
  case "${id}" in
    F-*) digits "${id#F-}" 4 || name="" ;;
    INC-*.*) n="${id#INC-}"; { digits "${n%%.*}" 6 && digits "${n#*.}" 4; } || name="" ;;
    *) name="" ;;
  esac
  MODE_TEXT=""; MODE_SOURCES=""
  if [[ -n "${name}" ]]; then
    mode_file "${run}" "${name}"
    MODE_SOURCES="${name}/exec-mode: ${MODE_TEXT:-absent}; "
  fi
  case "${env}" in ''|none|isolated|native) ;; *) return 0 ;; esac
  strict_env
  if [[ -z "${STRICT_WHY}" && -n "${name}" ]] && [[ -e "${run}/strict" || -L "${run}/strict" ]]; then
    STRICT_WHY="${name}/strict"
  fi
  resolve_mode "${MODE_TEXT}" "${env}" "${STRICT_WHY}"
  say_mode
  AUDITOR_EXEC_MODE="${MODE}"
}

# child / child_net / child_sbf [NAME=value...] <program> [<arg>...]: how run.sh starts a
# cargo call or a test binary. ./run.sh hands it its own environment. The installation's
# copy runs it under env -i with only what scripts/lib/isolation.sh passes; child_net adds
# the proxy variables, for the cargo calls that only download, and child_sbf the real HOME
# as well, where cargo build-sbf installs its platform tools and points the SDK's
# toolchain link.
child() { if [[ "${CLEAN}" == 1 ]]; then iso_run "$@"; else env "$@"; fi; }
child_net() { if [[ "${CLEAN}" == 1 ]]; then iso_net "$@"; else env "$@"; fi; }
child_sbf() { if [[ "${CLEAN}" == 1 ]]; then iso_net "HOME=${ISO_REAL_HOME}" "$@"; else env "$@"; fi; }

if [[ $# -gt 0 ]]; then
  take_args "$@"
elif [[ "${SELF}" == */templates/poc && -f "${SELF%/templates/poc}/scripts/lib/confine.sh" ]]; then
  blocker "this run.sh is the installation's template, not a PoC crate: run it with --crate <R>/poc/<ID> (--init <R>/poc/<ID> makes one) — nothing was copied or built."
else
  HERE="${SELF}"
  crate_mode
fi

TOOLS_VERSION="${TOOLS_VERSION:-v1.54}"
# Only the test binary runs below get a marker directory, one run.sh makes.
unset AUDITOR_POC_MARKERS

# ── Execution mode (see EXECUTION MODE above) ───────────────────────────────────
# take_args and crate_mode have set it; what is left to stop on is a value that names no
# mode.
case "${AUDITOR_EXEC_MODE:-}" in
  isolated|native) ;;
  *)
    echo "[PoC-ATTEMPTED] blocker: AUDITOR_EXEC_MODE is '${AUDITOR_EXEC_MODE:-}', not isolated or native — nothing was copied or built." >&2
    echo "Building this crate runs code (dependency build scripts and proc-macros, then the tests), so AUDITOR_EXEC_MODE holds isolated, inside the isolated runner, or native, on this host (the report then states that the PoC build ran on this host); unset, it means native, or isolated in strict mode (OUTPUT-RULES.md Rules 11a and 11f, QUESTIONS.md Q46)." >&2
    exit 3
    ;;
esac

VULNERABLE_SO="${VULNERABLE_SO:-}"
FIXED_SO="${FIXED_SO:-}"
PREBUILT=0
if [[ -n "${FIXED_SO}" && -z "${VULNERABLE_SO}" ]]; then
  echo "[PoC-ATTEMPTED] blocker: FIXED_SO needs VULNERABLE_SO — the fixed bytes are checked against the exploit on the vulnerable ones." >&2
  exit 3
fi
if [[ -n "${VULNERABLE_SO}" ]]; then
  for arm in vulnerable fixed; do
    if [[ "${arm}" == vulnerable ]]; then path="${VULNERABLE_SO}"; else path="${FIXED_SO}"; fi
    [[ -n "${path}" ]] || continue
    if [[ ! -f "${path}" ]]; then
      echo "[PoC-ATTEMPTED] blocker: ${arm} .so not found at '${path}'." >&2
      exit 3
    fi
    # ELF magic: 0x7f 'E' 'L' 'F'. A dump that is actually an RPC error or base64
    # text fails here with a named blocker instead of a silent bad run.
    magic="$(head -c 4 "${path}" | od -An -tx1 | tr -d ' \n')"
    if [[ "${magic}" != "7f454c46" ]]; then
      echo "[PoC-ATTEMPTED] blocker: ${arm} file '${path}' is not an ELF (magic=${magic:-empty}); supply the dumped program .so." >&2
      exit 3
    fi
  done
  # The build runs from a scratch directory, so pin the paths absolute now.
  abs_path() {
    local p="$1" d f
    case "${p}" in */*) d="${p%/*}"; f="${p##*/}" ;; *) d="."; f="${p}" ;; esac
    d="$(cd "${d:-/}" && pwd -P)"
    [[ "${d}" == "/" ]] && d=""
    printf '%s/%s\n' "${d}" "${f}"
  }
  VULNERABLE_SO="$(abs_path "${VULNERABLE_SO}")"
  if [[ -n "${FIXED_SO}" ]]; then FIXED_SO="$(abs_path "${FIXED_SO}")"; fi
  PREBUILT=1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[PoC-ATTEMPTED] blocker: python3 not on PATH — run.sh reads cargo's output, the crate's manifests and the markers with python3, and names the zero-trimmed sha256 of the bytes it ran." >&2
  exit 3
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "[PoC-ATTEMPTED] blocker: cargo not on PATH — the host test binary cannot be built here." >&2
  echo "The finding's prose PoC stands." >&2
  exit 3
fi
if [[ "${PREBUILT}" -eq 0 ]] && ! command -v cargo-build-sbf >/dev/null 2>&1; then
  echo "[PoC-ATTEMPTED] blocker: cargo-build-sbf not on PATH — install the Solana/Agave toolchain (platform-tools >= ${TOOLS_VERSION}), or pass VULNERABLE_SO/FIXED_SO to run against prebuilt bytes." >&2
  echo "The finding's prose PoC stands; this crate could not be built here." >&2
  exit 3
fi

# The pins to move: PIN_SPEC above.
set -f
for spec in ${UPDATE_PINS:-}; do
  if [[ ! "${spec}" =~ ${PIN_SPEC} ]]; then
    echo "[PoC-ATTEMPTED] blocker: ${PINS_FROM} entry '${spec}' is not <crate> or <crate>@<pinned version> — nothing was copied or built." >&2
    exit 3
  fi
done
set +f
# How long a run waits for the build lock (see the build cache under WHERE IT BUILDS):
# whole seconds, compared as a number and never evaluated.
LOCK_WAIT="${POC_LOCK_WAIT:-900}"
LOCK_WAIT_SPEC='^(0|[1-9][0-9]{0,5})$'
if [[ ! "${LOCK_WAIT}" =~ ${LOCK_WAIT_SPEC} ]]; then
  echo "[PoC-ATTEMPTED] blocker: POC_LOCK_WAIT is '${LOCK_WAIT}', not a whole number of seconds (at most 999999) — nothing was copied or built." >&2
  exit 3
fi

# ── What python3 reads for run.sh ───────────────────────────────────────────────
# `harness hash <file>`: the zero-trimmed sha256 (the loader pads a program account
# well past the ELF — a live JUP6 dump carried ~892 KB of it — so trailing zeros are
# trimmed before hashing, and the digest matches `solana-verify`). `harness crate`:
# the program name, from cargo metadata, after the build-time-code and manifest
# checks (exit 3 and the reason otherwise). `harness samecrate`: cargo metadata read
# again against its first reading (exit 3 and the first difference). `harness
# targetdir`: the directory cargo builds into, from cargo metadata. `harness
# checkbuild`: the test binary in cargo's JSON output, once every target of the crate
# the build compiled is one the first cargo metadata lists (exit 3 and the reason
# otherwise). `harness digest`: the sha256 of a file, a test binary's after its build and
# again before it runs. `harness settle`: an arm's verdict from its markers.
# `harness nonregistry`: the code from outside the crate and crates.io, from Cargo.lock
# and from the dep-info of the crate's own units, after the check of the files of the
# crate they list (exit 3 and the reason, also when a unit left none). `harness sbfdeps`:
# copies the dep-info an arm's SBF build wrote for those units (exit 3 when it wrote none). `harness stucopy`:
# whether the crate's shared-test-utils/src/lib.rs is the installation's (same, differs or
# missing), after the checks of the harness copy (exit 3 and the reason). python3 runs
# isolated (-I): `python3 -c` would otherwise import modules such as hashlib.py from
# the working directory, or from PYTHONPATH, in place of the stdlib. It starts from /,
# with every path it is given absolute: a version manager's shim picks the interpreter
# from the directory it starts in, and the scratch copy holds the crate's files.
HARNESS_PY='import hashlib, json, os, re, shutil, sys, unicodedata


def zhash(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read().rstrip(b"\0")).hexdigest()


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def flat(text):
    return re.sub(r"[\t\r\n]+", " ", text)


def refuse(text):
    print(flat(text))
    sys.exit(3)


def json_lines(path):
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except ValueError:
                    pass


# A TOML key as it can start a table header or a key/value line: bare, "basic" or
# literal (chr 39 quotes). [patch] and [replace] are found by their first key.
KEY = "(?:[A-Za-z0-9_-]+|\"(?:[^\"\\\\]|\\\\.)*\"|\x27[^\x27]*\x27)"
HEAD = re.compile(r"\s*\[\[?\s*(" + KEY + ")")
PAIR = re.compile(r"\s*(" + KEY + r")\s*[.=]")
ESC = re.compile(r"\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2}|.)")


def unquote(key):
    if key[:1] == "\x27":
        return key[1:-1]
    if key[:1] == "\"":
        return ESC.sub(lambda m: chr(int(m.group(1)[1:], 16)) if len(m.group(1)) > 1 else m.group(1), key[1:-1])
    return key


def identity(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def under(path, root):
    root = os.path.realpath(root)
    path = os.path.realpath(path)
    return path == root or path.startswith(root + os.sep)


# crates.io as Cargo.lock and cargo metadata name it, and the directories cargo unpacks its
# crates into, under CARGO_HOME/registry/src/ (any other name there is another registry).
CRATES_IO = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
CRATES_IO_SRC = re.compile(r"^(?:index\.crates\.io-[0-9a-f]{16}|github\.com-1ecc6299db9ec823)$")

# The kinds of target a package of the crate own workspace may have: a library and tests, and for the
# crate itself a cdylib too (its .so). cargo builds a bin with every integration test of its package, and
# places a bin, a dylib or a staticlib outside the deps directory whose dep-info nonregistry reads.
TARGET_KINDS = ("lib", "rlib", "test")

# Rust source as tokens, for the check of the crate own code: comments, strings (byte, C and raw ones
# too) and character literals left out, an identifier without its r# prefix and in NFC, as rustc reads
# it, and anything else as one character, each with its line. Before the 2021 edition c and cr are no
# string prefixes (cr"\"" is the identifier cr and an ordinary string there), so a file is read both
# ways, and what either way finds counts.
LEX = (r"(?P<nl>\n)|(?P<ws>[^\S\n]+)|(?P<lc>//[^\n]*)|(?P<bc>/\*)"
       r"|(?P<raw>%sr(?P<hashes>#*)\x22)"
       r"|(?P<str>%s\x22(?:[^\x22\\]|\\.)*\x22)"
       r"|(?P<chr>b?\x27(?:\\(?:u\{[0-9A-Fa-f_]*\}|x[0-9A-Fa-f]{2}|.)|[^\\\n\r\t\x27])\x27)"
       r"|(?P<id>(?:r#)?[^\W\d]\w*)|(?P<other>.)")
LEXERS = (re.compile(LEX % ("[bc]?", "[bc]?"), re.S), re.compile(LEX % ("b?", "b?"), re.S))


def rust_tokens(text, lexer):
    out, i, line, end = [], 0, 1, len(text)
    while i < end:
        m = lexer.match(text, i)
        j = m.end()
        if m.group("bc") is not None:
            depth = 1
            while j < end and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
        elif m.group("raw") is not None:
            close = "\x22" + m.group("hashes")
            j = text.find(close, j)
            j = end if j < 0 else j + len(close)
        elif m.group("id") is not None:
            name = m.group("id")
            out.append((unicodedata.normalize("NFC", name[2:] if name.startswith("r#") else name), line))
        elif m.group("other") is not None:
            out.append((m.group("other"), line))
        line += text.count("\n", i, j)
        i = j
    return out


# What the crate own Rust code may not hold, as an identifier anywhere (a macro argument can name it):
# inline assembly, whose .incbin and .include directives read files that the rustc dep-info never lists,
# and the link attribute, which links a native library that it does not list either. And, read before the
# build, a crate-level feature: a nightly or platform-tools rustc then lets the source turn on a link kind
# that hands the linker its arguments.
OWN_CODE = ("asm", "global_asm", "naked_asm", "link")
OWN_WHY = {
    "feature": "turns on unstable rustc features (#![feature]), with which a nightly or platform-tools rustc lets the source choose linker arguments, code that runs at build time",
    "link": "names link, the attribute that links a native library, which the rustc dep-info never lists",
}


def own_code(path, feature=True):
    # The first thing in the Rust file <path> that the crate own code may not hold: (its name, its line),
    # or None, also for a file that is not UTF-8 text, which rustc compiles as no source.
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return None
    for lexer in LEXERS:
        tokens = rust_tokens(text, lexer)
        for k, (token, line) in enumerate(tokens):
            if feature and token == "feature" and k + 1 < len(tokens) and tokens[k + 1][0] == "(":
                return ("feature", line)
            if token in OWN_CODE:
                return (token, line)
    return None


def own_why(found):
    return OWN_WHY.get(found[0], "names %s, inline assembly, whose .incbin and .include directives read files that the rustc dep-info never lists" % found[0])


def crate(meta_path, root, rule=""):
    root = os.path.realpath(root)
    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)
    # The crate is its own workspace root, as the template [workspace] makes it. A workspace
    # key under [package] joins an outside workspace instead: the checks below would not read
    # its root manifest ([patch] included), and cargo would build into its target directory.
    workspace = meta.get("workspace_root") or ""
    if not workspace or os.path.realpath(workspace) != root:
        refuse("the crate belongs to the workspace at %s, not to its own: run.sh builds a crate that is its own workspace root ([workspace] in its Cargo.toml, as in the template), so that no manifest outside it adds members, a [patch] table or the directory cargo builds into." % (workspace or "an unnamed place"))
    if rule == "supply-chain":
        # The target crates may be the payload: no dependency on a path outside the crate, on
        # git or from a registry other than crates.io, and no target built from a source outside it.
        for pkg in meta.get("packages", []):
            for dep in pkg.get("dependencies", []):
                path, source = dep.get("path"), dep.get("source") or ""
                if path and not under(path, root):
                    refuse("%s depends on %s at %s, outside the crate: the PoC of an incident whose root_cause_class is supply_chain_or_ci builds none of the target crates (OUTPUT-RULES.md Rule 11a)." % (pkg["name"], dep.get("name"), path))
                if source.startswith("git+"):
                    refuse("%s depends on %s from %s: the PoC of an incident whose root_cause_class is supply_chain_or_ci builds no git dependency (OUTPUT-RULES.md Rule 11a)." % (pkg["name"], dep.get("name"), source))
                if (source and source not in CRATES_IO) or dep.get("registry"):
                    refuse("%s depends on %s from %s, a registry other than crates.io: the PoC of an incident whose root_cause_class is supply_chain_or_ci builds none of the target crates, and a registry the target names can serve them (OUTPUT-RULES.md Rule 11a)." % (pkg["name"], dep.get("name"), dep.get("registry") or source))
            for target in pkg.get("targets", []):
                if not under(target.get("src_path", root), root):
                    refuse("%s builds %s from %s, outside the crate: the PoC of an incident whose root_cause_class is supply_chain_or_ci builds none of the target crates (OUTPUT-RULES.md Rule 11a)." % (pkg["name"], target.get("name", "?"), target.get("src_path")))
    members, lib, root_pkg = {}, None, None
    for pkg in meta.get("packages", []):
        manifest = os.path.realpath(pkg["manifest_path"])
        members[manifest] = pkg["name"]
        for target in pkg.get("targets", []):
            kinds, src = target.get("kind", []), os.path.relpath(target.get("src_path", "?"), root)
            if "custom-build" in kinds:
                refuse("%s is a build script of %s: run.sh refuses build-time code in the crate, in either mode. Check what it generates into the crate instead." % (src, pkg["name"]))
            if "proc-macro" in kinds:
                refuse("%s (%s) is a proc-macro package: run.sh refuses build-time code in the crate, in either mode." % (pkg["name"], src))
            other = [k for k in kinds if k not in TARGET_KINDS and not (k == "cdylib" and manifest == os.path.join(root, "Cargo.toml"))]
            if other:
                refuse("the %s target %s (%s) of %s: a PoC crate builds its library (the crate itself also as a cdylib) and its tests, and run.sh refuses any other target in either mode, as cargo builds a bin with every integration test and places a bin, a dylib or a staticlib outside the deps directory whose dep-info it reads." % ("/".join(other), target.get("name", "?"), src, pkg["name"]))
            if manifest == os.path.join(root, "Cargo.toml") and ("lib" in kinds or "cdylib" in kinds):
                lib = target.get("name", "")
        if manifest == os.path.join(root, "Cargo.toml"):
            root_pkg = pkg
    # The harness the markers come from must be the copied one. The crate depends on
    # the path member at <root>/shared-test-utils, imported as shared_test_utils, and
    # no other dependency takes that import name. Cargo reads - and _ in a dependency
    # key as one import name, so both spellings are compared.
    stu_dir = os.path.join(root, "shared-test-utils")
    bound = False
    for dep in (root_pkg or {}).get("dependencies", []):
        name, rename, path = dep.get("name") or "", dep.get("rename"), dep.get("path")
        imported = (rename or name).replace("-", "_")
        if name == "shared-test-utils":
            if imported != "shared_test_utils":
                refuse("the crate imports its shared-test-utils dependency as %s; keep the import name shared_test_utils, so the macros come from the copied harness." % rename)
            if not path or not identity(path) or identity(path) != identity(stu_dir):
                refuse("the crate names a shared-test-utils dependency at %s, not the copied %s: the contract macros must come from the harness that run.sh checked." % (path or "a registry", os.path.relpath(stu_dir, root)))
            bound = True
        elif imported == "shared_test_utils":
            refuse("the crate imports %s as shared_test_utils; the contract macros must come from the copied harness." % name)
    if not bound:
        refuse("the crate does not depend on its own shared-test-utils/ (shared-test-utils = { path = \"shared-test-utils\" }): the contract macros must come from the harness that run.sh checked.")
    # A manifest in any letter case, matched to the members by file identity: a
    # filesystem that ignores case lets cargo read cargo.toml as Cargo.toml.
    known = set(identity(manifest) for manifest in members)
    for top, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not (top == root and d in ("target", "markers"))]
        for name in files:
            path = os.path.join(top, name)
            if name.lower() == "cargo.toml" and identity(path) not in known:
                refuse("%s is not a member of the workspace this crate defines, so these checks do not cover it: make it a member or remove it." % os.path.relpath(path, root))
    for manifest in sorted(members):
        try:
            with open(manifest, encoding="utf-8") as f:
                text = f.read()
        except (OSError, UnicodeDecodeError):
            refuse("cannot read %s." % os.path.relpath(manifest, root))
        for number, line in enumerate(text.lstrip("﻿").splitlines(), 1):
            m = HEAD.match(line) or PAIR.match(line)
            key = unquote(m.group(1)) if m else ""
            if key in ("patch", "replace"):
                refuse("%s:%d holds a [patch] or [replace] table, which builds other code in place of a dependency: run.sh refuses it in either mode. Depend on the crate itself, at the version you need." % (os.path.relpath(manifest, root), number))
            if key == "cargo-features":
                refuse("%s:%d holds a cargo-features key, with which a nightly cargo lets the manifest choose code that runs at build time (a linker, rustflags, a codegen backend): run.sh refuses it in either mode." % (os.path.relpath(manifest, root), number))
    # The crate own Rust code: every .rs file in the crate, and the source of each target wherever it lies
    # (a crate-level attribute sits there).
    sources = set(os.path.realpath(t["src_path"]) for p in meta.get("packages", []) for t in p.get("targets", []) if t.get("src_path"))
    for top, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not (top == root and d in ("target", "markers"))]
        sources.update(os.path.join(top, name) for name in files if name.lower().endswith(".rs"))
    for path in sorted(sources):
        found = own_code(path)
        if found:
            refuse("%s:%d %s: run.sh refuses it in the crate\x27s own code, in either mode." % (os.path.relpath(path, root) if under(path, root) else path, found[1], own_why(found)))
    if not lib or not re.match(r"^[A-Za-z0-9_]+$", lib):
        refuse("Cargo.toml has no [lib] target with a plain name, so run.sh cannot name the program it places.")
    print(lib)


def samecrate(first, again):
    # cargo metadata of the crate read again (<again>) against its first reading (<first>), which every check
    # of the crate read and which sbfdeps and nonregistry read after the builds: exit 3 naming the first
    # difference, a package added or gone, any field of a package (its targets, features, dependencies), or
    # any other field of the workspace.
    with open(first, encoding="utf-8") as f:
        a = json.load(f)
    with open(again, encoding="utf-8") as f:
        b = json.load(f)
    root = os.path.realpath(a.get("workspace_root") or "/")

    def shown(manifest):
        return os.path.relpath(os.path.realpath(manifest), root) if under(manifest, root) else manifest

    pa = dict((p.get("manifest_path", ""), p) for p in a.get("packages", []))
    pb = dict((p.get("manifest_path", ""), p) for p in b.get("packages", []))
    for manifest in sorted(set(pb) - set(pa)):
        refuse("its manifests now name the package %s (%s), which they did not name when run.sh checked them" % (pb[manifest].get("name", "?"), shown(manifest)))
    for manifest in sorted(set(pa) - set(pb)):
        refuse("its manifests no longer name the package %s (%s), which they named when run.sh checked them" % (pa[manifest].get("name", "?"), shown(manifest)))
    for manifest in sorted(pa):
        for key in sorted(set(pa[manifest]) | set(pb[manifest])):
            if pa[manifest].get(key) != pb[manifest].get(key):
                refuse("its package %s (%s) differs from the one run.sh checked, in its %s" % (pa[manifest].get("name", "?"), shown(manifest), key))
    for key in sorted(set(a) | set(b)):
        if key != "packages" and a.get(key) != b.get(key):
            refuse("cargo metadata gives it another %s than when run.sh checked it" % key)


LIBS = ("lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro")


def checkbuild(root, build_json, built_file, test, meta_path):
    # The cargo-test --no-run output for one arm: refuse (exit 3) when it compiled a target of a package in the
    # crate that the first cargo metadata (<meta_path>) does not list, by its manifest, name, kind and source
    # (the crate changed during the builds, and what reads the builds afterwards works from that list), when a
    # unit of the crate own workspace is reported fresh without this run having built it (a shared build cache
    # handing over another same-named crate artifact), or when this build compiled a shared_test_utils from
    # anywhere but the copied harness, or none at all; then print the arm own test binary. built_file carries,
    # across arms, the artifacts this run built fresh, so a dependency reused between arms (shared-test-utils)
    # stays allowed.
    root = os.path.realpath(root)
    with open(meta_path, encoding="utf-8") as f:
        listed = set((os.path.realpath(p["manifest_path"]), t.get("name"), tuple(sorted(t.get("kind", []))), os.path.realpath(t.get("src_path", "")))
                     for p in json.load(f).get("packages", []) for t in p.get("targets", []))
    try:
        with open(built_file, encoding="utf-8") as f:
            built = set(line.rstrip("\n") for line in f)
    except OSError:
        built = set()
    fresh_reused, new_built, exe, stu_srcs = [], [], set(), []
    for msg in json_lines(build_json):
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        manifest = msg.get("manifest_path", "")
        names = msg.get("filenames") or []
        if under(manifest, root):
            kinds, src = target.get("kind", []), target.get("src_path", "")
            if (os.path.realpath(manifest), target.get("name"), tuple(sorted(kinds)), os.path.realpath(src)) not in listed:
                refuse("the build compiled the %s target %s (%s) of %s, which cargo metadata did not list when run.sh checked the crate: the crate changed in the scratch copy during the builds (its dependencies\x27 build scripts and proc macros run there), and run.sh builds only the crate it checked." % ("/".join(kinds) or "?", target.get("name", "?"), os.path.relpath(os.path.realpath(src), root) if src and under(src, root) else src or "?", os.path.relpath(os.path.realpath(manifest), root)))
            if msg.get("fresh") and not any(n in built for n in names):
                fresh_reused.append(target.get("name", "?"))
            if not msg.get("fresh"):
                new_built.extend(names)
        if target.get("name") == "shared_test_utils" and any(k in LIBS for k in target.get("kind", [])):
            stu_srcs.append(target.get("src_path", ""))
        if (manifest == os.path.join(root, "Cargo.toml") and "test" in target.get("kind", [])
                and target.get("name") == test and msg.get("executable")):
            exe.add(msg["executable"])
    if fresh_reused:
        refuse("cargo reported %s as already built without this run compiling it — a build cache shared with another crate of the same name handed over its artifact. Give this run its own CARGO_TARGET_DIR, or run PoCs one at a time." % ", ".join(sorted(set(fresh_reused))))
    elsewhere = [src for src in stu_srcs if not under(src, os.path.join(root, "shared-test-utils"))]
    if elsewhere:
        refuse("the shared_test_utils this build compiled is %s, outside the copied harness: the contract macros must come from the copy run.sh made." % elsewhere[0])
    if not stu_srcs:
        refuse("this build compiled no shared_test_utils from the copied harness: the contract macros must come from the copy run.sh made.")
    try:
        with open(built_file, "a", encoding="utf-8") as f:
            for n in new_built:
                f.write(n + "\n")
    except OSError:
        pass
    if len(exe) != 1:
        refuse("cargo reported %d test binaries for tests/%s.rs in this crate, not one." % (len(exe), test))
    print(exe.pop())


SUCCEEDS = {"vulnerable": ("effect", "succeeds"), "fixed": ("rejected_with", "blocked", "rejected")}
COUNTS = {"vulnerable": ("effect",), "fixed": ("rejected_with", "blocked")}
MISSING = {
    ("vulnerable", "1"): "tests/exploit.rs passed on the prebuilt bytes, but no assert_exploit_effect! ran and held — Ok alone proves nothing on real bytes; assert the effect the attack leaves (shared-test-utils).",
    ("fixed", "1"): "tests/fixed_blocked.rs passed on the prebuilt bytes, but neither assert_exploit_rejected_with! nor assert_exploit_blocked! ran and held — any Err is not a fix on real bytes.",
    ("vulnerable", "0"): "tests/exploit.rs passed, but no assertion that the exploit goes through (assert_exploit_effect! or assert_exploit_succeeds!) ran and held, so it shows nothing.",
    ("fixed", "0"): "tests/fixed_blocked.rs passed, but no assertion that the attack is turned away (assert_exploit_rejected_with!, assert_exploit_blocked! or assert_exploit_rejected!) ran and held, so it shows nothing.",
}


def markers(directory, kind):
    out, path = [], os.path.join(directory, kind)
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                test, tab, text = line.rstrip("\n").partition("\t")
                out.append((test, text) if tab else ("?", test))
    return out


def kind_of(text):
    return re.split(r"[ :]", text, maxsplit=1)[0]


def outcome_of(text):
    # A failed marker reads "<kind> <outcome>: <message>": what the program did.
    head = text.split(":", 1)[0].split(" ")
    return head[1] if len(head) == 2 and re.match(r"^[a-z-]+$", head[1]) else ""


def settle(directory, arm, status, prebuilt, placed_so, placed):
    # Per test: the kinds it started (attempted), held, and failed (ran and did not
    # hold), and the inconclusive lines it left. A failed marker is what the contract
    # macros write just before their verdict panic; an attempted kind with neither a
    # held nor a failed marker is an assertion the process stopped inside — the test
    # died mid-assertion, which decides nothing.
    attempted, held, failed, stuck = (markers(directory, k) for k in ("attempted", "held", "failed", "inconclusive"))
    tests = {}
    for slot, found in enumerate((attempted, held, failed)):
        for test, text in found:
            tests.setdefault(test, ([], [], [], []))[slot].append(kind_of(text))
    for test, text in stuck:
        tests.setdefault(test, ([], [], [], []))[3].append(text)
    counts = COUNTS[arm] if prebuilt == "1" else SUCCEEDS[arm]

    def pending(test):
        # attempted kinds with no matching held or failed: the assertion did not resolve.
        resolved = list(tests[test][1]) + list(tests[test][2])
        out = []
        for kind in tests[test][0]:
            if kind in resolved:
                resolved.remove(kind)
            else:
                out.append(kind)
        return out

    def bytes_differ():
        loads = markers(directory, "loaded")
        if not loads:
            return "no program was loaded through mollusk_for or litesvm_for!, so which bytes ran is unknown"
        for test, text in loads:
            if text.split(" ", 1)[0] != placed:
                return "the test loaded bytes other than the ones run.sh placed (sha256 and path: %s)" % text
        if not os.path.isfile(placed_so) or zhash(placed_so) != placed:
            return "the placed .so changed while the test ran"
        return None

    def say(*fields):
        print("\t".join(flat(field) for field in fields))

    any_failed = any(tests[t][2] for t in tests)
    any_pending = any(pending(t) for t in tests)
    if status != "0":
        verdict = [t for t in sorted(tests) if not tests[t][3] and any(k in counts for k in tests[t][2])]
        if verdict:
            why = bytes_differ()
            if why:
                return say("inconclusive", why)
            how = [outcome_of(text) for test, text in failed if test == verdict[0] and kind_of(text) in counts]
            return say("fail", verdict[0], how[0] if how else "")
        if stuck:
            return say("inconclusive", "%s (test %s)" % (stuck[0][1], stuck[0][0]))
        if any_pending:
            return say("inconclusive", "the test stopped between a contract assertion start and its result; the process ended mid-assertion")
        if not attempted:
            return say("inconclusive", "no contract assertion ran; the test failed before one (did the program load?)")
        if any_failed:
            return say("inconclusive", "the assertion that did not hold is not one this arm counts")
        return say("inconclusive", "every contract assertion that ran held, so the test failed outside them")
    if stuck:
        return say("inconclusive", "%s (test %s)" % (stuck[0][1], stuck[0][0]))
    if any_failed or any_pending:
        return say("inconclusive", "a contract assertion ran and did not hold, yet the test passed")
    shown = [(kind_of(text), "%s (test %s)" % (text.split(": ", 1)[-1], test)) for test, text in held if kind_of(text) in counts]
    if not shown:
        return say("blocker", MISSING[(arm, prebuilt)])
    why = bytes_differ()
    if why:
        return say("inconclusive", why)
    say("pass", *shown[0])


# A build output and the dep-info (.d) file rustc writes beside it: lib<crate><extra> with .rlib, .rmeta,
# .so, .dylib or .a, and the executable <crate><extra>, have <crate><extra>.d. cargo keeps both in deps/ up
# to 1.99, and in build/<package>/<hash>/out/, a directory for each unit, from 1.100.
LIB_OUTPUT = re.compile(r"^lib(.+)\.(?:rlib|rmeta|so|dylib|a)$")


def unit_dir(folder):
    # Whether <folder> is a directory cargo has rustc write into, in either layout.
    if os.path.basename(folder) == "out":
        return os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(folder)))) == "build"
    return os.path.basename(folder) == "deps"


def depfile_of(name):
    folder, base = os.path.split(name)
    if not unit_dir(folder):
        return ""
    m = LIB_OUTPUT.match(base)
    if m:
        return os.path.join(folder, m.group(1) + ".d")
    return os.path.join(folder, base + ".d") if base and "." not in base else ""


def depinfo(path):
    # Every file a dep-info file lists: the prerequisites of each rule (whose target is an output of the
    # build) and the empty rule rustc writes for each of them. rustc escapes only a space.
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    files = []
    for line in text.split("\n"):
        if not line or line.startswith("#"):
            continue
        if ": " in line:
            line = line.split(": ", 1)[1]
        elif line.endswith(":"):
            line = line[:-1]
        files.extend(token.replace("\\ ", " ") for token in re.split(r"(?<!\\) +", line) if token)
    return files


def nonregistry(root, lock, meta_path, inputs):
    # The code the run compiled or linked that comes neither from the crate nor from crates.io: path and
    # git dependencies and those from another registry, from Cargo.lock; a target of the crate own
    # workspace whose source sits outside the crate (a `[lib] path`); and every file from outside the
    # crate that a unit of that workspace compiled or read, of any kind (a #[path] module, an include!,
    # include_str! or include_bytes!), from the dep-info files of those units. <inputs> are the JSON
    # outputs of the test builds and the dep-info files of the SBF builds. A unit of that workspace with no
    # dep-info file beside its outputs stops the run (exit 3): nothing says what its build read.
    root = os.path.realpath(root)
    members, manifests, paths, found, package = set(), set(), {}, [], None
    out, seen = [], set()

    def note(text):
        if text not in seen:
            seen.add(text)
            out.append(text)

    sources = os.path.realpath(os.path.join(os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo")), "registry", "src"))
    sysroot = os.path.realpath(os.environ.get("AUDITOR_SYSROOT", "/nonexistent"))

    def outside(path):
        # The path a file resolves to when it lies outside the crate, the toolchain and the sources of
        # crates.io, else "". cargo runs rustc in the workspace root for its members, so a relative
        # entry is taken from there.
        path = os.path.realpath(os.path.join(root, path))
        if under(path, root) or under(path, sysroot):
            return ""
        if under(path, sources) and CRATES_IO_SRC.match(os.path.relpath(path, sources).split(os.sep, 1)[0]):
            return ""
        return path

    with open(meta_path, encoding="utf-8") as f:
        for pkg in json.load(f).get("packages", []):
            members.add((pkg["name"], pkg["version"]))
            manifests.add(os.path.realpath(pkg["manifest_path"]))
            for target in pkg.get("targets", []):
                if target.get("src_path") and outside(target["src_path"]):
                    note("%s (path %s)" % (target.get("name", "?"), target["src_path"]))
    depfiles = [item for item in inputs if item.endswith(".d")]
    for build in inputs:
        if build.endswith(".d"):
            continue
        for msg in json_lines(build):
            if msg.get("reason") != "compiler-artifact":
                continue
            pid, manifest = msg.get("package_id", ""), msg.get("manifest_path")
            if manifest and pid.startswith("path+"):
                fragment = pid.rsplit("#", 1)[-1]
                name, at, version = fragment.rpartition("@")
                paths[(name if at else os.path.basename(os.path.dirname(manifest)), version)] = os.path.dirname(manifest)
            if not manifest or os.path.realpath(manifest) not in manifests:
                continue
            target = msg.get("target") or {}
            src = target.get("src_path")
            if src and outside(src):
                note("%s (path %s)" % (target.get("name", "?"), src))
            names = [name for name in (msg.get("filenames") or []) + [msg.get("executable") or ""] if name]
            beside = [d for d in map(depfile_of, names) if d and os.path.isfile(d)]
            if not beside:
                refuse("cargo built the %s target %s of the crate, and run.sh finds no dep-info (.d) file beside its output (%s), so it cannot tell which files that build compiled in: a cargo that keeps its build files in another place than the ones run.sh knows (up to 1.99, and 1.100), or a dep-info file removed since." % ("/".join(target.get("kind") or []) or "?", target.get("name", "?"), names[0] if names else "none named"))
            depfiles.extend(beside)
    with open(lock, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line == "[[package]]":
                package = {}
                found.append(package)
            elif package is not None:
                m = re.match(r"^(name|version|source) = \"(.*)\"$", line)
                if m:
                    package[m.group(1)] = m.group(2)
    for package in found:
        key = (package.get("name", "?"), package.get("version", "?"))
        source = package.get("source")
        if source is None and key not in members:
            note("%s %s (path%s)" % (key[0], key[1], " " + paths[key] if key in paths else ""))
        elif source is not None and source.startswith("git+"):
            note("%s %s (%s)" % (key[0], key[1], source))
        elif source is not None and source not in CRATES_IO:
            note("%s %s (%s, not crates.io)" % (key[0], key[1], source))
    # Every file of the crate that the build read is read again here, once the builds are done and before any
    # test runs: one the crate check did not read (a name not ending in .rs, which the build took in as Rust
    # code or as data, or a file that appeared during the build) and one that changed since. run.sh own
    # files (markers/) are no part of the crate.
    marks, read = os.path.join(root, "markers"), set()
    for depfile in sorted(set(depfiles)):
        for entry in depinfo(depfile):
            path = outside(entry)
            if path:
                note("%s (compiled in)" % path)
            elif under(os.path.join(root, entry), root):
                read.add(os.path.realpath(os.path.join(root, entry)))
    for path in sorted(read):
        rel, rs = os.path.relpath(path, root), path.lower().endswith(".rs")
        if under(path, marks):
            refuse("the build read %s, one of run.sh\x27s own files in the scratch copy (markers/): the crate\x27s code may not read them, and run.sh refuses it in either mode." % rel)
        found = own_code(path, feature=rs)
        if found:
            refuse("%s:%d %s; the build read that file of the crate, and run.sh refuses it in the crate\x27s own code, in either mode%s." % (rel, found[1], own_why(found), "" if rs else " (read a data file that names it at run time instead)"))
    print(flat(", ".join(out)) if out else "none: every dependency comes from a registry")


def sbfdeps(meta_path, stamp, dest, prefix, target):
    # The dep-info (.d) files an arm SBF build wrote for the units of the crate own workspace, copied to
    # <dest>/<prefix>-<n>.d for nonregistry: those in <target>/<triple>/release/deps/ (cargo up to 1.99, the
    # one in the platform-tools included) or <target>/<triple>/release/build/<package>/<hash>/out/ (cargo
    # 1.100) named after a target of a member (its crate name, alone or with - and a hash) and written since
    # <stamp> was, in whole seconds. A build cache can hold older ones of another crate of the same name.
    # cargo rebuilds the crate library in every arm, so a build that left none is refused (exit 3). A
    # build-dir set in the cargo config is read as well as the target directory: cargo metadata names it,
    # and the platform-tools cargo may not know the key.
    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)
    names = set(t.get("name", "").replace("-", "_") for p in meta.get("packages", []) for t in p.get("targets", []))
    since, n, folders = int(os.stat(stamp).st_mtime), 0, []
    for base in sorted(set((target, meta.get("build_directory") or target))):
        for triple in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            release = os.path.join(base, triple, "release")
            folders.append(os.path.join(release, "deps"))
            for top, dirs, files in os.walk(os.path.join(release, "build")):
                dirs.sort()
                if unit_dir(top):
                    folders.append(top)
                    dirs[:] = []
    for folder in folders:
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            stem, dash, tail = name[:-2].rpartition("-")
            if not name.endswith(".d") or not (name[:-2] in names or (stem in names and re.match(r"^[0-9a-f]+$", tail))):
                continue
            path = os.path.join(folder, name)
            if int(os.stat(path).st_mtime) >= since:
                n += 1
                shutil.copyfile(path, os.path.join(dest, "%s-%d.d" % (prefix, n)))
    if not n:
        refuse("no dep-info (.d) file of the crate written by this build")
    print(n)


# A dependency table of a manifest, and a TOML string, basic or literal (chr 39 quotes).
DEP_TABLE = re.compile(r"^\s*\[\s*(?:target\..+\.)?(?:dependencies|dev-dependencies|build-dependencies)\s*\]\s*(?:#.*)?$")
STR = "(?:\"(?:[^\"\\\\]|\\\\.)*\"|\x27[^\x27]*\x27)"


def requirements_blank(path):
    """The manifest, line by line, with each version requirement in a dependency table blanked: the string
    of a <name> = <string> line, and of a version key in an inline table."""
    out, deps = [], False
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f.read().split("\n"):
            if re.match(r"^\s*\[", line):
                deps = bool(DEP_TABLE.match(line))
            elif deps:
                line = re.sub(r"^(\s*" + KEY + r"\s*=\s*)" + STR, lambda m: m.group(1) + chr(34) * 2, line)
                line = re.sub(r"(\bversion\s*=\s*)" + STR, lambda m: m.group(1) + chr(34) * 2, line)
            out.append(line)
    return out


def stucopy(crate, inst):
    """The crate shared-test-utils/ against the installation copy: exit 3 with the reason when it is no
    directory, holds a file the installation copy does not (target/ and .git/ aside, as the build copy leaves
    them out), has no Cargo.toml, or has a Cargo.toml that differs beyond the version requirements of its
    dependencies; else print whether its src/lib.rs is the installation copy: same, differs or missing."""
    if os.path.islink(crate) or not os.path.isdir(crate):
        refuse("shared-test-utils/ is not a directory")
    files = []
    for top, dirs, names in os.walk(crate):
        dirs[:] = sorted(d for d in dirs if d.lower() not in ("target", ".git"))
        files.extend(os.path.relpath(os.path.join(top, n), crate) for n in sorted(names))
    extra = [f for f in files if f not in ("Cargo.toml", os.path.join("src", "lib.rs"))]
    if extra:
        refuse("shared-test-utils/ holds %s, which the installation copy does not" % extra[0])
    if "Cargo.toml" not in files:
        refuse("shared-test-utils/ has no Cargo.toml")
    mine = requirements_blank(os.path.join(crate, "Cargo.toml"))
    theirs = requirements_blank(os.path.join(inst, "Cargo.toml"))
    if mine != theirs:
        n = next(i for i in range(max(len(mine), len(theirs)) + 1)
                 if i >= len(mine) or i >= len(theirs) or mine[i] != theirs[i])
        refuse("shared-test-utils/Cargo.toml differs from the installation copy beyond the version requirements of its dependencies, from line %d" % (n + 1))
    lib = os.path.join(crate, "src", "lib.rs")
    if not os.path.isfile(lib):
        print("missing")
        return
    with open(lib, "rb") as a, open(os.path.join(inst, "src", "lib.rs"), "rb") as b:
        print("same" if a.read() == b.read() else "differs")


command, args = sys.argv[1], sys.argv[2:]
if command == "hash":
    print(zhash(args[0]))
elif command == "digest":
    print(digest(args[0]))
elif command == "crate":
    crate(*args)
elif command == "samecrate":
    samecrate(*args)
elif command == "targetdir":
    with open(args[0], encoding="utf-8") as f:
        print(json.load(f).get("target_directory") or "")
elif command == "checkbuild":
    checkbuild(*args)
elif command == "settle":
    settle(*args)
elif command == "nonregistry":
    nonregistry(args[0], args[1], args[2], args[3:])
elif command == "sbfdeps":
    sbfdeps(*args)
elif command == "stucopy":
    stucopy(*args)
else:
    sys.exit(2)
'
harness() { (cd / && exec python3 -I -c "${HARNESS_PY}" "$@"); }

# ── Where to build (see WHERE IT BUILDS above) ──────────────────────────────────
# No here-documents or here-strings below: bash 3.2 may put their temp files in the
# working directory (it does under a sandbox that denies /tmp), where a listing of
# the crate would pick them up.

# A version manager's files and directories (see WHERE IT BUILDS above), as find tests
# them: a shim of asdf, mise, pyenv or proto picks the program it runs from them.
VERSION_FILES=(-iname .tool-versions -o -iname .python-version -o -iname mise.toml -o -iname .mise.toml
  -o -iname 'mise.*.toml' -o -iname '.mise.*.toml' -o -iname '.miserc*' -o -iname mise -o -iname .mise
  -o -iname .config -o -iname '.prototools*')

# The first symbolic link, .cargo/, rust-toolchain* or version manager's file inside
# the crate, in any letter case, or name that is not printable ASCII (a filesystem that
# folds case reads such a name as another); prints nothing when there is none, and each
# byte outside printable ASCII as ?, a newline in a name too. copy_crate takes none of
# them, so a crate holding one is refused rather than built in a shape it was not
# written in. crate_extra <scratch copy> reads the scratch copy instead, run.sh's own
# files there (markers/) aside.
crate_extra() {
  local found dir="${HERE}"
  local -a own=()
  if [[ $# -gt 0 ]]; then dir="$1"; own=(-path ./markers -prune -o); fi
  found="$(cd "${dir}" && LC_ALL=C find . \( -iname target -type d \) -prune -o ${own[@]+"${own[@]}"} \( -type l -o -iname .cargo -o -iname 'rust-toolchain*' -o "${VERSION_FILES[@]}" -o -name '*[! -~]*' \) -print0 \
    | LC_ALL=C tr -c '\000 -~' '?' | LC_ALL=C tr '\000' '\n')"
  if [[ -n "${found}" ]]; then echo "${found%%$'\n'*}"; fi
  return 0
}

# The first cargo/rustup config file at or above <dir> (the user's own CARGO_HOME
# config excepted), so a scratch directory never inherits one.
inherited_config() {
  local d="$1" f home_cargo="${CARGO_HOME:-${HOME:-/nonexistent}/.cargo}"
  while :; do
    for f in "${d}/.cargo/config" "${d}/.cargo/config.toml" "${d}/rust-toolchain" "${d}/rust-toolchain.toml"; do
      [[ -e "${f}" ]] || continue
      [[ "${f}" == "${home_cargo}/config" || "${f}" == "${home_cargo}/config.toml" ]] && continue
      echo "${f}"; return 0
    done
    [[ "${d}" == "/" ]] && return 0
    d="$(dirname "${d}")"
  done
}

# copy_crate <dest> : the crate's files, never target/, .cargo/, rust-toolchain* or a
# version manager's file, in any letter case (cargo would take build outputs in a TARGET/
# copy for its own). The copies are stamped with the time of the copy, never the
# originals': with a shared CARGO_TARGET_DIR, cargo would otherwise count a build of
# another crate of the same name, made after these files were last changed, as this
# crate's own.
copy_crate() {
  local list rel IFS=$'\n'
  list="$(cd "${HERE}" && find . \( \( -iname target -type d \) -o -iname .cargo -o -iname 'rust-toolchain*' -o -iname .git -o "${VERSION_FILES[@]}" \) -prune -o -type f -print)" || return 1
  set -f
  for rel in ${list}; do
    if ! { mkdir -p "$1/$(dirname "${rel}")" && cp "${HERE}/${rel}" "$1/${rel}"; }; then
      set +f; return 1
    fi
  done
  set +f
  return 0
}

# The build lock. When the target directory is shared between runs (a build cache),
# two crates of the same name resolve to the same cached artifact path, so this run
# holds a lock inside that directory from just before its first build until its last
# test binary exits, and re-stamps the scratch copy under the lock so cargo rebuilds
# this crate's own code rather than reuse another run's. With a private target
# directory the lock is uncontended. The fresh check in `harness checkbuild` is a
# second guard. (With no shared cache this is one empty directory made and removed.)
# The lock names its holder's pid. A lock whose holder is gone is broken by one run at
# a time (the .break directory beside it), and only while it still names that holder;
# a run drops the lock only while it still names this run.
restamp() {  # give the scratch copy's own files the current time, under the lock
  find "${BUILD_DIR}" \( \( -iname target -type d \) -o -path "${RUN_DIR}" \) -prune -o -type f -exec touch {} + 2>/dev/null || true
  return 0
}
lock_holder() {  # the pid the lock names, or nothing
  local pid
  pid="$(cat "${LOCK}/pid" 2>/dev/null || true)"
  if [[ "${pid}" =~ ^[0-9]+$ ]]; then echo "${pid}"; fi
  return 0
}
acquire_lock() {  # take the build lock, then re-stamp; 0 on success, non-zero to block
  local waited=0 holder broken
  mkdir -p "${EFFECTIVE_TARGET}" 2>/dev/null || return 1
  while ! mkdir "${LOCK}" 2>/dev/null; do
    holder="$(lock_holder)"
    if [[ -n "${holder}" ]] && ! kill -0 "${holder}" 2>/dev/null && mkdir "${LOCK}.break" 2>/dev/null; then
      broken=0
      if [[ "$(lock_holder)" == "${holder}" ]]; then rm -rf "${LOCK}" 2>/dev/null || broken=1; fi
      rmdir "${LOCK}.break" 2>/dev/null || true
      [[ "${broken}" -eq 0 ]] || return 1
      continue
    fi
    waited=$((waited + 1))
    if [[ "${waited}" -gt "${LOCK_WAIT}" ]]; then return 2; fi
    sleep 1
  done
  # The pid is written aside and renamed in, so no run reads a partial one.
  if ! { echo "$$" > "${LOCK}/pid.$$" && mv -f "${LOCK}/pid.$$" "${LOCK}/pid"; } 2>/dev/null; then
    rm -rf "${LOCK}" 2>/dev/null || true
    return 1
  fi
  LOCK_HELD=1
  restamp
  return 0
}
release_lock() {
  if [[ "${LOCK_HELD}" == 1 ]]; then
    if [[ "$(lock_holder)" == "$$" ]]; then rm -rf "${LOCK}" 2>/dev/null || true; fi
    LOCK_HELD=0
  fi
  return 0
}

extra="$(crate_extra)"
if [[ -n "${extra}" ]]; then
  echo "[PoC-ATTEMPTED] blocker: ${extra#./} inside the crate is a symbolic link, a .cargo/ directory, a rust-toolchain* file or a version manager's file (.tool-versions, .python-version, mise's config), or has a name that is not printable ASCII (shown with ? for each other byte), which a filesystem that folds case can read as one of those. run.sh builds a copy of the crate outside the target tree and never copies these; remove it or rename it (for a link, copy in the file itself)." >&2
  exit 3
fi
# The harness copy: the installation's run.sh checks the crate's shared-test-utils/ against its own
# before anything is copied, and builds with its own src/lib.rs whatever the crate holds (WHERE IT BUILDS
# above). Like every harness call, it runs python3 from /.
STU=""
if [[ "${HERE}" != "${SELF}" ]]; then
  rc=0
  STU="$(harness stucopy "${HERE}/shared-test-utils" "${SELF}/shared-test-utils")" || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    [[ "${rc}" -eq 3 && -n "${STU}" ]] || STU="shared-test-utils/ cannot be read"
    echo "[PoC-ATTEMPTED] blocker: the crate's ${STU}; put back the installation's templates/poc/shared-test-utils/ (or --init a new crate) — nothing was copied or built." >&2
    exit 3
  fi
fi
if ! BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/auditor-poc.XXXXXX")"; then
  echo "[PoC-ATTEMPTED] blocker: cannot create a scratch build directory under ${TMPDIR:-/tmp}." >&2
  exit 3
fi
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd -P)"
if [[ "${CLEAN}" == 1 ]]; then
  case "${BUILD_DIR}/" in
    "${WT%/}/"*) echo "[PoC-ATTEMPTED] blocker: the scratch build directory ${BUILD_DIR} lies inside the working directory; point TMPDIR outside it." >&2
                 exit 3 ;;
  esac
fi
inherited="$(inherited_config "${BUILD_DIR}")"
if [[ -n "${inherited}" ]]; then
  echo "[PoC-ATTEMPTED] blocker: the scratch build directory ${BUILD_DIR} would inherit ${inherited}; point TMPDIR outside any repository." >&2
  exit 3
fi
if ! copy_crate "${BUILD_DIR}"; then
  echo "[PoC-ATTEMPTED] blocker: could not copy the crate into ${BUILD_DIR}." >&2
  exit 3
fi
if [[ -n "${STU}" ]]; then
  if ! { mkdir -p "${BUILD_DIR}/shared-test-utils/src" && cp "${SELF}/shared-test-utils/src/lib.rs" "${BUILD_DIR}/shared-test-utils/src/lib.rs"; }; then
    echo "[PoC-ATTEMPTED] blocker: could not put the installation's shared-test-utils/src/lib.rs into ${BUILD_DIR}." >&2
    exit 3
  fi
  case "${STU}" in
    same) echo ">> harness: the crate's shared-test-utils/ is the installation's (its dependency version requirements aside)" ;;
    differs) echo ">> harness: the crate's shared-test-utils/src/lib.rs differs from the installation's; this build used the installation's, so record the difference" ;;
    *) echo ">> harness: the crate has no shared-test-utils/src/lib.rs; this build used the installation's" ;;
  esac
fi
# run.sh's own files: cargo's metadata and JSON output, and one marker directory per arm.
RUN_DIR="${BUILD_DIR}/markers"
if ! { rm -rf "${RUN_DIR}" && mkdir -p "${RUN_DIR}"; }; then
  echo "[PoC-ATTEMPTED] blocker: cannot prepare ${RUN_DIR}." >&2
  exit 3
fi
# The installation's copy: a throwaway HOME and TMPDIR in run.sh's own files, and the
# cleaned environment every child gets (scripts/lib/isolation.sh).
if [[ "${CLEAN}" == 1 ]]; then
  if ! iso_env "${RUN_DIR}"; then
    echo "[PoC-ATTEMPTED] blocker: cannot prepare the cleaned environment (a throwaway HOME and TMPDIR) in ${RUN_DIR}." >&2
    exit 3
  fi
  if [[ -n "${CACHE_DIR}" ]]; then ISO_ENV+=("CARGO_TARGET_DIR=${CACHE_DIR}"); fi
  echo ">> environment: env -i; HOME ${ISO_HOME} (throwaway, with a fresh Solana keypair); TMPDIR ${ISO_TMP}"
fi
# Pin the toolchain instead of letting rustup look for a rust-toolchain file.
if [[ -z "${RUSTUP_TOOLCHAIN:-}" ]] && command -v rustup >/dev/null 2>&1; then
  default_tc="$(cd "${BUILD_DIR}" && child rustup default 2>/dev/null || true)"
  case "${default_tc}" in
    *"(default)"*) export RUSTUP_TOOLCHAIN="${default_tc%% *}" ;;
    *) echo "[PoC-ATTEMPTED] blocker: no Rust toolchain to pin — set RUSTUP_TOOLCHAIN or a rustup default." >&2
       exit 3 ;;
  esac
fi
# mollusk reads BPF_OUT_DIR before SBF_OUT_DIR; only the arm placed below may load.
unset BPF_OUT_DIR
export SBF_OUT_DIR="${BUILD_DIR}/target/deploy"
if [[ "${CLEAN}" == 1 ]]; then
  ISO_ENV+=("SBF_OUT_DIR=${SBF_OUT_DIR}")
  if [[ -n "${RUSTUP_TOOLCHAIN:-}" ]]; then ISO_ENV+=("RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}"); fi
fi
if ! { cd "${BUILD_DIR}" && mkdir -p "${SBF_OUT_DIR}"; }; then
  echo "[PoC-ATTEMPTED] blocker: cannot prepare ${SBF_OUT_DIR}." >&2
  exit 3
fi
# The set of artifacts this run compiles fresh (the fresh check in `harness
# checkbuild` reads it across arms).
: > "${RUN_DIR}/built" || true
echo ">> build dir: ${BUILD_DIR} (scratch copy outside the target tree; AUDITOR_EXEC_MODE=${AUDITOR_EXEC_MODE}; toolchain ${RUSTUP_TOOLCHAIN:-unpinned: no rustup}; $([[ "${KEEP_POC_BUILD:-0}" == 1 ]] && echo kept || echo removed on exit))"

# What the crate builds, from its manifests: nothing compiles in these steps.
if ! child cargo metadata --no-deps --format-version 1 --manifest-path "${BUILD_DIR}/Cargo.toml" > "${RUN_DIR}/metadata.json"; then
  echo "[PoC-ATTEMPTED] blocker: cargo could not read the crate's manifests — see the cargo output above." >&2
  exit 3
fi
rc=0
crate_rule=""
if [[ "${SUPPLY_CHAIN}" == 1 ]]; then crate_rule=supply-chain; fi
CRATE="$(harness crate "${RUN_DIR}/metadata.json" "${BUILD_DIR}" "${crate_rule}")" || rc=$?
if [[ "${rc}" -ne 0 ]]; then
  if [[ "${rc}" -ne 3 ]]; then CRATE="could not read cargo metadata for the crate."; fi
  echo "[PoC-ATTEMPTED] blocker: ${CRATE}" >&2
  exit 3
fi
if [[ -e "${BUILD_DIR}/tests/fixtures/${CRATE}.so" ]]; then
  echo "[PoC-ATTEMPTED] blocker: tests/fixtures/${CRATE}.so would load in place of the arm run.sh puts in SBF_OUT_DIR (mollusk looks in tests/fixtures first); remove it." >&2
  exit 3
fi
# The directory cargo builds into, as cargo metadata reports it — CARGO_TARGET_DIR,
# CARGO_BUILD_TARGET_DIR or a target-dir in cargo's own config (a shared cache), else
# this run's own — and the build lock inside it.
EFFECTIVE_TARGET="$(harness targetdir "${RUN_DIR}/metadata.json")" || EFFECTIVE_TARGET=""
if [[ "${EFFECTIVE_TARGET}" != /* ]]; then
  echo "[PoC-ATTEMPTED] blocker: cargo metadata names no target directory for the crate, so run.sh cannot place its build lock." >&2
  exit 3
fi
LOCK="${EFFECTIVE_TARGET}/.auditor-poc-build.lock"
echo ">> target dir: ${EFFECTIVE_TARGET} (the build lock goes here)"

# Dependency pins (see DEPENDENCY PINS above).
if [[ ! -f "${HERE}/Cargo.lock" ]]; then
  echo ">> no Cargo.lock in the crate: cargo resolves every dependency to its newest compatible release now; the resolved lock is kept with the crate"
fi
set -f
for spec in ${UPDATE_PINS:-}; do
  echo ">> moving the ${spec} pin: cargo update -p ${spec}, in the scratch copy"
  if ! child_net cargo update --manifest-path "${BUILD_DIR}/Cargo.toml" --package "${spec}"; then
    echo "[PoC-ATTEMPTED] blocker: cargo update -p ${spec} failed — see the cargo output above." >&2
    exit 3
  fi
done
set +f
# The downloads, before anything compiles (see ARGUMENTS above). In the installation's
# copy cargo fetch, which runs no build script, gets the proxy variables; every build and
# test after it runs offline without them.
if [[ "${CLEAN}" == 1 ]] && ! child_net cargo fetch --manifest-path "${BUILD_DIR}/Cargo.toml"; then
  echo "[PoC-ATTEMPTED] blocker: cargo fetch could not download the crate's dependencies — see the cargo output above." >&2
  exit 3
fi
# For supply_chain_or_ci the resolved Cargo.lock is read again before anything compiles:
# a dependency on a path outside the crate, on git or from another registry than
# crates.io, wherever cargo resolved it from, stops the run here (PREBUILT BYTES above).
if [[ "${SUPPLY_CHAIN}" == 1 ]]; then
  NONREG="$(harness nonregistry "${BUILD_DIR}" "${BUILD_DIR}/Cargo.lock" "${RUN_DIR}/metadata.json" 2>/dev/null)" ||
    NONREG="unknown — ${BUILD_DIR}/Cargo.lock could not be read"
  if [[ "${NONREG}" != "none: every dependency comes from a registry" ]]; then
    echo "[PoC-ATTEMPTED] blocker: the resolved Cargo.lock names code from outside the crate (${NONREG}), and the PoC of an incident whose root_cause_class is supply_chain_or_ci builds none of the target crates (OUTPUT-RULES.md Rule 11a); nothing was built." >&2
    exit 3
  fi
fi
# cargo build-sbf in the installation's copy: its platform tools are installed once, with
# the real HOME (where they live) and the proxy variables, building nothing; each arm then
# builds offline in the throwaway HOME, whose .cache/solana links to the real one, where
# cargo build-sbf finds them. A cargo build-sbf without these options builds as before.
SBF_SPLIT=0
if [[ "${CLEAN}" == 1 && "${PREBUILT}" -eq 0 ]]; then
  sbf_help="$(child cargo build-sbf --help 2>/dev/null || true)"
  if [[ "${sbf_help}" == *--install-only* && "${sbf_help}" == *--skip-tools-install* && "${sbf_help}" == *--offline* ]]; then
    echo ">> installing the platform tools ${TOOLS_VERSION}: cargo build-sbf --install-only, with the real HOME"
    if ! child_sbf cargo build-sbf --install-only --tools-version "${TOOLS_VERSION}"; then
      echo "[PoC-ATTEMPTED] blocker: cargo build-sbf --install-only could not install the platform tools ${TOOLS_VERSION} — see the cargo output above." >&2
      exit 3
    fi
    if ! { mkdir "${ISO_HOME}/.cache" && ln -s "${ISO_REAL_HOME}/.cache/solana" "${ISO_HOME}/.cache/solana"; }; then
      echo "[PoC-ATTEMPTED] blocker: cannot link the platform tools into the throwaway HOME ${ISO_HOME}." >&2
      exit 3
    fi
    SBF_SPLIT=1
  else
    echo ">> this cargo build-sbf has no --install-only, --skip-tools-install or --offline: each arm builds with the real HOME and the proxy variables"
  fi
fi

# The dynamic library path `cargo test` gives a test binary: its deps directory, the
# directory above, the toolchain's target libdir, then what the caller had.
# In the cleaned environment there is nothing the caller had: cargo's own default.
case "$(uname -s 2>/dev/null || true)" in
  Darwin) LIBPATH_VAR=DYLD_FALLBACK_LIBRARY_PATH; LIBPATH_REST="${DYLD_FALLBACK_LIBRARY_PATH:-${HOME:-/nonexistent}/lib:/usr/local/lib:/usr/lib}"
          if [[ "${CLEAN}" == 1 ]]; then LIBPATH_REST="${ISO_HOME}/lib:/usr/local/lib:/usr/lib"; fi ;;
  *) LIBPATH_VAR=LD_LIBRARY_PATH; LIBPATH_REST="${LD_LIBRARY_PATH:-}"
     if [[ "${CLEAN}" == 1 ]]; then LIBPATH_REST=""; fi ;;
esac
SYSROOT_LIB="$(child "${RUSTC:-rustc}" --print target-libdir 2>/dev/null || true)"
# The toolchain's own source, so `harness nonregistry` does not read the standard
# library as out-of-tree code.
export AUDITOR_SYSROOT="$(child "${RUSTC:-rustc}" --print sysroot 2>/dev/null || echo /nonexistent)"

# keep_so <arm>: the arm's bytes, its prebuilt file or its SBF build, kept aside as ${RUN_DIR}/<arm>.so
# before any test runs; KEPT_HASH names them (zero-trimmed sha256).
keep_so() {
  local arm="$1" so="${SBF_OUT_DIR}/${CRATE}.so" kept="${RUN_DIR}/$1.so"
  # Drop the other arm's bytes first, so a build that writes nothing cannot leave them.
  rm -f "${so}" "${kept}" 2>/dev/null || true
  if [[ "${PREBUILT}" -eq 1 ]]; then
    local src; [[ "${arm}" == "vulnerable" ]] && src="${VULNERABLE_SO}" || src="${FIXED_SO}"
    if ! cp -f "${src}" "${kept}"; then
      echo "[PoC-ATTEMPTED] blocker: could not copy the ${arm} .so from ${src}." >&2
      exit 3
    fi
    echo ">> ${arm} arm: prebuilt ${src}"
  else
    echo ">> building '${arm}' arm to SBF (${CRATE}.so)"
    if ! : > "${RUN_DIR}/sbf-${arm}.stamp"; then
      echo "[PoC-ATTEMPTED] blocker: cannot prepare ${RUN_DIR}/sbf-${arm}.stamp." >&2
      exit 3
    fi
    local -a build=(child_sbf cargo build-sbf)
    if [[ "${SBF_SPLIT}" == 1 ]]; then build=(child CARGO_NET_OFFLINE=true cargo build-sbf --skip-tools-install --offline); fi
    if ! "${build[@]}" \
      --tools-version "${TOOLS_VERSION}" \
      --manifest-path "${BUILD_DIR}/Cargo.toml" \
      --no-default-features --features "${arm}" \
      --sbf-out-dir "${SBF_OUT_DIR}"; then
      echo "[PoC-ATTEMPTED] blocker: SBF build failed for the ${arm} arm — see the cargo output above." >&2
      exit 3
    fi
    # The SBF build's dep-info, for harness nonregistry: a module the test build leaves
    # out (#[cfg(target_os = "solana")]), or a member the crate's library depends on for
    # that target alone, is compiled here only. harness sbfdeps copies what this build
    # wrote for the crate's own units, while the lock still keeps other runs out.
    if ! harness sbfdeps "${RUN_DIR}/metadata.json" "${RUN_DIR}/sbf-${arm}.stamp" "${RUN_DIR}" "sbf-${arm}" "${EFFECTIVE_TARGET}" >/dev/null 2>&1; then
      echo "[PoC-ATTEMPTED] blocker: could not read the dep-info the ${arm} arm's SBF build wrote under ${EFFECTIVE_TARGET}." >&2
      exit 3
    fi
    if ! mv -f "${so}" "${kept}"; then
      echo "[PoC-ATTEMPTED] blocker: the ${arm} arm's SBF build left no ${so} to keep for its test." >&2
      exit 3
    fi
  fi
  KEPT_HASH="$(harness hash "${kept}")" || KEPT_HASH=""
  if [[ ! "${KEPT_HASH}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[PoC-ATTEMPTED] blocker: could not hash the ${arm} .so ${kept}." >&2
    exit 3
  fi
}

# place_arm <arm> <hash>: put the arm's kept bytes in SBF_OUT_DIR as <crate>.so, right before its test,
# and only while they still have the hash keep_so took; PLACED_HASH names them.
place_arm() {
  local arm="$1" so="${SBF_OUT_DIR}/${CRATE}.so"
  rm -f "${so}" 2>/dev/null || true
  if ! cp -f "${RUN_DIR}/${arm}.so" "${so}"; then
    echo "[PoC-ATTEMPTED] blocker: could not place the ${arm} .so from ${RUN_DIR}/${arm}.so." >&2
    exit 3
  fi
  PLACED_HASH="$(harness hash "${so}")" || PLACED_HASH=""
  if [[ ! "${PLACED_HASH}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[PoC-ATTEMPTED] blocker: could not hash the placed ${arm} .so ${so}." >&2
    exit 3
  fi
  if [[ "${PLACED_HASH}" != "$2" ]]; then
    echo "[PoC-ATTEMPTED] blocker: the ${arm} arm's .so changed between its build and its test (zero-trimmed sha256 $2, then ${PLACED_HASH}): run.sh runs an arm only on the bytes it built or was given for it, so this run decides nothing." >&2
    exit 3
  fi
  echo "   ${arm} .so: ${so}"
  echo "   ${arm} sha256 (zero-trimmed): ${PLACED_HASH}"
}

build_tests() {  # build_tests <arm> <test>: the arm's test binary, EXE, and its sha256, EXE_DIGEST; one that does not compile is a blocker, not a verdict
  local json="${RUN_DIR}/build-$1.json" rc=0
  local -a cmd=(child_net cargo test)
  if [[ "${CLEAN}" == 1 ]]; then cmd=(child cargo test --offline); fi
  if ! "${cmd[@]}" --manifest-path "${BUILD_DIR}/Cargo.toml" \
        --no-default-features --features "$1" --test "$2" --no-run \
        --message-format=json-render-diagnostics > "${json}"; then
    echo "[PoC-ATTEMPTED] blocker: tests/$2.rs failed to build for the $1 arm — see the cargo output above." >&2
    exit 3
  fi
  # checkbuild prints the arm's own test binary, or refuses (exit 3): a target of the
  # crate that the first cargo metadata does not list (the crate changed during the
  # builds), a crate unit reported fresh that this run never built (a shared cache
  # handed it over), a shared_test_utils compiled from outside the copied harness or
  # none at all, or no single test.
  EXE="$(harness checkbuild "${BUILD_DIR}" "${json}" "${RUN_DIR}/built" "$2" "${RUN_DIR}/metadata.json")" || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    if [[ "${rc}" -eq 3 ]]; then echo "[PoC-ATTEMPTED] blocker: ${EXE}" >&2
    else echo "[PoC-ATTEMPTED] blocker: could not read the $1 build output for tests/$2.rs." >&2; fi
    exit 3
  fi
  if [[ ! -x "${EXE}" ]]; then
    echo "[PoC-ATTEMPTED] blocker: the test binary cargo named for tests/$2.rs is not executable (${EXE})." >&2
    exit 3
  fi
  EXE_DIGEST="$(harness digest "${EXE}")" || EXE_DIGEST=""
  if [[ ! "${EXE_DIGEST}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[PoC-ATTEMPTED] blocker: could not hash the test binary cargo named for tests/$2.rs (${EXE})." >&2
    exit 3
  fi
}

# run_tests <arm> <test binary> <its sha256 after its build>: the arm's test binary, run as `cargo test`
# runs it, with an empty marker directory of its own, and only while it is still the binary the build made.
run_tests() {
  local dir="${RUN_DIR}/$1" deps now
  now="$(harness digest "$2")" || now=""
  if [[ "${now}" != "$3" ]]; then
    echo "[PoC-ATTEMPTED] blocker: the $1 arm's test binary $2 changed between its build and its run (sha256 $3, then ${now:-unreadable}): run.sh runs only the test binary the arm's build made, so this run decides nothing." >&2
    exit 3
  fi
  if ! { rm -rf "${dir}" && mkdir -p "${dir}"; }; then
    echo "[PoC-ATTEMPTED] blocker: cannot prepare the marker directory ${dir}." >&2
    exit 3
  fi
  deps="$(dirname "$2")"
  child "AUDITOR_POC_MARKERS=${dir}" "CARGO_MANIFEST_DIR=${BUILD_DIR}" \
    "${LIBPATH_VAR}=${deps}:$(dirname "${deps}")${SYSROOT_LIB:+:${SYSROOT_LIB}}${LIBPATH_REST:+:${LIBPATH_REST}}" \
    "$2" --nocapture
}

inconclusive() {  # inconclusive <arm> <reason>: the arm decided nothing — a blocker, never a verdict
  local what="whether the fix holds"
  [[ "$1" == vulnerable ]] && what="whether the exploit reproduces"
  echo "[PoC-ATTEMPTED] blocker: the $1 arm is inconclusive: $2. This run does not show ${what}; repair the PoC's harness setup, never its assertions or the target, and re-run." >&2
  exit 3
}

# settle <arm> <status>: the verdict on an arm from its test's exit status and the
# markers each test left. Returns 0 when the arm held (HELD_KIND and HELD_LINE say
# how) and 1 for a verdict against it — an assertion of the arm ran and did not hold,
# on the placed bytes, and FAILED_HOW names what the program did; exits 3 for
# everything else.
settle() {
  local out verdict rc=0 tab=$'\t'
  out="$(harness settle "${RUN_DIR}/$1" "$1" "$2" "${PREBUILT}" "${SBF_OUT_DIR}/${CRATE}.so" "${PLACED_HASH}")" || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    echo "[PoC-ATTEMPTED] blocker: could not read the $1 arm's markers." >&2
    exit 3
  fi
  verdict="${out%%"${tab}"*}"; out="${out#*"${tab}"}"
  case "${verdict}" in
    pass) HELD_KIND="${out%%"${tab}"*}"; HELD_LINE="${out#*"${tab}"}"; return 0 ;;
    fail) FAILED_HOW="${out#*"${tab}"}"; echo "   failed: test ${out%%"${tab}"*}"; return 1 ;;
    inconclusive) inconclusive "$1" "${out}" ;;
    *) echo "[PoC-ATTEMPTED] blocker: ${out}" >&2; exit 3 ;;
  esac
}

NONREG=""
capture_nonreg() {  # the non-registry code, read once every build is done and before any test runs (a test can rewrite the lock)
  local d rc=0
  local -a inputs=("${RUN_DIR}"/build-*.json)
  for d in "${RUN_DIR}"/sbf-*.d; do
    if [[ -f "${d}" ]]; then inputs+=("${d}"); fi
  done
  NONREG="$(harness nonregistry "${BUILD_DIR}" "${BUILD_DIR}/Cargo.lock" "${RUN_DIR}/metadata.json" "${inputs[@]}" 2>/dev/null)" || rc=$?
  # A file of the crate the build read that holds what the crate check refuses: a blocker in either mode.
  if [[ "${rc}" -eq 3 && -n "${NONREG}" ]]; then
    echo "[PoC-ATTEMPTED] blocker: ${NONREG}" >&2
    exit 3
  fi
  if [[ "${rc}" -ne 0 ]]; then NONREG="unknown — ${BUILD_DIR}/Cargo.lock could not be read"; fi
  if [[ "${SUPPLY_CHAIN}" == 1 && "${NONREG}" != "none: every dependency comes from a registry" ]]; then
    echo "[PoC-ATTEMPTED] blocker: the build compiled code from outside the crate (${NONREG}), and the PoC of an incident whose root_cause_class is supply_chain_or_ci builds none of the target crates (OUTPUT-RULES.md Rule 11a); its test does not run." >&2
    exit 3
  fi
}
nonregistry() {  # the dependencies from outside the crate and crates.io, and the out-of-tree files the build pulled in
  echo "   non-registry code: ${NONREG:-unknown — no build was read}"
}

# recheck: the vulnerable arm's builds ran its dependencies' build scripts and proc macros in the scratch
# copy, so right before the fixed arm builds, every check of WHERE IT BUILDS above runs there again (the
# harness copy against the installation's, for its copy), cargo metadata is read again and must list what
# it listed first (packages, targets, features, dependencies: sbfdeps and nonregistry read the builds from
# that first listing), and for supply_chain_or_ci the lock check: the fixed arm builds only the crate
# run.sh checked.
recheck() {
  local what="" extra stu said lock rc=0
  extra="$(crate_extra "${BUILD_DIR}")"
  [[ -z "${extra}" ]] || what="it now holds ${extra#./}, a symbolic link, a .cargo/ directory, a rust-toolchain* file, a version manager's file or a name that is not printable ASCII"
  if [[ -z "${what}" ]]; then
    extra="$(inherited_config "${BUILD_DIR}")"
    [[ -z "${extra}" ]] || what="it would now inherit ${extra}"
  fi
  if [[ -z "${what}" && -e "${BUILD_DIR}/tests/fixtures/${CRATE}.so" ]]; then
    what="it now holds tests/fixtures/${CRATE}.so, which mollusk would load in place of the arm"
  fi
  if [[ -z "${what}" && -n "${STU}" ]]; then
    stu="$(harness stucopy "${BUILD_DIR}/shared-test-utils" "${SELF}/shared-test-utils")" || true
    case "${stu}" in
      same) ;;
      differs) what="its shared-test-utils/src/lib.rs is no longer the installation's" ;;
      missing) what="its shared-test-utils/src/lib.rs is gone" ;;
      *) what="its ${stu:-shared-test-utils/ cannot be read}" ;;
    esac
  fi
  if [[ -z "${what}" ]] && ! child cargo metadata --no-deps --format-version 1 --manifest-path "${BUILD_DIR}/Cargo.toml" > "${RUN_DIR}/metadata-fixed.json"; then
    what="cargo could not read its manifests again (see the cargo output above)"
  fi
  if [[ -z "${what}" ]]; then
    said="$(harness samecrate "${RUN_DIR}/metadata.json" "${RUN_DIR}/metadata-fixed.json")" || rc=$?
    if [[ "${rc}" -eq 3 ]]; then what="${said}"; elif [[ "${rc}" -ne 0 ]]; then what="run.sh could not compare cargo metadata for it with the first reading"; fi
  fi
  if [[ -z "${what}" ]]; then
    said="$(harness crate "${RUN_DIR}/metadata-fixed.json" "${BUILD_DIR}" "${crate_rule}")" || rc=$?
    if [[ "${rc}" -eq 3 ]]; then what="${said}"; elif [[ "${rc}" -ne 0 ]]; then what="run.sh could not read cargo metadata for it again"; fi
  fi
  if [[ -z "${what}" && "${SUPPLY_CHAIN}" == 1 ]]; then
    lock="$(harness nonregistry "${BUILD_DIR}" "${BUILD_DIR}/Cargo.lock" "${RUN_DIR}/metadata-fixed.json" 2>/dev/null)" ||
      lock="unknown — ${BUILD_DIR}/Cargo.lock could not be read"
    [[ "${lock}" == "none: every dependency comes from a registry" ]] || what="the resolved Cargo.lock now names code from outside the crate (${lock})"
  fi
  if [[ -n "${what}" ]]; then
    echo "[PoC-ATTEMPTED] blocker: the crate changed in the scratch copy while the vulnerable arm built (its dependencies' build scripts and proc macros run there), and run.sh builds the fixed arm only from the crate it checked: ${what} — nothing of the fixed arm was built." >&2
    exit 3
  fi
}

HELD_KIND=""
HELD_LINE=""
FAILED_HOW=""

# Every build comes first: each arm's bytes (its SBF build, or its prebuilt file) kept aside with their
# hash, and each arm's test binary with its own, the fixed arm's once the checks of the crate pass again on
# the scratch copy and cargo metadata lists what it listed first (recheck), each test build compiling only
# targets of the crate that first listing names (checkbuild); then the check of what the builds compiled;
# and only then the tests. A test
# runs the PoC's code with the scratch copy as CARGO_MANIFEST_DIR, so nothing it writes there is ever
# compiled, and an arm's bytes or test binary that changed after the build stop the run (exit 3). The lock
# spans every build and test.
ARMS="vulnerable"
if [[ "${PREBUILT}" -eq 0 || -n "${FIXED_SO}" ]]; then ARMS="vulnerable fixed"; fi
acquire_lock || { echo "[PoC-ATTEMPTED] blocker: could not take the build lock in ${EFFECTIVE_TARGET} (another PoC run may hold it, or the directory is not writable)." >&2; exit 3; }
keep_so vulnerable
KEPT_VULNERABLE="${KEPT_HASH}"
build_tests vulnerable exploit
EXE_VULNERABLE="${EXE}"; DIGEST_VULNERABLE="${EXE_DIGEST}"
if [[ "${ARMS}" == "vulnerable fixed" ]]; then
  recheck
  keep_so fixed
  KEPT_FIXED="${KEPT_HASH}"
  build_tests fixed fixed_blocked
  EXE_FIXED="${EXE}"; DIGEST_FIXED="${EXE_DIGEST}"
fi
capture_nonreg

# 1. vulnerable arm — the exploit must land.
place_arm vulnerable "${KEPT_VULNERABLE}"
VULNERABLE_HASH="${PLACED_HASH}"
echo ">> running exploit against 'vulnerable' (expect: SUCCEEDS)"
status=0
run_tests vulnerable "${EXE_VULNERABLE}" "${DIGEST_VULNERABLE}" || status=$?
if [[ "${ARMS}" == vulnerable ]]; then release_lock; fi
if ! settle vulnerable "${status}"; then
  nonregistry
  echo "FAIL: exploit did not reproduce on the vulnerable arm — PoC is not valid." >&2
  VERDICT=1; exit 1
fi
if [[ "${PREBUILT}" -eq 1 ]]; then
  echo "   effect: ${HELD_LINE}"
  if [[ -z "${FIXED_SO}" ]]; then
    nonregistry
    echo "OK: reproduced on prebuilt bytes — vulnerable sha256=${VULNERABLE_HASH} → [PoC-REPRODUCED]"
    VERDICT=0; exit 0
  fi
fi

# 2. fixed arm — the same attack must be turned away.
place_arm fixed "${KEPT_FIXED}"
echo ">> running same attack against 'fixed' (expect: REJECTED)"
status=0
run_tests fixed "${EXE_FIXED}" "${DIGEST_FIXED}" || status=$?
release_lock
if ! settle fixed "${status}"; then
  nonregistry
  case "${FAILED_HOW}" in
    accepted) echo "FAIL: the fixed arm accepted the attack — fix is incomplete." >&2 ;;
    changed) echo "FAIL: the fixed arm failed the attack, yet the account changed — fix is incomplete." >&2 ;;
    other-error) echo "FAIL: the fixed arm rejected the attack with another error than the pinned one — the test's message names both." >&2 ;;
    *) echo "FAIL: the fixed arm did not block the attack — fix is incomplete." >&2 ;;
  esac
  VERDICT=2; exit 2
fi
nonregistry
if [[ "${PREBUILT}" -eq 0 ]]; then
  echo "OK: exploit reproduces on 'vulnerable' and is blocked on 'fixed' (this crate's own arms: a model, never Leg 3)  → [PoC-REPRODUCED]"
  VERDICT=0; exit 0
fi
how="blocked: failed, account unchanged"
if [[ "${HELD_KIND}" == rejected_with ]]; then how="rejected with the pinned error"; fi
echo "   fixed arm: ${HELD_LINE}"
echo "OK: reproduced on prebuilt bytes — vulnerable sha256=${VULNERABLE_HASH} fixed sha256=${PLACED_HASH} (${how}) → [PoC-REPRODUCED]"
VERDICT=0; exit 0
