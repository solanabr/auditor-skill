# auditor-tools

Host-side CLI tools for Solana/Anchor audits and incident response. Three
binaries:

- **`audit-scan`** — parse a codebase and emit the *risky surface* as one JSON
  object, so the LLM auditor spends tokens on judgment instead of mechanical
  enumeration.
- **`audit-mem`** — a SQLite findings store for cross-audit memory: exact dedup,
  regression detection, false-positive suppression, and warm re-audits.
- **`audit-logs`** — the detection & response analysis recipes of `scripts/dnr/`
  (`profile.sh`, `frames.py`, `deltas.py`) in one offline binary with the same
  output.

`audit-scan` and `audit-mem` are built from one library; `audit-logs` is its own
package, `audit-logs/`, with one dependency, `libc`. These are plain synchronous
CLIs — no async runtime, no network. Parsing uses `syn` with `proc-macro2`'s
`span-locations` feature, so every finding carries a real line number (the line of
its first token).

## Build

Build in the auditor-skill installation, never inside a repository under audit:
cargo reads `.cargo/config*` from every parent directory of the build.

```bash
cd "<auditor-skill root>/tools/auditor-tools"
cargo build --release --locked
# binaries at target/release/audit-scan, target/release/audit-mem and target/release/audit-logs
cargo test --locked          # the tests of both packages
```

The build needs Rust 1.89 or newer.

The `rusqlite` dependency uses the `bundled` feature — it compiles SQLite from
source (`cc` required), so there is no system-library dependency.
`cargo build --release --locked -p audit-logs` builds `audit-logs` alone: it
compiles one dependency, `libc` (whose build script reads the `rustc` version and
sets configuration flags), and needs no C compiler, though cargo still reads the
crates.io index for the workspace lockfile.

A plugin update installs auditor-skill into a new versioned directory, so the
binaries have to be built again after each update. Until `audit-logs` is built
there, the `auditor:dnr-analyze` fork, where `/auditor:hunt` and `/auditor:respond`
run `incident-responder`, runs the scripts in `scripts/dnr/` in its place. An update
in place, such as a `git pull` of a clone, leaves the old `audit-logs` in `target/`,
so build it again after any update: the old binary refuses to run (exit 4, below)
only when the update changed a file it was built from, that is one of the three
recipes, `scripts/lib/confine.sh`, or its own `Cargo.toml` or `src/`.

### The contract marker

`audit-scan` and `audit-mem` keep a contract, the confinement described below, and
mark it with `--contract=1`. Every rule that pre-approves them names the marker,
right after the binary's path for `audit-scan` (`audit-scan --contract=1 <dir> …`)
and right after the subcommand for `audit-mem` (`audit-mem warm --contract=1 …`), and
so does every call the corpus makes. The marker changes nothing: given once in its
place, the call runs as it does without it. Any other word that starts with
`--contract` is refused.

A build made before the contract, which writes wherever `--db` and `--out` say,
refuses the marker with a usage error and exit 2 before it does anything (`error:
unexpected argument '--contract' found`, or `error: unrecognized subcommand` for
`profile` and `invariant`, which it lacks), so a rule that names the marker never
runs it. An installation updated in place, such as a `git pull` of a clone, keeps its
old binaries in `target/release/` until they are built again, and the calls fail
until then. Rebuild:

```bash
cd "<auditor-skill root>/tools/auditor-tools" && cargo build --release --locked
```

A later contract would take `--contract=2`, which this build refuses with a line that
says to rebuild it.

### The mode

`audit-scan` and `audit-mem` read the mode of `OUTPUT-RULES.md` Rule 11f once, as
`scripts/lib/confine.sh`'s `confine_mode` reads it, and take no `--strict`. Strict
mode is on when either says so:

- `AUDITOR_STRICT`: `1`, `true`, `yes` or `on`, in any letter case, turn it on; `0`,
  `false`, `no`, `off`, empty and unset leave it off; any other value turns it on,
  with the note `<tool>: note: AUDITOR_STRICT is '<v>', read as on` on stderr, before
  anything else the call prints.
- A marker: an entry named `strict`, of any kind, in a run directory of the working
  directory (`audit_<n>/strict` or `incident_<n>/strict`), unless git tracks anything
  under that run directory, which is then the repository's. git is asked once, for
  every marker, and only when there is one, with no global config whatever the mode;
  when it cannot tell, the markers count.

In default mode git reads the safe-directory file of the installation the tools were
built in, `scripts/lib/safe-directory.gitconfig`, as its global config, so it reads a
checkout another user owns; in strict mode it reads none, so it cannot tell for such a
checkout. What else default mode changes is given with each check below.

## `audit-scan`

```
audit-scan [--contract=1] <dir> [--workflows <dir>] [--out <run dir>/prescan.json | <run dir>/prescan-<slug>.json] [--pretty]
```

Recursively walks the `*.rs` files under `<dir>`, parses each as `syn::parse_file`
does, in a child of its own, and prints one JSON object to stdout (or writes it to
`--out`). `--pretty` uses `serde_json::to_string_pretty`. The walk does not enter
a directory named `.git` or `node_modules` below `<dir>`, nor one named `target`
that cargo has built in: one that holds the `CACHEDIR.TAG` cargo writes in each
target directory it makes, or the `.rustc_info.json` it writes in each one it
builds in, one made before cargo's first build too (as `anchor` can make
`target/deploy`), each a regular file that starts as cargo writes it; a
`target` with neither, such as a source module of that name, is scanned. Nor,
when `<dir>` is `.`, does it enter a run directory or `.audit-memory/` that holds
an audit's own output: one that holds the
`.gitignore` of exactly `*` that `rundir.sh new` and `audit-mem init` write first,
and that no repository tracks in any letter case. A run directory with that
`.gitignore` that git cannot answer for, or with no git on `PATH`, is not entered
either, in both modes, so the PoC code in it is not reported as the target's. A
directory with such a name that is not one, such as one the target's repository
tracks, is scanned like any other. The walk follows no symbolic link, goes no deeper than 128 directories below
`<dir>`, and parses only regular files with one name, of at most 4 MiB, in byte
order of their names; in default mode a file with more than one name (a hard link,
as `cp -al` or a deduplicating tool makes) is parsed under the first name the walk
meets, and each later name of it is listed as `another name of <first>`, while
strict mode parses none of its names. Every directory it does not enter, those
above and those nested too deeply, every link it meets, and every `*.rs` file it
does not parse (not a regular file, a second name in strict mode, larger than 4 MiB, unreadable, not UTF-8,
nested or chained too deeply, not Rust that `syn` parses, one the parser could not
finish, or one past the report's size or the scan's time), is listed in `skipped`
with the reason. So is every file a parsed file brings in, by a module's `#[path =
"…"]` (one in a `cfg_attr` too) or by `include!`, that the walk does not parse,
once the walk is done, with the file and line that bring it in. It is named where
rustc finds it: from the naming file's directory, and for a `#[path]` inside
inline modules through their directories, below one named for the naming file
unless rustc takes that file for a `mod.rs`, as it takes a `mod.rs`, a crate root
of any name and a file a `#[path]` brings in. audit-scan cannot tell those two
from a module's file, so it tries both places: it lists each that may hold a file
it did not parse, and when none does and it parsed the file at neither, the first,
with why rustc finds none there. `.` and `..` are taken as written and nothing is
opened: one not named `*.rs`, one outside `<dir>`, and a `*.rs` inside `<dir>` it
did not parse, in a directory it did not enter (one of those above, or a link) or
not found, are listed; so is one whose path leaves, by `..`, a directory the walk
did not enter (a link, one it prunes, one outside `<dir>`, or one whose path holds
a byte outside ASCII, which another spelling may open), with that directory, as
rustc may find the file elsewhere. A directory spelled in other letters counts as
the one the walk entered, as a filesystem that ignores case opens it. For an
`include!` of a name that is not a string literal, such as
`concat!(env!("OUT_DIR"), …)`, the file that has it is listed. The file of a plain
`mod x;`, `x.rs` or `x/mod.rs`, is listed only where it may lie in a directory the
walk did not enter (`mod target;` beside a `target/` cargo built in), at both
places audit-scan tries, unless the walk parsed the other of the two there; one the
walk found nowhere is not, since a `cfg` may leave the module out.

The files are parsed in a child: audit-scan starts itself, by the path it runs
from, with `--internal-parse-stdin` as its only argument, no environment and `/`
as its directory, and hands it one file's bytes at a time on its stdin, each with
its length before it; the report of that one file comes back on the child's
stdout the same way. A file the child does not finish, because it aborts, dies on
a signal or takes more than 10 seconds, is listed as `the parser could not
finish`; that child is killed, the next file goes to a new one, and the scan goes
on. The child reads and writes nothing else. Before each file it sets its own CPU
limit to the CPU it has used and 20 seconds more, twice the time it is given, and
its core-file limit to none: a child whose parent is gone, with no one left to kill
it, dies once a file has used that. A scan parses for 90 seconds at most, counted
from the start of audit-scan, so the git questions `--out` asks before the scan are
inside them: once audit-scan has run that long, each further `*.rs` file is in
`skipped` as `not parsed: the scan's time is spent`, so audit-scan ends within
about 110 seconds (a file handed to its child before then still has its 10
seconds, and a git question asked just before then up to twice 10), inside the two
minutes Claude Code gives a foreground command by default. Scan a smaller directory
for the rest. A repository whose config includes other files adds, before git's
first answer, one listing of up to 10 seconds for each config file that mentions an
include, so a git slow to list them can take audit-scan past that bound.

A report has bounds. One file lists at most 20,000 items (sites, functions,
instructions with their arguments, accounts structs with their fields, PDAs), and
no more than fits in its answer of 32 MiB: a file with more is in `skipped` as
`lists only the first 20,000 sites` or `lists only the sites that fit in 32 MiB`,
after the ones listed, and the child builds nothing past them. A longer answer is
refused, and the file skipped as the parser could not finish. The whole report
holds about 256 MiB: the file that would take it past that, and each file after
it, is in `skipped` as `not parsed: the report is full`.

syn's parser, and the walk of its tree, recurse once for each level the tree
nests, so the child lexes a file first (`proc-macro2`'s lexer does not recurse) and
does not parse it, but answers `nested or chained too deeply to parse`, when its
groups (`(`, `[`, `{`) nest more than 256 deep or it holds a chain of more than
20,000 tokens: the tokens since the last `;`, the last `,` outside an unclosed `<`
and outside a closure's parameters (`|a, b| |a, b| …` nests each closure in the one
before), an inner attribute or an outer one that starts an item, a statement or a
field (a doc comment is one), or the start of an item or statement after a block,
counted on through every group they are nested in. These limits are the fast path:
a tree they let through that is still too deep for the child's stack (512 MiB, or
64 MiB where the system grants no more) ends only that child. Real code stays far
below them: in 16,000 files of published crates and the Rust standard library, the
longest chain is 1,434 tokens and the deepest nesting 44 groups. Parsed in the
child, those files give the report a scan in one process gave, in 22 s against
21.

### The workflow pass

With `--workflows <dir>` the scan also reads the `*.yml` and `*.yaml` files
directly in `<dir>` — usually `.github/workflows` — into the report's `workflows`
key, each as trigger → job → step facts. `<dir>` is a confined directory like the
one to scan (relative, inside the working directory, reached through no symbolic
link, an existing directory), given once; it is not `.`, since GitHub reads
workflows only from a `.github/workflows` directory. In default mode a `<dir>` that
is not an existing directory, one missing or a file, skips the pass: `skipped` lists
it, `--workflows is not an existing directory, so no workflow was read`, and the scan
goes on; strict mode refuses it. The pass does not recurse,
follows no symbolic link, and reads only regular files with one name of at most 4
MiB, each opened from the directory's descriptor without following a link; a
`*.y*ml` entry that is a link, a FIFO or another non-regular file, one that is
not UTF-8, and every file past the 256 a directory's pass parses, is listed in
`skipped` with the reason, as a `*.rs` file is.

A hand-written parser reads the block and flow subset workflows are written in:
block mappings and sequences, flow `[…]` and `{…}` on one line or several, plain
and quoted scalars, wrapped over lines or not, with every escape YAML 1.2 defines
decoded, and `|`/`>` block scalars with their indentation and chomping indicators.
It drops one leading byte order mark and reads `\r\n`, `\r` and `\n` as line
breaks. A scalar or a key has its whitespace collapsed and is cut after 200
characters, as a snippet is. It is not a general YAML library, and it fails
closed: what it does not read is listed in that workflow's `unknown`, with its
line, and never guessed.

- Each fact the report keeps cut at 200 characters (a `run:` script, an `if:`, a
  `with:` or `env:` value, a trigger, a job id) is listed with its key path and the
  line it starts on, in both modes: `jobs.build.steps[2].run: a value cut at 200
  characters, from line 31`, or `a key cut …` for a key.
- An alias (`*`), a tag (`!…`), a merge key (`<<`) and an explicit key (`?`) are
  listed with the lines they cover, which are not read; the read goes on after
  them. An anchor (`&`) is listed too, though its node is read. An alias is never
  expanded.
- A line it cannot place ends the read, and `unknown` says the file is not read
  from that line to the end: YAML that does not parse (a mismatched or unclosed
  bracket, an escape YAML does not define, a plain scalar holding `: `, a block
  scalar line indented less than its first, or a blank line before its first
  indented more, a tab in indentation), or a character YAML parsers refuse or
  read differently (a control character; a NEL, LS or PS, which YAML 1.1 parsers
  read as a line break; a byte order mark past the start).
- A modeled key (`on`, `jobs`, `name`, `permissions`; a job's `if`, `uses`,
  `permissions`, `steps`; a step's `if`, `uses`, `run`, `with`, `env`) written
  twice is listed: a list (triggers, jobs, steps, …) keeps the entries of both,
  a single value the first. So is a modeled key whose value is not the kind
  GitHub reads there.
- A node nested more than 32 levels deep is not read: a block node is listed
  with its lines, and the read goes on after them; in a flow collection the read
  ends there.

So a workflow was read whole exactly when its `unknown` is empty. A file that is
not a YAML mapping, holds a second YAML document, or holds more than 50,000 nodes
is listed in `skipped`.

Each file is parsed in a child, as a `*.rs` file is: audit-scan starts itself, by
the path it runs from, with `--internal-parse-workflows` as its only argument, no
environment and `/` as its directory, and hands it one file's bytes at a time on
its stdin. A file the child does not finish (it aborts, dies on a signal or takes
more than 10 seconds) is listed as `the parser could not finish`, and the next
file goes to a new child. Once audit-scan has run for 90 seconds, as for the
`*.rs` files, no further workflow file is parsed: each is in `skipped` as `not
parsed: the scan's time is spent`, while one handed to the child before then still
has its 10 seconds.

One file's facts take at most 32 MiB; a file with more is in `skipped` as `not
listed: its facts take more than 32 MiB`. The workflows together take what the
`*.rs` walk left of the report's 256 MiB: the file whose facts would take them
past it, and each file after it, is in `skipped` as `not parsed: the report is
full`. Both are counted as audit-scan prints them: a character it writes as a
`\u` escape (DEL, a C1 control, a bidirectional or an invisible one, which a YAML
escape can name) counts as its escape, and in the workflows' total the layout
`--pretty` gives counts too.

### Where it reads and writes

It is built to be pre-approved as one `Bash(…)` rule on its absolute path and the
contract marker (`"<root>/tools/auditor-tools/target/release/audit-scan" --contract=1 *`),
so it must be safe whatever arguments follow. Its rules are those of
`scripts/lib/confine.sh`, in `src/confine.rs`, and
`scripts/tests/test-auditor-tools.sh` runs every case of
`scripts/tests/fixtures/audit-scan/cases.txt`:

- `<dir>` is `.` or a relative path inside the working directory: at most 1024
  bytes, no control character, no leading `-` or `~`, no empty, `.` or `..`
  component once one leading `./` is dropped, no symbolic link on the way (each name
  is checked with `lstat`), resolving inside the working directory to a directory
  it may search.
- `--out` is `prescan.json`, or `prescan-<slug>.json` with a slug of 1 to 32 of
  `a-z`, `0-9` and `-`, directly in a run directory, `audit_<n>/` or `incident_<n>/`,
  that passes `scripts/rundir.sh check`: a real directory in the working directory,
  holding no symbolic link, tracked by no repository in any letter case, named as the
  disk spells it, with a `.gitignore` of exactly `*`. On a volume that ignores letter
  case, `audit_1` is refused in both modes for a folder the disk spells `AUDIT_1`,
  which neither `rundir.sh new` makes nor the `strict` markers are read from. In default mode a link under it that resolves to it or
  below it, as a PoC crate may hold, is taken; one that leads out of it, or cannot be
  resolved, is refused in both modes. The file is made new (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode
  0600) through the run directory, opened once without following a link; a file
  already there is replaced only when it is a regular file with one name, as
  audit-scan's own earlier output is.
- `--contract=1` comes first, or not at all. Each option is given once, `--out
  <file>` or `--out=<file>` and `--workflows <dir>` or `--workflows=<dir>`; the
  word after `--out` or `--workflows` is its value whatever it looks like. Any
  other word that starts with `-` is refused. `--workflows` takes a directory
  that passes the same checks as the one to scan, but not `.`.
- It asks git whether a run directory is tracked as confine.sh's `hgit` asks it: git
  from a `PATH` with every entry inside the working directory, or inside the tree
  it lies in (the outermost of it and the directories above it, below `HOME`, or up
  to `/` when it is not under `HOME`, that holds a `.git` of any kind), removed,
  each compared by identity rather than spelling; with an environment of its own
  that allows no transport (`GIT_ALLOW_PROTOCOL` empty, which the repository's
  config cannot widen); and with the repository's config pinned off. git does not
  start on a repository holding a named pipe or device it would open on its way (as
  HEAD, in its git directory, or included by its config), which confine.sh's
  `confine_git_check` finds; `--out` is then refused for that reason. That walk of the
  git directory stands when the only entries it cannot read are ones that vanished
  while it ran, as when git's gc prunes loose objects; any other failure is tried
  twice more, 0.2 s apart, before the refusal, as `confine_walk` tries it. It asks for
  `--out`, and, in a scan of `.` that has time left, for a run directory or
  `.audit-memory/` that holds a `.gitignore` of exactly `*`. When git cannot
  answer, or has not answered within 10 s (it is then killed), strict mode refuses
  `--out`, and default mode takes it on its run directory's `.gitignore` of `*`, as
  `confine_rundir` does there; with no git on `PATH` the same holds. In a scan of
  `.` such a run directory is not entered, and listed in `skipped` as `a run
  directory (a .gitignore of *, and git cannot tell whether it is tracked), not
  scanned`, in both modes; so is each one after it in that scan, for which git is not
  asked again, while `.audit-memory/` is scanned then. Once the scan's time is
  spent, such a directory is scanned without asking. With neither, git is not
  run.
- It refuses to run from an installation inside the working directory, or from a
  path, as it was invoked or with its links resolved, holding a quote, `$`, a
  backtick, a backslash or a control character, and in a working directory whose
  path holds a control character.
- The walk opens each directory from its parent's descriptor, and each file from
  its directory's, never following a link (`openat` with `O_NOFOLLOW`), so a
  directory swapped for a link while the walk runs is not entered.
- It opens no network connection, and runs no program but git and, to parse,
  itself (above). A control, bidirectional or invisible character in a name or
  snippet is written as a `\u` escape.

Exit: 0 done · 1 the output cannot be written · 2 refused, with one stderr line,
`audit-scan: refused: <reason>`.

### JSON schema

```jsonc
{
  "root": "string",
  "files_scanned": 0,

  // fns declared directly inside a `#[program]` module. The leading Anchor
  // `Context<..>` parameter is dropped; args are the caller-supplied
  // instruction data.
  "instructions": [
    { "name": "string", "file": "string", "line": 0,
      "args": [ { "name": "string", "ty": "string" } ] }
  ],

  // structs deriving `Accounts`, with each named field's `#[account(...)]`
  // constraints parsed out plus the raw attribute text.
  "accounts_structs": [
    { "name": "string", "file": "string", "line": 0,
      "fields": [
        { "name": "string", "ty": "string", "unchecked": false,
          "constraints": {
            "init": false, "init_if_needed": false, "mut": false, "signer": false,
            "has_one": ["string"],       // each `has_one = X`
            "seeds": ["string"],         // each element of `seeds = [ ... ]`
            "bump": false,
            "close": "string|null",      // `close = X`
            "owner": "string|null",      // `owner = X`
            "token": false,              // any `token::*` (or bare `token`)
            "associated_token": false,   // any `associated_token::*`
            "realloc": false,            // `realloc` or `realloc::*`
            "raw": "the #[account(...)] text"
          } }
      ] }
  ],

  // one entry per field carrying `seeds = [ ... ]` (kind `seeds`), and one per
  // call that derives a program address from seeds (kind: the function, one of
  // find_program_address, try_find_program_address, create_program_address,
  // checked_create_program_address, derive_address, derive_address_const,
  // try_derive_address, derive_program_address; `struct` and `field` empty),
  // whose seeds are the elements of the array it is given first, or else that
  // argument, each as a snippet; and one per call that derives an associated
  // token account (kind: the function, any whose name starts with
  // get_associated_token_address, as spl-associated-token-account's and its
  // _with_program_id and _and_bump_seed forms do), whose seeds are its
  // arguments. A program's own helper of another name is listed where it calls
  // one of these, not where it is called.
  "pdas": [
    { "struct": "string", "field": "string", "kind": "string",
      "seeds": ["string"], "file": "string", "line": 0 }
  ],

  // RAW binary/compound-assign arithmetic (NOT `.checked_*`). Every site is
  // reported — the auditor decides reachability/guardedness, not the tool.
  "arithmetic_sites": [
    { "file": "string", "line": 0,
      "op": "+|-|*|/|+=|-=|*=|/=", "snippet": "string" }
  ],

  // `.unwrap()`, `.expect(..)`, index exprs `x[y]`, and the
  // `panic!`/`unreachable!`/`unwrap!` macros.
  "panic_sites": [
    { "file": "string", "line": 0, "kind": "unwrap|expect|index|panic",
      "snippet": "string" }
  ],

  "unsafe_blocks": [ { "file": "string", "line": 0 } ],

  // every call whose name, the last of its path, holds `invoke`, kind the name:
  // the cross-program call functions of solana-program, solana-cpi and pinocchio
  // (invoke, invoke_signed, invoke_unchecked, invoke_signed_unchecked,
  // invoke_with_bounds, invoke_signed_with_bounds, slice_invoke,
  // slice_invoke_signed, invoke_with_slice, invoke_signed_with_slice), the
  // syscalls they end in (sol_invoke_signed_c, sol_invoke_signed_rust) and the
  // helpers that make one (spl-token-2022's invoke_transfer_checked and
  // invoke_transfer_checked_with_fee, spl-transfer-hook-interface's
  // invoke_execute); every method call whose name holds it, as pinocchio-system's
  // and pinocchio-token's instructions and a Codama-generated client's `…Cpi`
  // make one (invoke_with_remaining_accounts,
  // invoke_signed_with_remaining_accounts), kind `method:<name>`; and every path
  // that names `CpiContext`, as a type or in the calls that make one
  // (`CpiContext::new(..)`, `CpiContext::new_with_signer(..)`), kind
  // `CpiContext`, the path as its snippet; and every other path whose name
  // holds `invoke` that is named but not called there, as a function taken as a
  // value is (`let cpi = invoke_signed;`), kind `ref:<name>`, the path as its
  // snippet. A call through an import under another name, a trait, a macro, a
  // helper of another name, or by a function value (the `cpi(..)` after it) is
  // not seen; a function whose name only holds the word (`invoked`) is listed
  // too, and so is a `ref:` path that names a value, a local `invoke_accounts`.
  "cpi_sites": [
    { "file": "string", "line": 0,
      "kind": "invoke|invoke_signed|…|method:invoke_signed|…|ref:invoke_signed|…|CpiContext",
      "snippet": "string" }
  ],

  // field access on `remaining_accounts` (e.g. ctx.remaining_accounts.get(..)).
  "remaining_accounts_sites": [
    { "file": "string", "line": 0, "snippet": "string" }
  ],

  // every `ItemFn` and `ImplItemFn`.
  "functions": [
    { "name": "string", "file": "string", "line": 0, "pub": false }
  ],

  // workflows read by `--workflows` (empty without it): each
  // `.github/workflows/*.yml` and `*.yaml` as trigger -> job -> step facts. Absent
  // optional scalars (name/if/uses/run) are left out.
  "workflows": [
    { "file": "string", "name": "string",
      "triggers": ["string"],        // event names under `on:`
      "permissions": ["string"],     // each `scope: level`, or a token like `write-all`
      "jobs": [
        { "id": "string", "line": 0, "if": "string",
          "permissions": ["string"],
          "uses": "string",          // a reusable workflow called at the job level
          "steps": [
            { "line": 0, "if": "string", "uses": "string", "run": "string",
              "with": [ { "key": "string", "value": "string" } ],
              "env":  [ { "key": "string", "value": "string" } ] }
          ] }
      ],
      // what the parser did not read: a construct outside its subset (an
      // alias, tag, merge key or explicit key, with the lines it covers; an
      // anchor, whose node is read), the rest of the file from a line it
      // could not place, or a fact above cut at 200 characters. Empty only
      // when the whole file was read.
      "unknown": [ { "line": 0, "what": "string" } ] }
  ],

  // every directory the walk did not enter (one it does not enter, above, or one
  // nested too deeply), every symbolic link it did not follow, every `*.rs` file
  // it did not parse, every file a parsed one brings in by `#[path]` or
  // `include!` that it did not parse, or by a plain `mod` from a directory it did
  // not enter, and every workflow file `--workflows` could not read or parse
  // whole, with why.
  "skipped": [
    { "file": "string", "reason": "string" }
  ]
}
```

A snippet is the node's tokens as `proc-macro2` prints the file's own (a space
between two tokens unless the source joins punctuation, as in `::<` or `?;`),
whitespace collapsed and cut after 80 characters with `...`. Each token's text is
kept, as the file is laid out, only as far as a snippet can show it, and only what
a snippet keeps is rendered, so a snippet costs no more for a long chain or a long
literal than for a short one.

A name is matched as the compiler resolves it: one written as a raw identifier
(`r#invoke_signed(..)`, `x.r#unwrap()`, `r#panic!(..)`, `#[r#program]`) is that
name, and its snippet shows it as written. The `#[account(...)]` of an Accounts
field counts only written plain, as `derive(Accounts)` reads it.

### Example

```bash
audit-scan --contract=1 ./programs/my-program/src --pretty --out audit_1/prescan.json
# also read the repository's workflows into the report's `workflows` key
audit-scan --contract=1 ./programs/my-program/src --workflows .github/workflows --out audit_1/prescan.json
```

## `audit-mem`

```
audit-mem <subcommand> [--contract=1] [--db <store>] [options]
```

The subcommand comes first, then the contract marker (above), then its options. A store is `.audit-memory/audit.db`
in the working directory (the default) or `<R>/audit-mem.db`, a store for one run in
a run directory, `audit_<n>/` or `incident_<n>/`; nothing else. `init` makes it. The
other subcommands use only a store `init` made, and `warm`, `check` and
`regressions` read it without writing to it.

A finding's identity is
`finding_id = sha256(program_id "\n" code_signature "\n" root_cause)` (hex), which
gives exact deduplication across audits.

### Subcommands

| Subcommand | Purpose |
|---|---|
| `init` | Make the store: for `.audit-memory/audit.db` with no `.audit-memory/`, the directory, its `.gitignore` of `*` first, then the database; in a run directory, the database. On a store that exists, add the tables and columns it lacks. Prints `initialized <store>`. |
| `put-finding` | Upsert a finding + append an occurrence. Prints `<STATUS> <finding_id>`, or `REGRESSED <finding_id>` on regression. A severity or title it replaces is kept (below). A store holding a status audit-mem never sets for the finding is refused, and left as it was. |
| `set-status` | Set a finding's status (`FIXED` \| `OPEN` \| `ACKNOWLEDGED` \| `DISPUTED`). |
| `rule` | Record a `FALSE_POSITIVE` \| `ACCEPTED_RISK` ruling with a timestamp and its anchor: the commit it is made at, the guard it cites and the candidate it rules on (below). A `FALSE_POSITIVE` ruling needs `--commit`, `--guard` and `--site`. |
| `check` | Print `{"suppressed":bool,"ruling":..}`; exit 0 when the newest `FALSE_POSITIVE` ruling of the signature made for the candidate `--site` names still holds, else exit 1. A ruling that no longer holds is printed with `"stale":"<why>"` and suppresses nothing. |
| `regressions` | JSON `{regressions[], truncated}`: of the findings with status `REGRESSED`, the 200 seen most recently (by their newest occurrence), the most severe first, each with the severities and titles `put-finding` replaced in it (`changed`, below); `truncated` counts the rest. |
| `warm` | JSON `{profile, invariants[], open_fp_rulings[], truncated}` — the warm-start context block for a re-audit: what `profile` and `invariant` recorded, each with the values they replaced (`changed`, below), and the rulings with their anchors. Each list holds at most 200 rows, the newest; `truncated` counts the rows left out of all of them, and the values left out of `changed` (below). |
| `profile` | Record the program's protocol profile. Fields not given keep what the profile holds; a recorded value a field given replaces is kept (below). Prints `profile <program_id> recorded`, then `, replacing <fields> (…)` when it replaced any. |
| `invariant` | Record an invariant of the program, one per statement: the same statement again updates the fields given, and keeps each value it replaces, a status included. Prints `invariant <id> recorded` or `invariant <id> updated`, then `, replacing <fields> (…)` when it replaced any. |

**Regression rule:** when `put-finding` re-observes a finding whose stored status
was `FIXED`, the status transitions to `REGRESSED` and the command prints
`REGRESSED <finding_id>`. Brand-new findings start `OPEN`.

**No value is erased silently.** When `profile` or `invariant` gives a field, or
`put-finding` a severity or a title, whose recorded value is not empty and not the
one given, the value it held is kept in the `history` table, an erased one
(`--notes ''`) too. `warm` lists it under that profile's or invariant's `changed`,
and `regressions` under that finding's, newest first, as
`{"field", "previous", "recorded_at"}`: the field (`notes`, `status`, `severity`,
…), what it held, and when it was replaced, in unix seconds as `ruled_at`. Each
`changed` holds the newest 10, and one answer 200 in all, with `truncated` counting
the rest, which the store keeps. A field set for the first time replaces nothing. A
later audit sees what a trust assumption, an invariant's status or a finding's
severity was before, and that it changed.

### Options

```
any subcommand  [--contract=1, right after it] [--db .audit-memory/audit.db | <R>/audit-mem.db]
put-finding     --program-id <PID> --signature <SIG> --root-cause <RC> --title <T> --severity <1-10>
                [--commit <SHA>] [--audit-n <N>] [--file <PATH>] [--line <N>] [--verdict <V>]
set-status      --program-id <PID> --signature <SIG> --root-cause <RC> --status <STATUS>
rule            --program-id <PID> --signature <SIG> --ruling <RULING> --rationale <R> --by <WHO>
                [--scope <S>] [--commit <SHA>] [--guard <FILE>:<LINE> | <FILE>:<FIRST>-<LAST>]
                [--site <FILE>:<LINE>]
check           --program-id <PID> --signature <SIG> [--commit <SHA>] [--site <FILE>:<LINE>]
regressions     --program-id <PID>
warm            --program-id <PID>
profile         --program-id <PID>, and at least one of [--protocol-class <C>]
                [--trust-assumptions-json <JSON>] [--oracle-set <S>] [--admin-set <S>] [--notes <N>]
invariant       --program-id <PID> --statement <S> [--protocol-class <C>] [--source-fn <F>]
                [--cited-line <FILE:LINE>] [--status <S>]
```

Each option is given once, as `--name <value>` or `--name=<value>`; the word after
`--name` is its value, whatever it looks like. A text value is UTF-8, at most 4096
bytes, and holds no control or formatting character: the C0 and C1 controls, DEL,
the line and paragraph separators, the bidirectional controls, and the code points
Unicode marks default-ignorable (audit-logs' list). `--severity` is a whole number
from 1 to 10 and `--line` one from 1. The `--commit` of `rule` and `check` is a full
commit id, 40 or 64 hexadecimal digits, kept in lowercase: an abbreviation could name
another commit. `put-finding`'s is free text. `--trust-assumptions-json` must be JSON,
and each of its keys and strings, its escapes read, is held to the same rule: a
`\u001b` that the rule reads as six characters is the escape character to whoever
reads the JSON.

### Anchored rulings

A false-positive ruling holds for the code it was made on. `rule` records:

- the commit, `--commit`, a full id;
- the guard, `--guard <file>:<line>` or `<file>:<first>-<last>` (at most 200 lines):
  a file of the working tree, read under the confined path rules (relative, no `.`
  or `..`, no symbolic link on the way, a regular file with one name, at most 4 MiB),
  and the sha256 of those lines, each with the newline that ends it;
- the site, `--site <file>:<line>`: the one candidate the ruling is for, a relative
  path under the path grammar (one leading `./` dropped) and a line from 1, recorded
  as `<file>:<line>` and not read. Candidates with the same signature at other sites
  are siblings, which the ruling does not cover.

`check` takes the newest `FALSE_POSITIVE` ruling of the signature made for the site
`--site` names (so each sibling with a ruling of its own is suppressed by it), or,
with none made for that site, the newest of the signature. It suppresses only while
that ruling holds: `--commit` is its commit, the same full id, `--site` is its site,
and the guard's lines, read again under the same rules, hash as they did. Otherwise
it prints the ruling with `stale`, the reasons joined by `; `, and exits 1: a stale
ruling is a finding to check again. A check with no `--commit`, or no `--site`,
never suppresses. A ruling recorded before rulings had anchors has none: it is
`"stale":"no anchor"` and never suppresses; one recorded before rulings named their
site is `"ruled with no site"`. `warm` lists the rulings as they were recorded,
anchors included; only `check` says whether one still holds. `init`, or any
subcommand that writes, adds the anchor columns to a store made before them (a new
store is made the same way, so the two read alike), in the transaction it writes
in: one that fails or refuses leaves the store as it was. `warm`, `check` and
`regressions` read such a store as it is.

### Where it reads and writes

It is built so that `warm`, `check`, `regressions`, `init` and `put-finding` can
each be pre-approved as one `Bash(…)` rule on its absolute path, subcommand and the
contract marker (`"<root>/tools/auditor-tools/target/release/audit-mem" warm --contract=1 *`),
safe whatever arguments follow; `profile` and `invariant` follow the same rules. `rule` and
`set-status` decide what later audits suppress, and are never pre-approved. Its
rules are those of `scripts/lib/confine.sh` and `scripts/rundir.sh`, in
`src/confine.rs`, and `scripts/tests/test-auditor-tools.sh` runs every case of
`scripts/tests/fixtures/audit-mem/cases.txt`:

- `--db` is `.audit-memory/audit.db` or `<R>/audit-mem.db`, relative to the working
  directory (one leading `./` allowed), where `<R>` passes `scripts/rundir.sh check`:
  a real directory in the working directory, holding no symbolic link, tracked by no
  repository in any letter case, named as the disk spells it, with a `.gitignore` of
  exactly `*`.
- Before it uses `.audit-memory/`, it checks it as `scripts/rundir.sh store` does:
  the repository tracks no `.audit-memory` in any letter case, and `.audit-memory/`
  is a real directory holding no symbolic link, with a `.gitignore` of exactly `*`.
  In default mode a link under a run directory or `.audit-memory/` that resolves to it
  or below it is taken; one that leads out of it, or cannot be resolved, is refused
  in both modes. The database and SQLite's files beside it are checked by name, so
  none of them may be a link.
  Whether you made the store yourself stays your judgement (OUTPUT-RULES.md
  Rule 11d). A store an earlier `init` made, before it wrote the `.gitignore`, has
  none: the writers refuse it in both modes, and so does strict mode for every
  subcommand; if the store is yours, write `.audit-memory/.gitignore` holding `*`
  (`printf '*\n' > .audit-memory/.gitignore`), and audit-mem uses it again. In
  default mode `warm`, `check` and `regressions` read a store directory with no
  `.gitignore`, `.audit-memory/` or a run directory, when git says it is untracked
  (one whose `.gitignore` is there but not exactly `*` stays refused), and with no
  `.audit-memory/` at all they ask git nothing and give the empty answer below.
- It asks git what is tracked as confine.sh's `hgit` asks it: git from a `PATH` with
  every entry inside the working directory, or inside the tree it lies in (the
  outermost of it and the directories above it, below `HOME`, or up to `/` when it
  is not under `HOME`, that holds a `.git` of any kind), removed, each compared by
  identity rather than spelling; with an environment of its own that allows no
  transport (`GIT_ALLOW_PROTOCOL` empty, which the repository's config cannot
  widen); and with the repository's config pinned off. git does not start on a
  repository holding a named pipe or device it would open on its way, as
  confine.sh's `confine_git_check` finds one: `--db <R>/audit-mem.db` is refused for
  that reason, as `rundir.sh check` refuses it, and the in-tree store because git
  cannot tell, as `rundir.sh store` refuses it. That walk stands when the only entries
  it cannot read vanished while it ran, as when git's gc prunes loose objects, and any
  other failure is tried twice more, 0.2 s apart, before the refusal. When git cannot answer, or has not
  answered within 10 s (it is then killed), or is not on `PATH`, it refuses the
  in-tree store; for `--db <R>/audit-mem.db` strict mode refuses too, and default
  mode takes `<R>` on its `.gitignore` of `*`, as `confine_rundir` does there.
- The database is a regular file with one name, in rollback-journal mode: a database
  in WAL mode is refused, since a read-only open of one makes a file beside it. No
  `-wal` or `-shm` file may sit beside it (audit-mem never makes one, and SQLite would
  open them even to read), and a `-journal`, left by a write that stopped, must be a
  regular file with one name that names no super-journal (SQLite deletes the file a
  journal names as its super-journal when it rolls the journal back, wherever that
  is; audit-mem writes one database at a time and never writes one). It holds only
  audit-mem's tables, each `CREATE TABLE`
  exactly as audit-mem writes it (a column, constraint, default or table option of
  another's is refused), the indexes SQLite makes for their primary keys, and
  `sqlite_sequence` as SQLite makes it; in default mode also the tables `ANALYZE`
  or `PRAGMA optimize` makes, `sqlite_stat1` (and `sqlite_stat2` to `sqlite_stat4`
  where SQLite makes them), each as SQLite writes it. A view, a trigger, a virtual
  table or any other object is refused. SQLite never follows a link (`SQLITE_OPEN_NOFOLLOW`)
  and runs in its defensive mode (`SQLITE_DBCONFIG_DEFENSIVE`), with triggers and views
  off, `trusted_schema` off, temporary tables in memory and no value read or written
  past 1 MiB (`SQLITE_LIMIT_LENGTH`; the writers store at most 4096 bytes a field).
- `warm`, `check` and `regressions` open the store read-only (`SQLITE_OPEN_READ_ONLY`,
  `PRAGMA query_only=ON`), and never make the file or write the schema. SQLite opens
  it with no lock of its own (`file:<store>?mode=ro&nolock=1`: it makes no file beside
  the store, and cannot read a WAL without a lock, so it refuses one beside the store
  too); audit-mem takes SQLite's shared lock on the file itself before it reads, waiting
  up to 5 s for a writer, and holds it to the end of the call, so a write waits for the
  readers and each answer comes from one state of the store. Beside a `-journal`
  SQLite reads as hot, a write that stopped before it finished, they read nothing:
  after asking twice more, 100 ms apart (a write
  ending just then looks the same for a moment), each prints `audit-mem: error:
  <store>: a write to it did not finish (its -journal holds what that write
  replaced), so it is not read; audit-mem init --contract=1 rolls the write back`
  (with `--db <store>` for a store in a run directory) and exits 2; `init`'s
  read-write open rolls the write back (on a store it cannot write, `init` and each
  other writer print what SQLite says instead). With no store they print an empty
  answer: `warm`
  `{"profile":null,"invariants":[],"open_fp_rulings":[],"truncated":0}`, `check`
  `{"suppressed":false,"store":"absent"}` with exit 1, and `regressions`
  `{"regressions":[],"truncated":0}`.
- `init` makes `.audit-memory/` with a plain `mkdir` (mode 0700), its `.gitignore`
  first, then an empty database, each file made exclusively
  (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600) through the directory, opened once
  without following a link. A `.audit-memory/` that already exists must pass the
  check above. The other subcommands that write refuse when there is no store.
- Each subcommand that writes does so in one transaction that takes the store's write
  lock before it reads (`BEGIN IMMEDIATE`), so calls that meet wait for each other, up
  to 5 s, instead of failing with "database is locked".
- It refuses to run from an installation inside the working directory, or from a
  path, as it was invoked or with its links resolved, holding a quote, `$`, a
  backtick, a backslash or a control character, and in a working directory whose
  path holds a control character. It opens no network connection and runs no
  program but git. Its JSON writes a control, bidirectional or invisible
  character as a `\u` escape.

Exit: 0 done (`check`: suppressed) · 1 `check`: not suppressed · 2 refused, with
one stderr line, `audit-mem: refused: <reason>`, or a store SQLite cannot read or
write (`audit-mem: error: …`).

### Example lifecycle

```bash
audit-mem init --contract=1     # .audit-memory/, its .gitignore of *, then audit.db

# first observation -> "OPEN <id>"
audit-mem put-finding --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --root-cause 'unchecked subtraction can underflow vault balance' \
  --title 'Vault balance underflow' --severity 3 \
  --commit c0ffee1 --audit-n audit-1 --file src/withdraw.rs --line 42 --verdict TRUE_POSITIVE

# after the dev fixes it
audit-mem set-status --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --root-cause 'unchecked subtraction can underflow vault balance' --status FIXED

# next audit re-observes it -> "REGRESSED <id>"
audit-mem put-finding --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --root-cause 'unchecked subtraction can underflow vault balance' \
  --title 'Vault balance underflow' --severity 3 --commit c0ffee3 --audit-n audit-3

# the protocol profile and an invariant, which warm returns
audit-mem profile --contract=1 --program-id VaultProg... --protocol-class vault \
  --trust-assumptions-json '{"admin":"3-of-5 multisig"}' --oracle-set 'pyth SOL/USD'
audit-mem invariant --contract=1 --program-id VaultProg... --statement 'total_shares == shares_mint.supply' \
  --status 'Manually verified' --cited-line src/vault.rs:88

# rule a known false positive at the audited commit, citing its guard, then gate on it
audit-mem rule --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --ruling FALSE_POSITIVE --rationale 'guarded by the require! on line 40' --by auditor \
  --commit c0ffee3c0ffee3c0ffee3c0ffee3c0ffee3c0ffe --guard src/withdraw.rs:40 --site src/withdraw.rs:42
audit-mem check --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --commit c0ffee3c0ffee3c0ffee3c0ffee3c0ffee3c0ffe --site src/withdraw.rs:42
#   -> {"suppressed":true,"ruling":{...}}   (exit 0)
audit-mem check --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --commit c0ffee3c0ffee3c0ffee3c0ffee3c0ffee3c0ffe --site src/liquidate.rs:17
#   -> {"suppressed":false,"stale":"ruled for the site src/withdraw.rs:42, checked for src/liquidate.rs:17","ruling":{...}}   (exit 1)
audit-mem check --contract=1 --program-id VaultProg... --signature 'unchecked_sub@vault.balance' \
  --commit c0ffee4c0ffee4c0ffee4c0ffee4c0ffee4c0ffe --site src/withdraw.rs:42
#   -> {"suppressed":false,"stale":"ruled at commit c0ffee3…, checked at c0ffee4…","ruling":{...}}   (exit 1)

# a store for one run
audit-mem init --contract=1 --db audit_1/audit-mem.db
audit-mem warm --contract=1 --db audit_1/audit-mem.db --program-id VaultProg...
```

### Schema

```
findings(finding_id PK, program_id, first_seen_commit, last_seen_commit,
         severity, root_cause, code_signature, title, status,
         first_audit_n, last_audit_n)
occurrences(finding_id, audit_n, commit_sha, file, line, verdict, rule5b_json)
fp_rulings(ruling_id PK, program_id, code_signature, ruling, rationale,
           ruled_by, ruled_at, scope,
           anchor_commit, guard_file, guard_line, guard_end, guard_hash)
invariants(inv_id PK, program_id, protocol_class, statement, source_fn,
           cited_line, status)
protocol_profile(program_id PK, protocol_class, trust_assumptions_json,
                 oracle_set, admin_set, notes)
history(history_id PK, program_id, inv_id, finding_id, field, previous,
        recorded_at)
```

`history` holds each value `profile` (`inv_id` and `finding_id` null), `invariant`
(`inv_id`) and `put-finding` (`finding_id`) replaced; a store made before it gains it
when it is next written, and reads as having replaced none.

## `audit-logs`

```
audit-logs profile [--out <file>] <corpus.jsonl>...
audit-logs frames [--instructions] [--out <file>] [<corpus.jsonl>...]
audit-logs deltas lamports|tokens [--by account|owner,mint|mint] [--out <file>] [<corpus.jsonl>...]
```

Each subcommand prints what its script in `scripts/dnr/` prints, byte for byte:
`profile` the report of `profile.sh`, `frames` the records of `frames.py`, `deltas`
the rows of `deltas.py`, or with `--by` its sums, with the same `skipped …` notes on stderr and the same exit
status. It reads its input under the same input contract
(`scripts/dnr/README.md`, "Input contract"): a malformed line is counted and
reported, never echoed and never fatal; a line longer than 64 MiB is malformed, and
is read past without being kept; a line nested more than 128 levels deep,
counted on its text before it is parsed, or holding an integer literal of more than
20 digits or `-0`, is malformed; a lamport balance, the fee or a token amount that
is not a u64 value (0 to 2^64 − 1) makes its line malformed and is never rounded;
every total is exact; a transaction several corpora hold is read once. A key,
program id or string version holding a character of the contract's fixed list (the
C0 and C1 controls, DEL, the line and paragraph separators, the bidirectional
controls, and the code points Unicode marks default-ignorable, U+00AD and
U+E0000–U+E0FFF among them) is malformed, and no subcommand prints such a character
raw: `frames` and `deltas` escape it, and so does `profile` in a version that is not
a string. `deltas` prints a balance whose index has no account key as `#<index>`,
and a token balance with no `accountIndex` as a row of its own, `#?`, and counts
each kind on stderr; neither is merged with another account.
`scripts/tests/test-audit-logs.sh` checks the output against the scripts on every
fixture in `scripts/dnr/fixtures/`, on the crafted input-contract cases of
`test-dnr.sh`, and on a generated corpus of 6,000 transactions. The scripts stay the
reference implementation.

The `auditor:dnr-analyze` fork runs it by its absolute path in the installation,
`"<auditor-skill root>/tools/auditor-tools/target/release/audit-logs"`, and runs the
script in its place when it exits 126 or 127 (not built, or not runnable), or 4 (a
stale build), or is stopped by a signal.

### A stale build

`audit-logs` carries a copy of the files it was built from, read with
`include_bytes!` from the installation it was built in: the three recipes it mirrors
(`scripts/dnr/profile.sh`, `frames.py` and `deltas.py`), `scripts/lib/confine.sh`,
which `profile.sh` sources, and its own `Cargo.toml` and `src/*.rs`. Once it has
checked its installation path (below), and before it reads any argument, it compares
them with the installed files; when one differs, or cannot be read, it writes
nothing and exits 4 with one line:

```
audit-logs: stale build: <file> is not the one it was built from; rebuild it (cargo build --release --locked in tools/auditor-tools) or run the scripts
```

No recipe exits 4, so a caller that sees it runs the scripts. An update that changes
none of those files leaves the old binary running: build it again after every
update all the same.

### Where it reads and writes

It is built to be pre-approved as one `Bash(…)` rule on its absolute path, so it
must be safe whatever arguments follow. It takes and refuses the same paths as the
three recipes, in the same words (`scripts/dnr/README.md`, "Input contract"), and
`test-audit-logs.sh` runs every case of
`scripts/tests/fixtures/audit-logs/hostile-args.txt` with both:

- Every path is relative to the working directory, has no `.`, `..` or empty
  component, passes through no symbolic link (each name on the way is checked with
  `lstat`), and names a file inside an `incident_<n>/` run directory: a real
  directory, directly in the working directory, holding a `.gitignore` of `*`
  (OUTPUT-RULES.md Rule 11d). An input must be a regular file with one name: a
  second name (a hard link) could be a file outside the run directory. Anything
  else is refused, with exit 2, before any input is read. Copy a corpus kept
  elsewhere, such as a `--logs` export, into the run directory first.
- An input is opened through each directory on its way from the working directory
  (`openat`, never following a link) and must still be the regular file with one
  name that was checked. With no corpus named, `frames` and `deltas` read stdin.
- `--out <file>` names a new file directly in the run directory, `<name>.jsonl`,
  `.tsv` or `.txt`; an output never replaces a file, so an existing `<file>` is
  refused. The run directory is opened once, without following a link, and must be
  the directory checked; the temporary file is made in it
  (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600), linked to `<file>` once the output is
  whole (`linkat`, which never replaces a file) and removed (`unlinkat`), all
  through that descriptor, so a run directory moved or replaced by a link mid-run
  never moves the output elsewhere. TERM, INT and HUP remove the temporary file
  before it exits with 128 plus the signal, unless the caller ignores the signal;
  they are held off while the file is made, linked and removed. `profile` checks
  `--out` again and opens its run directory only once its report is whole, as
  `profile.sh` does.
- Each option is given once, before the corpus paths.
- It refuses to run from an installation inside the working directory, or from a
  path, as it was invoked or with its links resolved, holding a quote, `$`, a
  backtick, a backslash or a control character.
- It opens no network connection, runs no other program and reads no environment
  variable. It does not ask git whether it tracks the run directory, and on a
  case-insensitive filesystem a directory named `INCIDENT_1` is read as
  `incident_1/`; `scripts/rundir.sh` makes and checks run directories.

Exit: 0 done · 1 an input that cannot be read, an `--out` that cannot be written,
or a failed write · 2 usage, or a refused path · 4 a stale build.

### Where it differs from the scripts

- `profile` pads the count column to 7 places, as GNU `uniq -c` does; BSD `uniq -c`
  pads to 4. Both count and order keys byte by byte, as `profile.sh` runs `sort` and
  `uniq` under `LC_ALL=C`, so the counts and the order of ties are the same under
  every locale.
- `profile` prints a number in the version or `blockTime` as jq 1.7 does, from the
  literal (`1.0`, `1E+2`, every digit of a large integer), within jq's exponent
  limits (`0e1000000000` as `0E+999999999`). A jq built without decNumber prints a
  rounded double there instead.
- With stdout closed, `audit-logs` writes to `/dev/null` and exits 0, where the
  scripts exit 1. When the reader of a pipe closes it early, `audit-logs` exits 1
  (`Broken pipe`), or 0 when its output was all written before, where `frames.py`
  and `deltas.py` exit 120 and `profile.sh` 141. Read the exit status with stdout
  on a file or a pipe read to the end, or use `--out`.
- With stdin a directory, Python stops as it starts, so the three scripts exit 1
  even when their inputs are named; `audit-logs` reads stdin only when no corpus is
  named, and then exits 1 too.
- The three scripts check the working directory and take `python3` from a `PATH`
  cleaned of entries inside it, so each refuses to run (exit 2) when the working
  directory's path holds a control character, when no `PATH` entry is left outside
  it, or when the `python3` it finds lies inside it, and stops when no `python3`
  runs (exit 3). `profile.sh` also runs `jq` and keeps its report in a private temp
  directory, so it alone refuses to run (exit 2) when `TMPDIR` lies inside the
  working directory, and stops when `TMPDIR` does not exist (exit 1) or `jq` is
  missing (exit 3). `audit-logs` needs none of these.

## How the auditor agents consume this

These tools are an **optional token-efficiency layer**. The audit skill degrades
gracefully — it works without them; they just save context and add memory.

- **`audit-scan` seeds Phase 0 / 0.5.** Run it once against the target codebase and
  feed the JSON to the auditor as the initial map of instructions, account
  constraints, PDAs, arithmetic, panics, and CPIs. The model then reasons about
  reachability and severity instead of grepping the tree.
- **`audit-logs` profiles an incident corpus.** In the `auditor:dnr-analyze` fork,
  where `/auditor:hunt` and `/auditor:respond` run `incident-responder`, it runs first
  on `incident_<n>/corpus*/transactions.jsonl`, and the scripts in `scripts/dnr/` run
  in its place when it is not built or reports a stale build; both give the same
  figures.
- **`audit-mem` warm-starts re-audits.** On a repeat audit of the same program,
  `warm --program-id` returns the protocol profile and invariants that `profile`
  and `invariant` recorded, with the values they replaced, and the standing
  false-positive/accepted-risk rulings with their anchors, so prior context is not
  re-derived. A ruling holds only at the commit it was made at, and for the one
  candidate it names: `check --commit --site` suppresses that candidate, ruled
  `FALSE_POSITIVE` there, while the guard's lines still hold, which spares the same commit a second ruling (a triage run again, say), and
  at any other commit reports the ruling stale, a finding to confirm and rule again
  at that commit. `put-finding` + `regressions` surface anything that was fixed and
  has since regressed.
