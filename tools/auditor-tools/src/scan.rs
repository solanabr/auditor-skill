//! Static-analysis scanner for Solana/Anchor Rust codebases.
//!
//! The walk reads each `*.rs` file and hands its bytes to a child of this binary
//! (`parse_stdin`), which lexes them with `proc-macro2` (whose lexer and drop do
//! not recurse, and whose `span-locations` feature yields real line numbers),
//! checks them for nesting and chains deeper than [`MAX_DEPTH`] and [`MAX_CHAIN`]
//! allow, then parses them with `syn` and walks the tree with a
//! [`syn::visit::Visit`] implementation to enumerate the risky surface an auditor
//! would otherwise have to find by hand. The limits are the fast path; a file the
//! parser still cannot finish ends only its child, and the scan goes on. A snippet
//! is rendered from the file's tokens, a token at a time, up to `SNIPPET_MAX`
//! characters, each token's text kept only as far as a snippet can show it, so a
//! snippet costs no more for a long literal or a long chain than for a short one.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use proc_macro2::{Delimiter, LineColumn, Spacing, Span, TokenStream, TokenTree};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::punctuated::{Pair, Punctuated};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Expr, Type};

use crate::confine::{self, is_run_dir_name, os_message, Git, MAX_FILE};

const SNIPPET_MAX: usize = 80;

/// Whether a function or method makes a cross-program call, as far as the last
/// name of the path it is called by tells: the name holds `invoke`. A fixed list
/// of names misses each one a crate adds; such names are solana-program's and
/// solana-cpi's `invoke`, `invoke_signed`, `invoke_unchecked` and
/// `invoke_signed_unchecked`; pinocchio's `cpi` module's, which adds
/// `invoke_with_bounds` and `invoke_signed_with_bounds`, 0.9's `slice_invoke` and
/// `slice_invoke_signed`, and later versions' `invoke_with_slice` and
/// `invoke_signed_with_slice`; the syscalls those end in, `sol_invoke_signed_c` and
/// `sol_invoke_signed_rust`; the helpers that build an instruction and make the
/// call, such as spl-token-2022's `invoke_transfer_checked` and
/// `invoke_transfer_checked_with_fee` and spl-transfer-hook-interface's
/// `invoke_execute`; and the methods of the instructions pinocchio-system and
/// pinocchio-token define (`Transfer { … }.invoke_signed(&signers)`) and of a
/// Codama-generated client's `…Cpi`, which adds `invoke_with_remaining_accounts` and
/// `invoke_signed_with_remaining_accounts`. Called as a method, a site's kind is
/// `method:<name>`. A name written as a raw identifier (`r#invoke`) is that name
/// (`ident_name`), and a path in parentheses (`(invoke_signed)(…)`) is that path
/// (`callee`). A function whose name only holds the word (`invoked`) is listed
/// too; a helper of another name is not. A function taken as a value is listed
/// where it is named, kind `ref:<name>` (`let cpi = invoke_signed;`), not where it
/// is called by another name (`cpi(…)`); so is any other path named so that is not
/// called there, a local such as `invoke_accounts` too.
fn is_cpi_name(name: &str) -> bool {
    name.contains("invoke")
}

/// The functions that derive a program address from seeds, by the last name of
/// the path they are called by: `find_program_address`, `try_find_program_address`
/// and `create_program_address` (solana-program's and solana-pubkey's `Pubkey`,
/// solana-address's `Address`, pinocchio's `pubkey` module), pinocchio's
/// `checked_create_program_address`, and solana-address's `derive_address`,
/// `derive_address_const`, `try_derive_address` and `derive_program_address` (the
/// first two in pinocchio-pubkey too). Each takes the seeds first.
const PDA_CALLS: [&str; 8] = [
    "find_program_address",
    "try_find_program_address",
    "create_program_address",
    "checked_create_program_address",
    "derive_address",
    "derive_address_const",
    "try_derive_address",
    "derive_program_address",
];

/// How the functions start that derive an associated token account, the program
/// address the associated-token-account program gives a wallet and a mint, by the
/// last name of the path they are called by: spl-associated-token-account's and
/// its client crate's `get_associated_token_address`,
/// `get_associated_token_address_with_program_id` and
/// `get_associated_token_address_and_bump_seed` (anchor-spl's
/// `associated_token` re-exports them), and any other named so. They take the
/// wallet, the mint and program ids, not seeds, so each argument is listed. A
/// program's own wrapper of another name is seen only where it calls one of these
/// or of `PDA_CALLS`, not where it is called.
const ATA_CALLS: &str = "get_associated_token_address";

/// The most items one file may list (sites, functions, instructions with their
/// arguments, accounts structs with their fields, PDAs); past them the file is in
/// `skipped` as listing only the first ones. Nor does it list more than its answer
/// holds, `confine::MAX_ANSWER`: past that it is in `skipped` as listing only what
/// fits, and nothing more is built.
const MAX_SITES: usize = 20_000;
const LISTS_ONLY_SOME: &str = "lists only the first 20,000 sites";
const _: () = assert!(MAX_SITES == 20_000, "LISTS_ONLY_SOME names MAX_SITES");
const LISTS_WHAT_FITS: &str = "lists only the sites that fit in 32 MiB";
const _: () = assert!(
    confine::MAX_ANSWER == 32 << 20,
    "LISTS_WHAT_FITS names MAX_ANSWER"
);

/// The most a scan's report may hold, about as it prints; past it each further
/// file is in `skipped` as not parsed.
pub const MAX_REPORT: usize = 256 << 20;

/// How long a scan may run before it parses no more: past it each further file is
/// in `skipped` as not parsed. audit-scan counts it from its own start
/// (`scan_path_until`), so the git questions `--out` asks before the scan are
/// inside it. A file started before then still has its `confine::PARSE_TIME`, and
/// a git question asked just before then up to twice `confine::GIT_TIME`, so
/// audit-scan ends within about 110 seconds, inside the two minutes Claude Code
/// gives a foreground command by default. A repository whose config includes
/// other files adds, before git's first answer, one listing of up to
/// `confine::GIT_TIME` for each config file that mentions an include, so a git
/// slow to list them can take audit-scan past that bound.
pub const SCAN_TIME: Duration = Duration::from_secs(90);

/// Group nesting (`(`, `[` and `{`) past which a file is not parsed.
pub const MAX_DEPTH: usize = 256;

/// The longest chain of tokens a file may hold before it is not parsed: the
/// tokens since the last `;`, the last `,` outside an unclosed `<` and outside a
/// closure's parameters, an attribute that starts an item, a statement or a field,
/// or the start of an item or statement after a block, counted on through every
/// group they are nested in. syn's tree nests at most one level a token along such
/// a chain.
pub const MAX_CHAIN: usize = 20_000;

/// Directory nesting below the scanned directory past which the walk does not go:
/// it holds a descriptor open for each level.
pub const MAX_WALK: usize = 128;

/// How the `CACHEDIR.TAG` file cargo writes in each target directory it makes
/// starts: the signature that the Cache Directory Tagging Specification gives
/// every such tag.
const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// How the `.rustc_info.json` file cargo writes in each target directory it builds
/// in starts: in one made before cargo's first build too (as `anchor` can make
/// `target/deploy`), where it writes no `CACHEDIR.TAG`.
const RUSTC_INFO: &[u8] = b"{\"rustc_fingerprint\":";

/// The stacks the child that parses a file runs on, the first the system grants:
/// syn's parser, the visit and the drop of a tree recurse on it, one level for
/// each level the tree nests. The first holds the deepest tree measured that
/// `MAX_DEPTH` and `MAX_CHAIN` let through several times over (20,000 nested
/// `break` need more than 64 MiB and less than 128); the second, for a system that
/// grants no more, holds any tree real code nests. A tree deeper than its stack
/// ends the child, and the file is skipped.
const STACKS: [usize; 2] = [512 << 20, 64 << 20];

/// Top-level scan report — serialized to a single JSON object.
#[derive(Debug, Serialize, Deserialize)]
pub struct ScanReport {
    pub root: String,
    pub files_scanned: usize,
    pub instructions: Vec<Instruction>,
    pub accounts_structs: Vec<AccountsStruct>,
    pub pdas: Vec<Pda>,
    pub arithmetic_sites: Vec<ArithmeticSite>,
    pub panic_sites: Vec<PanicSite>,
    pub unsafe_blocks: Vec<UnsafeBlock>,
    pub cpi_sites: Vec<CpiSite>,
    pub remaining_accounts_sites: Vec<RemainingAccountsSite>,
    pub functions: Vec<FunctionDef>,
    /// Workflows read by the `--workflows` pass (empty without it): each
    /// `.github/workflows/*.yml` and `*.yaml` as trigger → job → step facts.
    pub workflows: Vec<crate::workflow::Workflow>,
    /// Every symbolic link the walk did not follow, every directory it did not
    /// enter, every `*.rs` file it did not parse, and every file a parsed one
    /// brings in that it does not parse, with the reason.
    pub skipped: Vec<Skipped>,
    /// The files a parsed file brings in, as the child reports them for the walk
    /// to place (`Scan::file`); never printed, as the walk empties it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub brought_in: Vec<BroughtIn>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Skipped {
    pub file: String,
    pub reason: String,
}

/// A file a parsed file brings in, which rustc compiles as part of it: the one a
/// `#[path = "…"]` attribute names for a module declared without a body (`#[path
/// = "cpi.inc"] mod cpi;`, a `path = "…"` in a `#[cfg_attr(…)]` too), the one
/// `include!` names (`include!("more.in")`), or the one a plain `mod x;` finds by
/// its name. The walk lists it in `skipped` unless it parses it (`unparsed`), and
/// a plain `mod`'s only where it did not enter the directory (`Scan::unentered`).
#[derive(Debug, Serialize, Deserialize)]
pub struct BroughtIn {
    pub line: usize,
    /// `#[path]`, `include!` or, for a plain `mod x;`, `mod` (`PLAIN_MOD`).
    pub by: String,
    /// The path written, or a plain `mod`'s name; none for an `include!` of
    /// something other than a string literal, such as `concat!(env!("OUT_DIR"),
    /// "/gen.rs")`.
    pub name: Option<String>,
    /// For `#[path]` and a plain `mod`, the inline modules around it, outermost
    /// first, each as the directory it adds: the value of its own `#[path]`, or
    /// else its name.
    pub within: Vec<String>,
}

/// `BroughtIn::by` of a module declared without a body or a `#[path]` that always
/// applies, whose file rustc finds by the module's name.
const PLAIN_MOD: &str = "mod";

#[derive(Debug, Serialize, Deserialize)]
pub struct Arg {
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Instruction {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub args: Vec<Arg>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountsStruct {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub fields: Vec<AccountField>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountField {
    pub name: String,
    pub ty: String,
    /// True when the field type is Anchor's `UncheckedAccount` (manual validation required).
    pub unchecked: bool,
    pub constraints: AccountConstraints,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountConstraints {
    pub init: bool,
    pub init_if_needed: bool,
    #[serde(rename = "mut")]
    pub is_mut: bool,
    pub signer: bool,
    pub has_one: Vec<String>,
    pub seeds: Vec<String>,
    pub bump: bool,
    pub close: Option<String>,
    pub owner: Option<String>,
    pub token: bool,
    pub associated_token: bool,
    pub realloc: bool,
    pub raw: String,
}

/// A program address derived from seeds: an Accounts field's `seeds = [...]`
/// constraint (kind `seeds`), or a call to one of `PDA_CALLS` or `ATA_CALLS`
/// (kind: the function's name; `struct` and `field` are then empty).
#[derive(Debug, Serialize, Deserialize)]
pub struct Pda {
    #[serde(rename = "struct")]
    pub struct_name: String,
    pub field: String,
    pub kind: String,
    pub seeds: Vec<String>,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ArithmeticSite {
    pub file: String,
    pub line: usize,
    pub op: String,
    pub snippet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PanicSite {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub snippet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UnsafeBlock {
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CpiSite {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub snippet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RemainingAccountsSite {
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FunctionDef {
    pub name: String,
    pub file: String,
    pub line: usize,
    #[serde(rename = "pub")]
    pub is_pub: bool,
}

impl ScanReport {
    /// How many entries name their file: the report spells its name in each.
    fn items(&self) -> usize {
        self.instructions.len()
            + self.accounts_structs.len()
            + self.pdas.len()
            + self.arithmetic_sites.len()
            + self.panic_sites.len()
            + self.unsafe_blocks.len()
            + self.cpi_sites.len()
            + self.remaining_accounts_sites.len()
            + self.functions.len()
            + self.skipped.len()
    }

    /// Adds the report of one file, made with the file named `""`, under `label`.
    fn absorb(&mut self, one: ScanReport, label: &str) {
        self.files_scanned += one.files_scanned;
        relabel(&mut self.instructions, one.instructions, label, |x| {
            &mut x.file
        });
        relabel(
            &mut self.accounts_structs,
            one.accounts_structs,
            label,
            |x| &mut x.file,
        );
        relabel(&mut self.pdas, one.pdas, label, |x| &mut x.file);
        relabel(
            &mut self.arithmetic_sites,
            one.arithmetic_sites,
            label,
            |x| &mut x.file,
        );
        relabel(&mut self.panic_sites, one.panic_sites, label, |x| {
            &mut x.file
        });
        relabel(&mut self.unsafe_blocks, one.unsafe_blocks, label, |x| {
            &mut x.file
        });
        relabel(&mut self.cpi_sites, one.cpi_sites, label, |x| &mut x.file);
        relabel(
            &mut self.remaining_accounts_sites,
            one.remaining_accounts_sites,
            label,
            |x| &mut x.file,
        );
        relabel(&mut self.functions, one.functions, label, |x| &mut x.file);
        relabel(&mut self.skipped, one.skipped, label, |x| &mut x.file);
    }

    fn new(root: String, files_scanned: usize) -> Self {
        Self {
            root,
            files_scanned,
            instructions: Vec::new(),
            accounts_structs: Vec::new(),
            pdas: Vec::new(),
            arithmetic_sites: Vec::new(),
            panic_sites: Vec::new(),
            unsafe_blocks: Vec::new(),
            cpi_sites: Vec::new(),
            remaining_accounts_sites: Vec::new(),
            functions: Vec::new(),
            workflows: Vec::new(),
            skipped: Vec::new(),
            brought_in: Vec::new(),
        }
    }
}

/// `from` added to `into`, each item's file (`file` finds it) named `label`.
fn relabel<T>(into: &mut Vec<T>, from: Vec<T>, label: &str, file: fn(&mut T) -> &mut String) {
    into.extend(from.into_iter().map(|mut item| {
        *file(&mut item) = label.to_string();
        item
    }));
}

/// Scan every `*.rs` file under the directory `root`, a path relative to the
/// working directory, returning one merged report, the files parsed in a child of
/// this binary started by the path it runs from (`confine::Parser`), each given
/// `confine::PARSE_TIME`, for `SCAN_TIME` in all.
pub fn scan_path(root: &Path) -> io::Result<ScanReport> {
    scan_path_until(root, Instant::now().checked_add(SCAN_TIME))
}

/// `scan_path`, handing no file to the child once `until` has passed (never, for
/// `None`). audit-scan passes `SCAN_TIME` from its own start, so what it asks git
/// about `--out` before the scan counts in that time.
pub fn scan_path_until(root: &Path, until: Option<Instant>) -> io::Result<ScanReport> {
    let mut parser = confine::Parser::new(&confine::own_exe()?);
    Ok(scan_until(root, MAX_REPORT, until, &mut |bytes| {
        parser.parse(bytes, confine::PARSE_TIME)
    }))
}

/// Scan every `*.rs` file under the directory `root`, each file's bytes handed to
/// `parse`, which gives the report of that one file as `parse_stdin` answers it,
/// or `None` when the parser could not finish. The report holds about `cap` bytes
/// at most: the file that would take it past them, and each file after it, is in
/// `skipped` as not parsed. No file is handed to `parse` once the scan has run for
/// `time`: each is in `skipped` as not parsed.
///
/// The walk opens each directory from its parent's descriptor without following a
/// link, so a name swapped for a link while it runs is not entered, and reads only
/// regular files of at most 4 MiB with one name (in default mode, a `*.rs` file
/// with more under the first name it meets, `Scan::file`), each opened the same
/// way. Every
/// link it meets, every directory nested more than `MAX_WALK` levels down, and
/// every `*.rs` file it does not parse (not regular, too large, unreadable, not
/// UTF-8, nested or chained too deeply, not Rust that `syn` parses, one the parser
/// could not finish, or one past the report's cap or the scan's time) is listed in
/// `skipped`, and so is every file a parsed one brings in by `#[path]` or
/// `include!` that the walk does not parse (`unparsed`; one that lies where the
/// walk would parse it, once the walk is done, `Scan::unreached`), and every file
/// a plain `mod` may find in a directory the walk did not enter. Directories
/// named `.git` and `node_modules` below `root` are pruned, and so is one named
/// `target` that cargo has built in (`cargo_built`), and, when `root` is the
/// working directory, the run directories and the store an audit made in it
/// (`Scan::own_output`), each listed in `skipped` too. Entries are visited in byte
/// order of their names.
pub fn scan_path_with(
    root: &Path,
    cap: usize,
    time: Duration,
    parse: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
) -> ScanReport {
    scan_until(root, cap, Instant::now().checked_add(time), parse)
}

/// `scan_path_with`, handing no file to `parse` once `until` has passed (never,
/// for `None`).
fn scan_until(
    root: &Path,
    cap: usize,
    until: Option<Instant>,
    parse: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
) -> ScanReport {
    let mut scan = Scan {
        report: ScanReport::new(root.display().to_string(), 0),
        root: root.to_path_buf(),
        top: root == Path::new("."),
        parse,
        size: 0,
        cap,
        full: false,
        until,
        git: None,
        parsed: HashSet::new(),
        listed: HashSet::new(),
        entered: HashSet::new(),
        reachable: Vec::new(),
        names: HashMap::new(),
    };
    match open_root(root) {
        Ok(dir) => scan.dir(&dir, root, 0),
        Err(e) => scan.skip(root, format!("cannot be read: {}", os_message(&e))),
    }
    scan.unreached();
    scan.report
}

/// The directory to scan, each name on its way opened from the one before
/// without following a link.
pub(crate) fn open_root(root: &Path) -> io::Result<OwnedFd> {
    let mut dir = confine::open_dir(libc::AT_FDCWD, b".")?;
    if root != Path::new(".") {
        for part in root.as_os_str().as_bytes().split(|&c| c == b'/') {
            dir = confine::open_dir(dir.as_raw_fd(), part)?;
        }
    }
    Ok(dir)
}

/// A scan under way: the report so far, whether the root is the working
/// directory, what parses a file, the report's size, about as it prints, against
/// its cap, when it parses no more (never, when that is past what an `Instant`
/// holds), git in the working directory, found on first use (`own_output`;
/// `Some(None)` when the working directory cannot be resolved, and once git has
/// not answered), each file parsed, each path listed in `skipped` and each
/// directory entered so far, as `folded` gives them, the files parsed ones
/// bring in, listed once the walk is done (`unreached`), and the first name met
/// of each `*.rs` file with more than one, by its device and inode (`file`).
struct Scan<'p> {
    report: ScanReport,
    root: PathBuf,
    top: bool,
    parse: &'p mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    size: usize,
    cap: usize,
    full: bool,
    until: Option<Instant>,
    git: Option<Option<Git>>,
    parsed: HashSet<PathBuf>,
    listed: HashSet<PathBuf>,
    entered: HashSet<PathBuf>,
    reachable: Vec<Reachable>,
    names: HashMap<(u64, u64), String>,
}

impl Scan<'_> {
    /// Whether `name`, a directory directly in the working directory (a run
    /// directory's name, or `.audit-memory`), is an audit's own output: it holds
    /// the mark `rundir.sh new` and `audit-mem init` write first, a `.gitignore` of
    /// exactly `*`, and no repository tracks it in any letter case, as
    /// confine.sh's `confine_tracked` asks (`Some(true)`); or it holds the mark and
    /// git cannot answer for it (`Some(false)`). git is asked only about a
    /// directory with the mark, and only while the scan has time (`None` once it
    /// is spent); once git has not answered, it is asked no more, so each such
    /// directory after it is `Some(false)` too.
    fn own_output(&mut self, name: &[u8]) -> Option<bool> {
        if !confine::ignores_all(&Path::new(OsStr::from_bytes(name)).join(".gitignore"))
            || self.spent()
        {
            return None;
        }
        let found = self
            .git
            .get_or_insert_with(|| confine::working_tree().ok().map(|wt| Git::new(&wt)));
        let Some(git) = found.as_mut() else {
            return Some(false);
        };
        let listed = match git.need() {
            Ok(()) => git.tracked(&[name]),
            Err(_) => None,
        };
        match listed {
            Some(listed) => listed.is_empty().then_some(true),
            None => {
                self.git = Some(None);
                Some(false)
            }
        }
    }

    /// Whether the scan has run for its time.
    fn spent(&self) -> bool {
        self.until.is_some_and(|until| Instant::now() >= until)
    }

    fn skip(&mut self, path: &Path, reason: impl Into<String>) {
        self.listed.insert(folded(path));
        self.report.skipped.push(Skipped {
            file: path.display().to_string(),
            reason: reason.into(),
        });
    }

    /// Each file a parsed one brings in, once the walk is done: in `skipped`, with
    /// why (`Reachable::entry`), at each place rustc may find it that the walk did
    /// not parse there (`placed`). When there is none, and the walk parsed the file
    /// at no place, the first place where rustc finds no file is listed. One a plain
    /// `mod` brings in is listed as `unentered` says.
    fn unreached(&mut self) {
        let base = lexical(&self.root);
        for r in std::mem::take(&mut self.reachable) {
            if r.plain {
                let mut entries = self.unentered(&base, &r);
                self.report.skipped.append(&mut entries);
                continue;
            }
            let mut parsed = false;
            let mut absent = None;
            let mut entries = Vec::new();
            for p in &r.places {
                match self.placed(&base, p) {
                    Placed::Parsed => parsed = true,
                    Placed::Unparsed(why) => entries.push(r.entry(p, &why)),
                    Placed::Absent(why) => {
                        absent.get_or_insert_with(|| r.entry(p, &why));
                    }
                }
            }
            if entries.is_empty() && !parsed {
                entries.extend(absent);
            }
            self.report.skipped.append(&mut entries);
        }
    }

    /// The entries of a file a plain `mod` brings in: each place it may lie in that
    /// is in a directory the walk did not enter. Its places come in twos, `<name>.rs`
    /// and `<name>/mod.rs` of one directory; rustc takes one of the two, so none is
    /// listed for a directory where the walk parsed either. Nor is a place where the
    /// walk found no file: a module may be one a `cfg` leaves out.
    fn unentered(&self, base: &Path, r: &Reachable) -> Vec<Skipped> {
        let mut entries = Vec::new();
        for two in r.places.chunks(2) {
            let found: Vec<Placed> = two.iter().map(|p| self.placed(base, p)).collect();
            let parsed = two.iter().zip(&found).any(|(p, placed)| {
                matches!(placed, Placed::Parsed) && self.parsed.contains(&folded(&p.at))
            });
            if parsed {
                continue;
            }
            for (p, placed) in two.iter().zip(found) {
                match placed {
                    Placed::Unparsed(why) if why != NOT_FOUND => entries.push(r.entry(p, &why)),
                    _ => {}
                }
            }
        }
        entries
    }

    /// What the walk tells of `p`, a place rustc may find a brought-in file in,
    /// under the root `base` (as `lexical` gives it): that it parsed the file there
    /// or listed it itself (`Parsed`); that rustc may compile a file there that it
    /// did not parse (`Unparsed`), with why; or that rustc finds no file there
    /// (`Absent`), with why. A `..` out of a directory the walk entered leads where
    /// `lexical` says; one out of a directory the walk cannot tell of (`unknown`),
    /// such as a link, may lead anywhere, and one out of a directory it did not
    /// find leads nowhere.
    fn placed(&self, base: &Path, p: &Place) -> Placed {
        if let Err(d) = lexical_until(&p.written, |d| !self.walked(base, d)) {
            let shown = shown_at(&self.root, base, &d);
            return if self.unknown(base, &d) {
                Placed::Unparsed(leaves(&shown, true))
            } else {
                Placed::Absent(leaves(&shown, false))
            };
        }
        match p.kind {
            PlaceKind::Outside => Placed::Unparsed(OUTSIDE.to_string()),
            PlaceKind::NotRs => match p.at.parent() {
                Some(dir) if !self.walked(base, dir) && !self.unknown(base, dir) => {
                    Placed::Absent(NOT_RS.to_string())
                }
                _ => Placed::Unparsed(NOT_RS.to_string()),
            },
            PlaceKind::Rs => {
                let at = folded(&p.at);
                if self.parsed.contains(&at) || self.listed.contains(&at) {
                    Placed::Parsed
                } else if p
                    .at
                    .ancestors()
                    .skip(1)
                    .any(|d| self.listed.contains(&folded(d)))
                {
                    Placed::Unparsed(UNENTERED.to_string())
                } else if p.at.as_os_str().is_ascii() {
                    Placed::Absent(NOT_FOUND.to_string())
                } else {
                    Placed::Unparsed(NOT_FOUND.to_string())
                }
            }
        }
    }

    /// Whether the walk entered the directory `d` (as `lexical` gives it), or
    /// opened it on its way to the root `base`: a directory, not a link, so a `..`
    /// out of it leads where `lexical` says. Its letters may be in any case, as a
    /// filesystem that ignores case opens it.
    fn walked(&self, base: &Path, d: &Path) -> bool {
        let d = folded(d);
        self.entered.contains(&d) || folded(base).starts_with(&d)
    }

    /// Whether the walk cannot tell what `d` (as `lexical` gives it), a directory
    /// it did not enter, is: one outside the root `base`, one in or below a path it
    /// lists in `skipped` (a link, or a directory it prunes or could not read), or
    /// one with a byte outside ASCII in its name, which another spelling of a
    /// directory the walk did enter may open.
    fn unknown(&self, base: &Path, d: &Path) -> bool {
        !inside(base, d)
            || !d.as_os_str().is_ascii()
            || d.ancestors().any(|a| self.listed.contains(&folded(a)))
    }

    /// The entries of the directory `dir`, named `path`, `depth` levels below the
    /// root.
    fn dir(&mut self, dir: &OwnedFd, path: &Path, depth: usize) {
        let names = match confine::names(dir) {
            Ok(names) => names,
            Err(e) => return self.skip(path, format!("cannot be read: {}", os_message(&e))),
        };
        self.entered.insert(folded(path));
        for name in names {
            let child = path.join(OsStr::from_bytes(&name));
            let kind = match confine::kind_at(dir.as_raw_fd(), &name) {
                Ok(kind) => kind,
                Err(e) => {
                    self.skip(&child, format!("cannot be read: {}", os_message(&e)));
                    continue;
                }
            };
            match kind {
                libc::S_IFLNK => self.skip(&child, "a symbolic link, not followed"),
                libc::S_IFDIR => self.subdir(dir, &name, &child, depth + 1),
                _ if !name.ends_with(b".rs") => {}
                libc::S_IFREG => self.file(dir, &name, &child),
                _ => self.skip(&child, "not a regular file"),
            }
        }
    }

    /// A directory in `dir`. git's own directory and installed packages, by their
    /// names, are not entered, nor is cargo's build output, a `target` directory
    /// cargo has built in (`cargo_built`); nor, when the root is the working
    /// directory, are the run directories and the store an audit made in it
    /// (`own_output`), a run directory git cannot answer for among them, so that
    /// the PoC code in one is not reported as the target's. Each is in `skipped`,
    /// with why.
    fn subdir(&mut self, dir: &OwnedFd, name: &[u8], path: &Path, depth: usize) {
        let pruned = match name {
            b".git" => Some("a .git/ directory (git's own), not scanned"),
            b"node_modules" => Some("a node_modules/ directory (installed packages), not scanned"),
            b".audit-memory" if self.top && depth == 1 => (self.own_output(name) == Some(true))
                .then_some(
                    "the audit-mem store (a .gitignore of * and nothing tracked), not scanned",
                ),
            _ if self.top && depth == 1 && is_run_dir_name(name) => match self.own_output(name) {
                Some(true) => {
                    Some("a run directory (a .gitignore of * and nothing tracked), not scanned")
                }
                Some(false) => Some(
                    "a run directory (a .gitignore of *, and git cannot tell whether it is \
                     tracked), not scanned",
                ),
                None => None,
            },
            _ => None,
        };
        if let Some(why) = pruned {
            return self.skip(path, why);
        }
        if depth > MAX_WALK {
            return self.skip(path, "nested too deeply to walk");
        }
        match confine::open_dir(dir.as_raw_fd(), name) {
            Ok(sub) if name == b"target" && cargo_built(&sub) => self.skip(
                path,
                "a target/ directory cargo built in (it holds CACHEDIR.TAG or .rustc_info.json), not scanned",
            ),
            Ok(sub) => self.dir(&sub, path, depth),
            Err(e) => match confine::kind_at(dir.as_raw_fd(), name) {
                Ok(libc::S_IFLNK) => self.skip(path, "a symbolic link, not followed"),
                _ => self.skip(path, format!("cannot be read: {}", os_message(&e))),
            },
        }
    }

    /// A `*.rs` file, its bytes parsed by `parse`, its report added under its path
    /// while the report has room for it and the scan has time. A file with more
    /// than one name is parsed, in default mode, under the first name the walk
    /// meets, each later one listed as another name of it; strict mode parses
    /// none of its names.
    fn file(&mut self, dir: &OwnedFd, name: &[u8], path: &Path) {
        const FULL: &str = "not parsed: the report is full";
        const SPENT: &str = "not parsed: the scan's time is spent";
        if self.full {
            return self.skip(path, FULL);
        }
        if self.spent() {
            return self.skip(path, SPENT);
        }
        let strict = confine::strict();
        let names = &mut self.names;
        let one = read_once(dir.as_raw_fd(), name, &mut |id| {
            if strict {
                return Err(SECOND_NAME.to_string());
            }
            match names.entry(id) {
                Entry::Occupied(first) => Err(format!("another name of {}", first.get())),
                Entry::Vacant(first) => {
                    first.insert(path.display().to_string());
                    Ok(())
                }
            }
        })
        .and_then(|bytes| {
            (self.parse)(&bytes)
                .and_then(|out| Some((out.len(), serde_json::from_slice::<ScanReport>(&out).ok()?)))
                .ok_or_else(|| "the parser could not finish".to_string())
        });
        match one {
            Ok((len, mut one)) => {
                let label = path.display().to_string();
                let shown = serde_json::to_string(&label)
                    .map_or(label.len(), |j| confine::json_text(j).len());
                // Each file it brings in that is not parsed prints as an entry of its
                // own, not as the child gives it, so it counts as it prints; one
                // listed once the walk is done counts as the most it may print.
                let more: Vec<Brought> = std::mem::take(&mut one.brought_in)
                    .iter()
                    .map(|b| unparsed(&self.root, path, b))
                    .collect();
                let size = more.iter().fold(
                    len.saturating_add(one.items().saturating_mul(shown)),
                    |size, b| size.saturating_add(b.size()),
                );
                if self.size.saturating_add(size) > self.cap {
                    self.full = true;
                    return self.skip(path, FULL);
                }
                self.size += size;
                self.parsed.insert(folded(path));
                self.report.absorb(one, &label);
                for b in more {
                    match b {
                        Brought::Listed(s) => self.report.skipped.push(s),
                        Brought::Reachable(r) => self.reachable.push(r),
                    }
                }
            }
            Err(reason) => self.skip(path, reason),
        }
    }
}

/// A file a parsed one brings in, as the walk lists it (`unparsed`).
enum Brought {
    /// In `skipped` as it is, whatever the walk finds.
    Listed(Skipped),
    /// One listed once the walk is done, by what it found (`Scan::unreached`).
    Reachable(Reachable),
}

/// A file a parsed one brings in by a name written, brought in `by`, at each of
/// the `places` rustc may find it (`unparsed`), and whether a plain `mod` does
/// (`Scan::unentered`).
struct Reachable {
    places: Vec<Place>,
    by: String,
    plain: bool,
}

/// A place rustc may find a brought-in file in: `at` as `lexical` gives it,
/// shown as `file`, the path as written (`written`, read again once the walk is
/// done for the directories its `..`s leave), the longest any of those may show,
/// when a `..` leaves one (`climbs`), and what `at` is to the walk.
struct Place {
    at: PathBuf,
    file: String,
    written: PathBuf,
    climbs: Option<String>,
    kind: PlaceKind,
}

/// What a place is to the walk: a `*.rs` inside the root, which it parses where
/// it finds it, a file not named `*.rs`, or a `*.rs` outside the root.
enum PlaceKind {
    Rs,
    NotRs,
    Outside,
}

/// What the walk tells of a place (`Scan::placed`).
enum Placed {
    Parsed,
    Unparsed(String),
    Absent(String),
}

/// Why the walk did not parse a brought-in file: a directory on its way is in
/// `skipped` (one the walk prunes, a link, one it could not read or nested too
/// deeply), no such file was there, it is not named `*.rs`, or it lies outside
/// the root.
const UNENTERED: &str = "in a directory the walk did not enter";
const NOT_FOUND: &str = "the walk found no such file";
const NOT_RS: &str = "not named *.rs";
const OUTSIDE: &str = "outside the directory scanned";

/// Why the walk did not parse a brought-in file whose path leaves `dir` by `..`:
/// the walk did not enter `dir`, which may be a link, so the file may lie
/// elsewhere (`unknown`), or it found no such directory.
fn leaves(dir: &str, unknown: bool) -> String {
    if unknown {
        format!(
            "its path leaves {dir} by .., a directory the walk did not enter, so rustc may find \
             the file elsewhere"
        )
    } else {
        format!("its path leaves {dir} by .., a directory the walk did not find")
    }
}

impl Reachable {
    fn entry(&self, p: &Place, why: &str) -> Skipped {
        Skipped {
            file: p.file.clone(),
            reason: format!("not parsed: {why}; {}", self.by),
        }
    }
}

impl Brought {
    /// The most its entries in `skipped` take as they print: for each place, the
    /// longest entry it may get.
    fn size(&self) -> usize {
        let printed = |s: &Skipped| crate::workflow::printed_size(s, false, 0);
        match self {
            Brought::Listed(s) => printed(s),
            Brought::Reachable(r) => r.places.iter().fold(0, |size, p| {
                let whys = match p.kind {
                    PlaceKind::Rs => vec![UNENTERED.to_string(), NOT_FOUND.to_string()],
                    PlaceKind::NotRs => vec![NOT_RS.to_string()],
                    PlaceKind::Outside => vec![OUTSIDE.to_string()],
                };
                let most = whys
                    .into_iter()
                    .chain(
                        p.climbs
                            .iter()
                            .flat_map(|dir| [leaves(dir, true), leaves(dir, false)]),
                    )
                    .map(|why| printed(&r.entry(p, &why)))
                    .max()
                    .unwrap_or(0);
                size.saturating_add(most)
            }),
        }
    }
}

/// A file that `path`, a file the walk parsed under `root`, brings in (`b`), as
/// the walk lists it: for an `include!` of a name that is not a string literal,
/// which names no file to place, `path` itself; else by each place rustc may find
/// it (`Reachable`). That is from the directory of `path`, and for a `#[path]`
/// inside inline modules, or a plain `mod` anywhere (`<name>.rs`, then
/// `<name>/mod.rs`), from there through the modules' directories, below one
/// named for `path` unless rustc takes `path` for a mod.rs, as it takes a
/// `mod.rs`, a crate's root of any name and a file a `#[path]` brings in. The walk
/// cannot tell the last two, so for a file not named `mod.rs` it tries both
/// places: first a crate root's for a `lib.rs` or `main.rs`, and a module file's
/// for any other. `.` and `..` are taken as written (`lexical_until`), no link is
/// followed, and nothing is opened.
fn unparsed(root: &Path, path: &Path, b: &BroughtIn) -> Brought {
    let by = format!(
        "{} brings it in ({}, line {})",
        path.display(),
        b.by,
        b.line
    );
    let Some(name) = &b.name else {
        return Brought::Listed(Skipped {
            file: path.display().to_string(),
            reason: format!(
                "brings in a file it names with no string literal ({}, line {}), which is not parsed",
                b.by, b.line
            ),
        });
    };
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let plain = b.by == PLAIN_MOD;
    let dirs = if b.within.is_empty() && !plain {
        vec![dir]
    } else {
        let mut stem = dir.clone();
        stem.extend(path.file_stem());
        stem.extend(&b.within);
        let mut beside = dir;
        beside.extend(&b.within);
        match path.file_name().map(OsStr::as_bytes) {
            Some(b"mod.rs") => vec![beside],
            Some(b"lib.rs" | b"main.rs") => vec![beside, stem],
            _ => vec![stem, beside],
        }
    };
    let base = lexical(root);
    let mut places = Vec::new();
    for d in &dirs {
        if plain {
            places.push(place_of(root, &base, &d.join(format!("{name}.rs"))));
            places.push(place_of(root, &base, &d.join(name).join("mod.rs")));
        } else {
            places.push(place_of(root, &base, &d.join(name)));
        }
    }
    Brought::Reachable(Reachable { places, by, plain })
}

/// The place `written` names, for the root `root` (`base` as `lexical` gives it).
fn place_of(root: &Path, base: &Path, written: &Path) -> Place {
    let mut climbs = None;
    let (Ok(at) | Err(at)) = lexical_until(written, |_| {
        // A directory a `..` leaves shows as part of `root` and `written` at most.
        climbs.get_or_insert_with(|| format!("{}/{}", root.display(), written.display()));
        false
    });
    let kind = if !at
        .file_name()
        .is_some_and(|n| n.as_bytes().ends_with(b".rs"))
    {
        PlaceKind::NotRs
    } else if !inside(base, &at) {
        PlaceKind::Outside
    } else {
        PlaceKind::Rs
    };
    Place {
        file: shown_at(root, base, &at),
        at,
        written: written.to_path_buf(),
        climbs,
        kind,
    }
}

/// Whether `at`, as `lexical` gives it, lies inside the root `base`.
fn inside(base: &Path, at: &Path) -> bool {
    at.is_relative() && !at.starts_with("..") && at.starts_with(base)
}

/// `at`, as `lexical` gives it, as the walk names it: below the root as given,
/// `root`, when it lies inside it (`base`), else as it is.
fn shown_at(root: &Path, base: &Path, at: &Path) -> String {
    match at.strip_prefix(base) {
        Ok(rest) if inside(base, at) => root.join(rest),
        _ => at.to_path_buf(),
    }
    .display()
    .to_string()
}

/// `path` as `lexical` gives it, `Ok`; or, at the first directory a `..` in it
/// leaves for which `stop` is true, that directory as it is then, `Err`. Each is
/// handed to `stop` in turn and none is kept.
fn lexical_until(path: &Path, mut stop: impl FnMut(&Path) -> bool) -> Result<PathBuf, PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(out.components().next_back(), Some(Component::Normal(_))) =>
            {
                if stop(&out) {
                    return Err(out);
                }
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

/// `path` with each `.` left out and each `..` taking off the name before it,
/// while there is one; a `..` past the start is kept.
fn lexical(path: &Path) -> PathBuf {
    let (Ok(out) | Err(out)) = lexical_until(path, |_| false);
    out
}

/// `path` as `lexical` gives it, each ASCII letter in lower case: the walk keeps
/// and compares paths so, as a filesystem that ignores case opens them.
fn folded(path: &Path) -> PathBuf {
    let mut bytes = lexical(path).into_os_string().into_vec();
    bytes.make_ascii_lowercase();
    PathBuf::from(OsString::from_vec(bytes))
}

/// Whether cargo has built in the directory `dir`: it holds the `CACHEDIR.TAG`
/// cargo writes in a target directory it makes, or the `.rustc_info.json` it
/// writes in each one it builds in.
fn cargo_built(dir: &OwnedFd) -> bool {
    file_starts_with(dir, b"CACHEDIR.TAG", CACHEDIR_TAG)
        || file_starts_with(dir, b".rustc_info.json", RUSTC_INFO)
}

/// Whether `name` in the directory `dir` is a regular file, opened without
/// following a link or blocking on a FIFO, that starts with `start`.
fn file_starts_with(dir: &OwnedFd, name: &[u8], start: &[u8]) -> bool {
    let Ok(file) = confine::open_file(dir.as_raw_fd(), name) else {
        return false;
    };
    let mut head = Vec::new();
    file.metadata().is_ok_and(|md| md.file_type().is_file())
        && file.take(start.len() as u64).read_to_end(&mut head).is_ok()
        && head == start
}

/// Why a file with more than one name is not read.
const SECOND_NAME: &str = "has more than one name (a hard link)";

/// A file's bytes: a regular file with one name (a second name could be a
/// file outside the tree) of at most 4 MiB, opened from its directory without
/// following a link or blocking on a FIFO.
pub(crate) fn read_bytes(dir: RawFd, name: &[u8]) -> Result<Vec<u8>, String> {
    read_once(dir, name, &mut |_| Err(SECOND_NAME.to_string()))
}

/// `read_bytes`, with `second` deciding, by the file's device and inode, whether
/// a file with more than one name is read: `Err` says why not.
fn read_once(
    dir: RawFd,
    name: &[u8],
    second: &mut dyn FnMut((u64, u64)) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let unreadable = |e: io::Error| format!("cannot be read: {}", os_message(&e));
    let file = confine::open_file(dir, name).map_err(unreadable)?;
    let md = file.metadata().map_err(unreadable)?;
    if !md.file_type().is_file() {
        return Err("not a regular file".to_string());
    }
    if md.nlink() != 1 {
        second((md.dev(), md.ino()))?;
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if md.len() > MAX_FILE || bytes.len() as u64 > MAX_FILE {
        return Err("larger than 4 MiB".to_string());
    }
    Ok(bytes)
}

/// audit-scan started as its own child to parse files (`confine::PARSE_STDIN`):
/// each file's bytes, at most `MAX_FILE`, come on stdin as a frame (their length
/// in 8 bytes, little-endian, then the bytes), and the report of that one file goes
/// to stdout the same way, as JSON with the file named `""` for the parent to name.
/// It reads and writes nothing else, and ends at the end of its stdin. Each file is
/// scanned on a thread of its own, on the first of `STACKS` the system grants: a
/// tree deeper than that ends this process, and only that file is skipped. Each
/// file may use twice `confine::PARSE_TIME` of CPU (`parse_frames`).
pub fn parse_stdin() -> io::Result<()> {
    parse_frames(
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        confine::PARSE_TIME * 2,
    )
}

/// `parse_stdin`, from `input` to `output`, each file given `cpu`: before each
/// frame is read, this process's CPU limit is set to the CPU it has used so far and
/// `cpu` more (`confine::limit_cpu`), so a child whose parent is gone, with no one
/// left to kill it, dies once one file has used that.
pub fn parse_frames(input: &mut dyn Read, output: &mut dyn Write, cpu: Duration) -> io::Result<()> {
    loop {
        confine::limit_cpu(cpu)?;
        let mut head = [0u8; 8];
        if input.read(&mut head[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut head[1..])?;
        let len = u64::from_le_bytes(head);
        if len > MAX_FILE {
            return Err(io::Error::other("a file larger than 4 MiB"));
        }
        let mut bytes = vec![0u8; len as usize];
        input.read_exact(&mut bytes)?;
        let json = serde_json::to_vec(&on_stack(bytes.into())?).map_err(io::Error::other)?;
        output.write_all(&(json.len() as u64).to_le_bytes())?;
        output.write_all(&json)?;
        output.flush()?;
    }
}

/// The report of one file's bytes (`one_file`), made on a thread of its own, on
/// the first of `STACKS` the system grants.
fn on_stack(bytes: Arc<[u8]>) -> io::Result<ScanReport> {
    let mut refused = None;
    for stack in STACKS {
        let bytes = Arc::clone(&bytes);
        match std::thread::Builder::new()
            .name("audit-scan".into())
            .stack_size(stack)
            .spawn(move || one_file(&bytes))
        {
            Ok(scan) => {
                return scan
                    .join()
                    .map_err(|_| io::Error::other("the parser stopped"))
            }
            Err(e) => refused = Some(e),
        }
    }
    Err(refused.unwrap_or_else(|| io::Error::other("no stack to parse on")))
}

/// The report of one file's bytes, the file named `""`: parsed, or skipped with
/// why.
fn one_file(bytes: &[u8]) -> ScanReport {
    let mut report = ScanReport::new(String::new(), 0);
    let parsed = if bytes.len() as u64 > MAX_FILE {
        Err("larger than 4 MiB".to_string())
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| "not UTF-8".to_string())
            .and_then(parse)
    };
    match parsed {
        Ok((ast, tokens)) => {
            report.files_scanned = 1;
            let mut visitor = FileVisitor::new("", &tokens);
            visitor.visit_file(&ast);
            visitor.drain_into(&mut report);
        }
        Err(reason) => report.skipped.push(Skipped {
            file: String::new(),
            reason,
        }),
    }
    report
}

/// A source's syntax tree and its tokens, laid out for snippets, as
/// `syn::parse_file` reads it (a byte order mark and a `#!` line left out), or why
/// it is not parsed. syn's parser, the visit and the drop of the tree recurse once
/// for each level the tree nests, so a file whose tokens could nest it deeper than
/// the scan's stack holds (`Tokens::lay_out`) is not handed to syn.
fn parse(source: &str) -> Result<(syn::File, Tokens), String> {
    let (shebang, content) = split_shebang(source);
    let stream: TokenStream = content
        .parse()
        .map_err(|_| "does not parse as Rust".to_string())?;
    let tokens = Tokens::lay_out(stream.clone())
        .ok_or_else(|| "nested or chained too deeply to parse".to_string())?;
    let mut file: syn::File =
        syn::parse2(stream).map_err(|_| "does not parse as Rust".to_string())?;
    file.shebang = shebang;
    Ok((file, tokens))
}

/// The `#!` line `syn::parse_file` leaves out of a file (one not followed by `[`,
/// which starts an inner attribute), and the text after it and a byte order mark;
/// the newline that ends the line stays, so line numbers hold.
fn split_shebang(source: &str) -> (Option<String>, &str) {
    let content = source.strip_prefix('\u{feff}').unwrap_or(source);
    if let Some(rest) = content.strip_prefix("#!") {
        if !skip_space(rest).starts_with('[') {
            return match content.find('\n') {
                Some(i) => (Some(content[..i].to_string()), &content[i..]),
                None => (Some(content.to_string()), ""),
            };
        }
    }
    (None, content)
}

/// `s` past its leading whitespace and its comments that are not doc comments, as
/// syn's `whitespace::skip` reads it.
fn skip_space(mut s: &str) -> &str {
    'skip: while !s.is_empty() {
        let byte = s.as_bytes()[0];
        if byte == b'/' {
            if s.starts_with("//")
                && (!s.starts_with("///") || s.starts_with("////"))
                && !s.starts_with("//!")
            {
                match s.find('\n') {
                    Some(i) => {
                        s = &s[i + 1..];
                        continue;
                    }
                    None => return "",
                }
            } else if s.starts_with("/**/") {
                s = &s[4..];
                continue;
            } else if s.starts_with("/*")
                && (!s.starts_with("/**") || s.starts_with("/***"))
                && !s.starts_with("/*!")
            {
                let bytes = s.as_bytes();
                let (mut depth, mut i) = (0usize, 0usize);
                while i + 1 < bytes.len() {
                    if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 1;
                    } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            s = &s[i + 2..];
                            continue 'skip;
                        }
                        i += 1;
                    }
                    i += 1;
                }
                return s;
            }
        }
        match byte {
            b' ' | 0x09..=0x0D => {
                s = &s[1..];
                continue;
            }
            b if b <= 0x7F => {}
            _ => {
                if let Some(c) = s.chars().next() {
                    if c.is_whitespace() || c == '\u{200e}' || c == '\u{200f}' {
                        s = &s[c.len_utf8()..];
                        continue;
                    }
                }
            }
        }
        return s;
    }
    s
}

/// Scan a single in-memory source string (used by tests and the demo path), on
/// the calling thread's stack.
///
/// Returns `None` if the source is not parsed.
pub fn scan_source(file_label: &str, source: &str) -> Option<ScanReport> {
    let (ast, tokens) = parse(source).ok()?;
    let mut report = ScanReport::new(file_label.to_string(), 1);
    let mut visitor = FileVisitor::new(file_label, &tokens);
    visitor.visit_file(&ast);
    visitor.drain_into(&mut report);
    Some(report)
}

fn truncate_snippet(s: &str) -> String {
    // Collapse internal whitespace so multi-line exprs read on one line.
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > SNIPPET_MAX {
        let mut out: String = collapsed.chars().take(SNIPPET_MAX).collect();
        out.push_str("...");
        out
    } else {
        collapsed
    }
}

fn tokens_string<T: ToTokens>(node: &T) -> String {
    node.to_token_stream().to_string()
}

/// One file's tokens in source order, a group laid out as its opening, its
/// tokens and its closing, each where it starts: what snippets are rendered from.
struct Tokens {
    atoms: Vec<Atom>,
    /// The text of every token, one after another, each as far as a snippet can
    /// show it (`Tokens::push_token`).
    text: String,
    /// The token being added, as proc-macro2 prints it.
    printed: String,
}

#[derive(Clone, Copy)]
struct Atom {
    line: u32,
    column: u32,
    piece: Piece,
}

#[derive(Clone, Copy)]
enum Piece {
    Open(Delimiter),
    Close(Delimiter),
    /// A token: its text in `Tokens::text`, and whether it is punctuation joined
    /// to the token after it.
    Token {
        at: u32,
        len: u32,
        joint: bool,
    },
}

impl Atom {
    fn at(&self) -> (u32, u32) {
        (self.line, self.column)
    }
}

fn place(at: LineColumn) -> (u32, u32) {
    (
        u32::try_from(at.line).unwrap_or(u32::MAX),
        u32::try_from(at.column).unwrap_or(u32::MAX),
    )
}

/// What a group level of `Tokens::lay_out` counts.
struct Level {
    rest: proc_macro2::token_stream::IntoIter,
    /// Where the group closes, and with what (none for the file itself).
    close: Option<(LineColumn, Delimiter)>,
    /// The chain of the levels around it when the group opened.
    base: usize,
    /// The chain at this level since its last end.
    run: usize,
    /// `<` at this level that no `>` has closed since the chain's last end.
    angle: usize,
    /// Whether a closure's parameters are open: a `|` that is not the second of
    /// `||` opens or closes them, `;` and `=>` close them. A `,` between them ends
    /// no chain, since syn nests each closure in the one before it.
    params: bool,
    /// The last token, when it is punctuation joined to this one.
    joint: Option<char>,
    /// Whether the last token was a brace group.
    after_brace: bool,
    /// How much of an inner attribute's `#!` the last tokens were: 1 for `#`, 2
    /// for `#` then `!`.
    attr: u8,
    /// Whether the last token was a `#` that started the chain: an attribute
    /// there starts an item, a statement or a field.
    lead: bool,
    /// Whether the group is an inner attribute's `[…]`, or the `[…]` of an outer
    /// one that starts the chain, either of which ends the chain of the level
    /// around it: syn keeps an item's attributes in a list beside it, and does
    /// not nest it in them.
    ends_chain: bool,
}

impl Level {
    fn new(
        rest: proc_macro2::token_stream::IntoIter,
        close: Option<(LineColumn, Delimiter)>,
        base: usize,
    ) -> Level {
        Level {
            rest,
            close,
            base,
            run: 0,
            angle: 0,
            params: false,
            joint: None,
            after_brace: false,
            attr: 0,
            lead: false,
            ends_chain: false,
        }
    }
}

/// After a block, a token that can only start another item or statement: a name
/// other than `else` and `as`, a literal, or the `#` of an attribute.
fn starts_anew(tt: &TokenTree) -> bool {
    match tt {
        TokenTree::Ident(i) => i != "else" && i != "as",
        TokenTree::Literal(_) => true,
        TokenTree::Punct(p) => p.as_char() == '#',
        TokenTree::Group(_) => false,
    }
}

impl Tokens {
    /// The stream laid out flat, or `None` when a group nests deeper than
    /// `MAX_DEPTH` or a chain runs past `MAX_CHAIN` tokens. A chain ends at `;`,
    /// at `,` with no `<` open since its start (inside `<…>`, a `,` separates
    /// generic arguments that nest on) and no closure's parameters open (`|a, b|
    /// |a, b| …` nests each closure in the one before), after an inner attribute
    /// (`#![…]`, found only before items and statements) and after an outer one
    /// that starts the chain (`#[…]` or a doc comment before an item, a
    /// statement or a field), and, after a block, at a token that can only start
    /// another item or statement (`starts_anew`); `->` closes no `<`, `=>` closes
    /// every one and the parameters, and `<=` opens none. Each token of a group
    /// counts toward the chain of every group around it, from where that group
    /// opened.
    fn lay_out(stream: TokenStream) -> Option<Tokens> {
        let mut tokens = Tokens {
            atoms: Vec::new(),
            text: String::new(),
            printed: String::new(),
        };
        let mut around: Vec<Level> = Vec::new();
        let mut level = Level::new(stream.into_iter(), None, 0);
        loop {
            let Some(tt) = level.rest.next() else {
                let (close, ends_chain) = (level.close, level.ends_chain);
                let Some(parent) = around.pop() else {
                    return Some(tokens);
                };
                if let Some((at, delim)) = close {
                    tokens.push(at, Piece::Close(delim));
                }
                level = parent;
                level.after_brace = matches!(close, Some((_, Delimiter::Brace)));
                if ends_chain {
                    level.run = 0;
                    level.angle = 0;
                }
                continue;
            };
            if std::mem::take(&mut level.after_brace) && starts_anew(&tt) {
                level.run = 0;
                level.angle = 0;
            }
            let joint = level.joint.take();
            let attr = std::mem::take(&mut level.attr);
            let lead = std::mem::take(&mut level.lead);
            if let TokenTree::Punct(p) = &tt {
                let c = p.as_char();
                tokens.push_token(&tt);
                if p.spacing() == Spacing::Joint {
                    level.joint = Some(c);
                }
                level.attr = match (c, attr) {
                    ('#', _) => 1,
                    ('!', 1) => 2,
                    _ => 0,
                };
                level.lead = c == '#' && level.run == 0;
                match c {
                    ';' => {
                        level.run = 0;
                        level.angle = 0;
                        level.params = false;
                        continue;
                    }
                    ',' if level.angle == 0 && !level.params => {
                        level.run = 0;
                        continue;
                    }
                    '|' if p.spacing() == Spacing::Alone && joint != Some('|') => {
                        level.params = !level.params;
                    }
                    '<' => level.angle += 1,
                    '=' if joint == Some('<') => level.angle = level.angle.saturating_sub(1),
                    '>' => match joint {
                        Some('-') => {}
                        Some('=') => {
                            level.angle = 0;
                            level.params = false;
                        }
                        _ => level.angle = level.angle.saturating_sub(1),
                    },
                    _ => {}
                }
            }
            level.run += 1;
            if level.base + level.run > MAX_CHAIN {
                return None;
            }
            match tt {
                TokenTree::Group(g) => {
                    if around.len() >= MAX_DEPTH {
                        return None;
                    }
                    tokens.push(g.span_open().start(), Piece::Open(g.delimiter()));
                    let mut inner = Level::new(
                        g.stream().into_iter(),
                        Some((g.span_close().start(), g.delimiter())),
                        level.base + level.run,
                    );
                    inner.ends_chain =
                        g.delimiter() == Delimiter::Bracket && (attr == 2 || (attr == 1 && lead));
                    around.push(std::mem::replace(&mut level, inner));
                }
                TokenTree::Punct(_) => {}
                other => tokens.push_token(&other),
            }
        }
    }

    fn push(&mut self, at: LineColumn, piece: Piece) {
        let (line, column) = place(at);
        self.atoms.push(Atom {
            line,
            column,
            piece,
        });
    }

    /// A token, its text kept as a snippet holds it (`Snippet`): each run of
    /// whitespace one space, cut once more than `SNIPPET_MAX` characters are in,
    /// after a character that is not whitespace. A render then reads at most that
    /// much of any token, however long a literal or its whitespace runs.
    fn push_token(&mut self, tt: &TokenTree) {
        use std::fmt::Write;
        self.printed.clear();
        let _ = write!(self.printed, "{tt}");
        let start = self.text.len();
        let (mut chars, mut space) = (0usize, false);
        for c in self.printed.chars() {
            if chars > SNIPPET_MAX {
                break;
            }
            if c.is_whitespace() {
                space = chars > 0;
                continue;
            }
            if std::mem::take(&mut space) {
                self.text.push(' ');
                chars += 1;
            }
            self.text.push(c);
            chars += 1;
        }
        let joint = matches!(tt, TokenTree::Punct(p) if p.spacing() == Spacing::Joint);
        let at = u32::try_from(start).unwrap_or(u32::MAX);
        let len = u32::try_from(self.text.len() - start).unwrap_or(0);
        self.push(tt.span().start(), Piece::Token { at, len, joint });
    }

    /// The first token that starts at `at`.
    fn first_at(&self, at: LineColumn) -> Option<usize> {
        let key = place(at);
        let i = self.atoms.partition_point(|a| a.at() < key);
        (i < self.atoms.len() && self.atoms[i].at() == key).then_some(i)
    }

    /// The last token that starts before `end`: the last of a span that ends
    /// there, whether it covers one token or several (a negative literal).
    fn last_before(&self, end: LineColumn) -> Option<usize> {
        let key = place(end);
        self.atoms.partition_point(|a| a.at() < key).checked_sub(1)
    }

    /// The tokens from `first` to `last` as proc-macro2 prints a token stream (a
    /// space between two tokens unless the first is joined punctuation, `{ … }`
    /// around the tokens of a brace group), as `truncate_snippet` collapses and cuts
    /// them, printing no more than it keeps. `None` when the tokens are not whole
    /// groups, so not an expression's.
    fn render(&self, first: usize, last: usize) -> Option<String> {
        let mut out = Snippet::default();
        // For each open group: whether a token is printed in it, and whether the
        // last is joined punctuation.
        let mut open = vec![(false, false)];
        for atom in self.atoms.get(first..=last)? {
            match atom.piece {
                Piece::Open(delimiter) => {
                    let top = open.last_mut()?;
                    if top.0 && !top.1 {
                        out.push(" ");
                    }
                    *top = (true, false);
                    out.push(match delimiter {
                        Delimiter::Parenthesis => "(",
                        Delimiter::Bracket => "[",
                        Delimiter::Brace => "{ ",
                        Delimiter::None => "",
                    });
                    open.push((false, false));
                }
                Piece::Close(delimiter) => {
                    if open.len() < 2 {
                        return None;
                    }
                    let (printed, _) = open.pop()?;
                    if delimiter == Delimiter::Brace && printed {
                        out.push(" ");
                    }
                    out.push(match delimiter {
                        Delimiter::Parenthesis => ")",
                        Delimiter::Bracket => "]",
                        Delimiter::Brace => "}",
                        Delimiter::None => "",
                    });
                }
                Piece::Token { at, len, joint } => {
                    let top = open.last_mut()?;
                    if top.0 && !top.1 {
                        out.push(" ");
                    }
                    *top = (true, joint);
                    let start = at as usize;
                    out.push(self.text.get(start..start + len as usize)?);
                }
            }
            if out.full() {
                return Some(out.finish());
            }
        }
        (open.len() == 1).then(|| out.finish())
    }
}

/// Text collapsed as `truncate_snippet` collapses it (each run of whitespace one
/// space, none at either end), held only up to one character past `SNIPPET_MAX`.
#[derive(Default)]
struct Snippet {
    text: String,
    chars: usize,
    space: bool,
}

impl Snippet {
    fn push(&mut self, s: &str) {
        for c in s.chars() {
            if self.full() {
                return;
            }
            if c.is_whitespace() {
                self.space = self.chars > 0;
                continue;
            }
            if std::mem::take(&mut self.space) {
                self.put(' ');
                if self.full() {
                    return;
                }
            }
            self.put(c);
        }
    }

    fn put(&mut self, c: char) {
        self.text.push(c);
        self.chars += 1;
    }

    /// More than `SNIPPET_MAX` characters are in, so the rest is cut.
    fn full(&self) -> bool {
        self.chars > SNIPPET_MAX
    }

    fn finish(mut self) -> String {
        if self.full() {
            let cut = self
                .text
                .char_indices()
                .nth(SNIPPET_MAX)
                .map_or(self.text.len(), |(i, _)| i);
            self.text.truncate(cut);
            self.text.push_str("...");
        }
        self.text
    }
}

/// One step toward an expression's first or last token: the token, or the
/// expression on that side whose token it is.
enum Step<'a> {
    At(Span),
    Expr(&'a Expr),
}

fn expr_attrs(e: &Expr) -> &[syn::Attribute] {
    match e {
        Expr::Array(x) => &x.attrs,
        Expr::Assign(x) => &x.attrs,
        Expr::Async(x) => &x.attrs,
        Expr::Await(x) => &x.attrs,
        Expr::Binary(x) => &x.attrs,
        Expr::Block(x) => &x.attrs,
        Expr::Break(x) => &x.attrs,
        Expr::Call(x) => &x.attrs,
        Expr::Cast(x) => &x.attrs,
        Expr::Closure(x) => &x.attrs,
        Expr::Const(x) => &x.attrs,
        Expr::Continue(x) => &x.attrs,
        Expr::Field(x) => &x.attrs,
        Expr::ForLoop(x) => &x.attrs,
        Expr::Group(x) => &x.attrs,
        Expr::If(x) => &x.attrs,
        Expr::Index(x) => &x.attrs,
        Expr::Infer(x) => &x.attrs,
        Expr::Let(x) => &x.attrs,
        Expr::Lit(x) => &x.attrs,
        Expr::Loop(x) => &x.attrs,
        Expr::Macro(x) => &x.attrs,
        Expr::Match(x) => &x.attrs,
        Expr::MethodCall(x) => &x.attrs,
        Expr::Paren(x) => &x.attrs,
        Expr::Path(x) => &x.attrs,
        Expr::Range(x) => &x.attrs,
        Expr::RawAddr(x) => &x.attrs,
        Expr::Reference(x) => &x.attrs,
        Expr::Repeat(x) => &x.attrs,
        Expr::Return(x) => &x.attrs,
        Expr::Struct(x) => &x.attrs,
        Expr::Try(x) => &x.attrs,
        Expr::TryBlock(x) => &x.attrs,
        Expr::Tuple(x) => &x.attrs,
        Expr::Unary(x) => &x.attrs,
        Expr::Unsafe(x) => &x.attrs,
        Expr::While(x) => &x.attrs,
        Expr::Yield(x) => &x.attrs,
        _ => &[],
    }
}

/// The first outer attribute: syn prints those before the node, and its inner
/// ones (`#![…]`) inside its braces.
fn attrs_first(attrs: &[syn::Attribute]) -> Option<Span> {
    attrs
        .iter()
        .find(|a| matches!(a.style, syn::AttrStyle::Outer))
        .map(|a| a.pound_token.span())
}

fn label_first(label: &Option<syn::Label>, keyword: Span) -> Span {
    label.as_ref().map_or(keyword, |l| l.name.apostrophe)
}

fn path_first(path: &syn::Path) -> Span {
    match (&path.leading_colon, path.segments.first()) {
        (Some(colons), _) => colons.spans[0],
        (None, Some(segment)) => segment.ident.span(),
        (None, None) => path.span(),
    }
}

fn qpath_first(qself: &Option<syn::QSelf>, path: &syn::Path) -> Span {
    qself
        .as_ref()
        .map_or_else(|| path_first(path), |q| q.lt_token.span())
}

fn closure_first(x: &syn::ExprClosure) -> Span {
    if let Some(l) = &x.lifetimes {
        return l.for_token.span();
    }
    if let Some(t) = &x.constness {
        return t.span();
    }
    if let Some(t) = &x.movability {
        return t.span();
    }
    if let Some(t) = &x.asyncness {
        return t.span();
    }
    if let Some(t) = &x.capture {
        return t.span();
    }
    x.or1_token.span()
}

/// The first token of a stream, a group by its opening.
fn stream_first(tokens: TokenStream) -> Span {
    match tokens.into_iter().next() {
        Some(TokenTree::Group(g)) => g.span_open(),
        Some(t) => t.span(),
        None => Span::call_site(),
    }
}

/// The last token of a stream, a group by its closing.
fn stream_last(tokens: TokenStream) -> Span {
    match tokens.into_iter().last() {
        Some(TokenTree::Group(g)) => g.span_close(),
        Some(t) => t.span(),
        None => Span::call_site(),
    }
}

/// The step from an expression toward its first token, as syn prints it: outer
/// attributes first, then down the left operand of the expressions that start
/// with one.
fn first_step(e: &Expr) -> Step<'_> {
    if let Some(at) = attrs_first(expr_attrs(e)) {
        return Step::At(at);
    }
    match e {
        Expr::Array(x) => Step::At(x.bracket_token.span.open()),
        Expr::Assign(x) => Step::Expr(&x.left),
        Expr::Async(x) => Step::At(x.async_token.span()),
        Expr::Await(x) => Step::Expr(&x.base),
        Expr::Binary(x) => Step::Expr(&x.left),
        Expr::Block(x) => Step::At(label_first(&x.label, x.block.brace_token.span.open())),
        Expr::Break(x) => Step::At(x.break_token.span()),
        Expr::Call(x) => Step::Expr(&x.func),
        Expr::Cast(x) => Step::Expr(&x.expr),
        Expr::Closure(x) => Step::At(closure_first(x)),
        Expr::Const(x) => Step::At(x.const_token.span()),
        Expr::Continue(x) => Step::At(x.continue_token.span()),
        Expr::Field(x) => Step::Expr(&x.base),
        Expr::ForLoop(x) => Step::At(label_first(&x.label, x.for_token.span())),
        Expr::Group(x) => Step::Expr(&x.expr),
        Expr::If(x) => Step::At(x.if_token.span()),
        Expr::Index(x) => Step::Expr(&x.expr),
        Expr::Infer(x) => Step::At(x.underscore_token.span()),
        Expr::Let(x) => Step::At(x.let_token.span()),
        Expr::Lit(x) => Step::At(x.lit.span()),
        Expr::Loop(x) => Step::At(label_first(&x.label, x.loop_token.span())),
        Expr::Macro(x) => Step::At(path_first(&x.mac.path)),
        Expr::Match(x) => Step::At(x.match_token.span()),
        Expr::MethodCall(x) => Step::Expr(&x.receiver),
        Expr::Paren(x) => Step::At(x.paren_token.span.open()),
        Expr::Path(x) => Step::At(qpath_first(&x.qself, &x.path)),
        Expr::Range(x) => match &x.start {
            Some(start) => Step::Expr(start),
            None => Step::At(x.limits.span()),
        },
        Expr::RawAddr(x) => Step::At(x.and_token.span()),
        Expr::Reference(x) => Step::At(x.and_token.span()),
        Expr::Repeat(x) => Step::At(x.bracket_token.span.open()),
        Expr::Return(x) => Step::At(x.return_token.span()),
        Expr::Struct(x) => Step::At(qpath_first(&x.qself, &x.path)),
        Expr::Try(x) => Step::Expr(&x.expr),
        Expr::TryBlock(x) => Step::At(x.try_token.span()),
        Expr::Tuple(x) => Step::At(x.paren_token.span.open()),
        Expr::Unary(x) => Step::At(x.op.span()),
        Expr::Unsafe(x) => Step::At(x.unsafe_token.span()),
        Expr::Verbatim(tokens) => Step::At(stream_first(tokens.clone())),
        Expr::While(x) => Step::At(label_first(&x.label, x.while_token.span())),
        Expr::Yield(x) => Step::At(x.yield_token.span()),
        other => Step::At(stream_first(other.to_token_stream())),
    }
}

/// The step from an expression toward its last token, as syn prints it: down the
/// right operand of the expressions that end with one.
fn last_step(e: &Expr) -> Step<'_> {
    match e {
        Expr::Array(x) => Step::At(x.bracket_token.span.close()),
        Expr::Assign(x) => Step::Expr(&x.right),
        Expr::Async(x) => Step::At(x.block.brace_token.span.close()),
        Expr::Await(x) => Step::At(x.await_token.span()),
        Expr::Binary(x) => Step::Expr(&x.right),
        Expr::Block(x) => Step::At(x.block.brace_token.span.close()),
        Expr::Break(x) => match (&x.expr, &x.label) {
            (Some(value), _) => Step::Expr(value),
            (None, Some(label)) => Step::At(label.ident.span()),
            (None, None) => Step::At(x.break_token.span()),
        },
        Expr::Call(x) => Step::At(x.paren_token.span.close()),
        Expr::Cast(x) => Step::At(type_last(&x.ty)),
        Expr::Closure(x) => Step::Expr(&x.body),
        Expr::Const(x) => Step::At(x.block.brace_token.span.close()),
        Expr::Continue(x) => Step::At(
            x.label
                .as_ref()
                .map_or_else(|| x.continue_token.span(), |l| l.ident.span()),
        ),
        Expr::Field(x) => Step::At(match &x.member {
            syn::Member::Named(name) => name.span(),
            syn::Member::Unnamed(index) => index.span,
        }),
        Expr::ForLoop(x) => Step::At(x.body.brace_token.span.close()),
        Expr::Group(x) => Step::Expr(&x.expr),
        Expr::If(x) => match &x.else_branch {
            Some((_, branch)) => Step::Expr(branch),
            None => Step::At(x.then_branch.brace_token.span.close()),
        },
        Expr::Index(x) => Step::At(x.bracket_token.span.close()),
        Expr::Infer(x) => Step::At(x.underscore_token.span()),
        Expr::Let(x) => Step::Expr(&x.expr),
        Expr::Lit(x) => Step::At(x.lit.span()),
        Expr::Loop(x) => Step::At(x.body.brace_token.span.close()),
        Expr::Macro(x) => Step::At(delimiter_close(&x.mac.delimiter)),
        Expr::Match(x) => Step::At(x.brace_token.span.close()),
        Expr::MethodCall(x) => Step::At(x.paren_token.span.close()),
        Expr::Paren(x) => Step::At(x.paren_token.span.close()),
        Expr::Path(x) => match path_tail(&x.path) {
            Tail::At(at) => Step::At(at),
            Tail::Ty(ty) => Step::At(type_last(ty)),
        },
        Expr::Range(x) => match (&x.end, &x.limits) {
            (Some(end), _) => Step::Expr(end),
            (None, syn::RangeLimits::HalfOpen(dots)) => Step::At(dots.spans[1]),
            (None, syn::RangeLimits::Closed(dots)) => Step::At(dots.spans[2]),
        },
        Expr::RawAddr(x) => Step::Expr(&x.expr),
        Expr::Reference(x) => Step::Expr(&x.expr),
        Expr::Repeat(x) => Step::At(x.bracket_token.span.close()),
        Expr::Return(x) => match &x.expr {
            Some(value) => Step::Expr(value),
            None => Step::At(x.return_token.span()),
        },
        Expr::Struct(x) => Step::At(x.brace_token.span.close()),
        Expr::Try(x) => Step::At(x.question_token.span()),
        Expr::TryBlock(x) => Step::At(x.block.brace_token.span.close()),
        Expr::Tuple(x) => Step::At(x.paren_token.span.close()),
        Expr::Unary(x) => Step::Expr(&x.expr),
        Expr::Unsafe(x) => Step::At(x.block.brace_token.span.close()),
        Expr::Verbatim(tokens) => Step::At(stream_last(tokens.clone())),
        Expr::While(x) => Step::At(x.body.brace_token.span.close()),
        Expr::Yield(x) => match &x.expr {
            Some(value) => Step::Expr(value),
            None => Step::At(x.yield_token.span()),
        },
        other => Step::At(stream_last(other.to_token_stream())),
    }
}

fn delimiter_close(delimiter: &syn::MacroDelimiter) -> Span {
    match delimiter {
        syn::MacroDelimiter::Paren(p) => p.span.close(),
        syn::MacroDelimiter::Brace(b) => b.span.close(),
        syn::MacroDelimiter::Bracket(b) => b.span.close(),
    }
}

/// Where a path or bound ends: at a token, or with a type, whose last token is
/// its own.
enum Tail<'a> {
    At(Span),
    Ty(&'a Type),
}

fn path_tail(path: &syn::Path) -> Tail<'_> {
    let Some(segment) = path.segments.last() else {
        return Tail::At(stream_last(path.to_token_stream()));
    };
    match &segment.arguments {
        syn::PathArguments::None => Tail::At(segment.ident.span()),
        syn::PathArguments::AngleBracketed(args) => Tail::At(args.gt_token.span()),
        syn::PathArguments::Parenthesized(args) => match &args.output {
            syn::ReturnType::Default => Tail::At(args.paren_token.span.close()),
            syn::ReturnType::Type(_, ty) => Tail::Ty(ty),
        },
    }
}

fn bounds_tail<'a>(
    bounds: &'a Punctuated<syn::TypeParamBound, syn::Token![+]>,
    whole: Span,
) -> Tail<'a> {
    match bounds.pairs().next_back() {
        None => Tail::At(whole),
        Some(Pair::Punctuated(_, plus)) => Tail::At(plus.span()),
        Some(Pair::End(bound)) => match bound {
            syn::TypeParamBound::Trait(t) => match &t.paren_token {
                Some(paren) => Tail::At(paren.span.close()),
                None => path_tail(&t.path),
            },
            syn::TypeParamBound::Lifetime(l) => Tail::At(l.ident.span()),
            syn::TypeParamBound::PreciseCapture(c) => Tail::At(c.gt_token.span()),
            syn::TypeParamBound::Verbatim(tokens) => Tail::At(stream_last(tokens.clone())),
            other => Tail::At(stream_last(other.to_token_stream())),
        },
    }
}

/// The last token of a type, found down its last parts.
fn type_last(mut ty: &Type) -> Span {
    loop {
        let tail = match ty {
            Type::Array(x) => Tail::At(x.bracket_token.span.close()),
            Type::BareFn(x) => match &x.output {
                syn::ReturnType::Type(_, ret) => Tail::Ty(ret),
                syn::ReturnType::Default => Tail::At(x.paren_token.span.close()),
            },
            Type::Group(x) => Tail::Ty(&x.elem),
            Type::ImplTrait(x) => bounds_tail(&x.bounds, x.impl_token.span()),
            Type::Infer(x) => Tail::At(x.underscore_token.span()),
            Type::Macro(x) => Tail::At(delimiter_close(&x.mac.delimiter)),
            Type::Never(x) => Tail::At(x.bang_token.span()),
            Type::Paren(x) => Tail::At(x.paren_token.span.close()),
            Type::Path(x) => path_tail(&x.path),
            Type::Ptr(x) => Tail::Ty(&x.elem),
            Type::Reference(x) => Tail::Ty(&x.elem),
            Type::Slice(x) => Tail::At(x.bracket_token.span.close()),
            Type::TraitObject(x) => bounds_tail(
                &x.bounds,
                x.dyn_token
                    .as_ref()
                    .map_or_else(Span::call_site, |t| t.span()),
            ),
            Type::Tuple(x) => Tail::At(x.paren_token.span.close()),
            Type::Verbatim(tokens) => Tail::At(stream_last(tokens.clone())),
            other => Tail::At(stream_last(other.to_token_stream())),
        };
        match tail {
            Tail::At(at) => return at,
            Tail::Ty(next) => ty = next,
        }
    }
}

/// The bytes `value` takes as JSON, as `serde_json` writes it: counted, not kept.
fn json_size<T: Serialize + ?Sized>(value: &T) -> usize {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// Per-file AST visitor. Accumulates findings, then `drain_into` merges them.
struct FileVisitor<'t> {
    file: String,
    tokens: &'t Tokens,
    /// The first and the last token of each expression looked up, by its address:
    /// a chain's are found once for all its links.
    firsts: HashMap<usize, Span>,
    lasts: HashMap<usize, Span>,
    /// The path each call calls, by its address, until the visit reaches it: the
    /// call's, which `visit_expr_call` lists, not a value `visit_expr_path` lists.
    callees: HashSet<usize>,
    /// The items listed so far, the bytes the answer would take with them, and,
    /// once more are left out, why (`room`).
    listed: usize,
    size: usize,
    full: Option<&'static str>,
    /// Depth of `#[program]` module nesting we are currently inside.
    program_depth: usize,
    instructions: Vec<Instruction>,
    accounts_structs: Vec<AccountsStruct>,
    pdas: Vec<Pda>,
    arithmetic_sites: Vec<ArithmeticSite>,
    panic_sites: Vec<PanicSite>,
    unsafe_blocks: Vec<UnsafeBlock>,
    cpi_sites: Vec<CpiSite>,
    remaining_accounts_sites: Vec<RemainingAccountsSite>,
    functions: Vec<FunctionDef>,
    brought_in: Vec<BroughtIn>,
    /// The inline modules the visit is in, outermost first, each as the
    /// directory it adds to a file brought in inside it (`BroughtIn::within`).
    mods: Vec<String>,
}

impl<'t> FileVisitor<'t> {
    fn new(file: &str, tokens: &'t Tokens) -> Self {
        // The answer around the items: the report's keys and the skipped entry.
        let skipped = [LISTS_ONLY_SOME, LISTS_WHAT_FITS].map(|reason| {
            json_size(&Skipped {
                file: file.to_string(),
                reason: reason.to_string(),
            })
        });
        let around = json_size(&ScanReport::new(file.to_string(), usize::MAX))
            .saturating_add(skipped.into_iter().max().unwrap_or(0))
            .saturating_add(1);
        Self {
            file: file.to_string(),
            tokens,
            firsts: HashMap::new(),
            lasts: HashMap::new(),
            callees: HashSet::new(),
            listed: 0,
            size: around,
            full: None,
            program_depth: 0,
            instructions: Vec::new(),
            accounts_structs: Vec::new(),
            pdas: Vec::new(),
            arithmetic_sites: Vec::new(),
            panic_sites: Vec::new(),
            unsafe_blocks: Vec::new(),
            cpi_sites: Vec::new(),
            remaining_accounts_sites: Vec::new(),
            functions: Vec::new(),
            brought_in: Vec::new(),
            mods: Vec::new(),
        }
    }

    /// Whether `n` more items, of `bytes` of JSON, may be listed: `MAX_SITES` a
    /// file, in an answer of `confine::MAX_ANSWER` at most. Past either nothing
    /// more is listed, and the file is in `skipped` with the one it passed.
    fn room(&mut self, n: usize, bytes: usize) -> bool {
        if self.full.is_some() {
            return false;
        }
        // Each item, and the comma before the next.
        let size = self.size.saturating_add(bytes).saturating_add(n);
        if self.listed + n > MAX_SITES {
            self.full = Some(LISTS_ONLY_SOME);
        } else if size > confine::MAX_ANSWER {
            self.full = Some(LISTS_WHAT_FITS);
        } else {
            self.listed += n;
            self.size = size;
        }
        self.full.is_none()
    }

    /// `item` added to the list `to` while the file has room for it, as `n` items.
    fn list<T: Serialize>(&mut self, n: usize, item: T, to: fn(&mut Self) -> &mut Vec<T>) {
        if self.full.is_none() && self.room(n, json_size(&item)) {
            to(self).push(item);
        }
    }

    fn drain_into(self, report: &mut ScanReport) {
        if let Some(reason) = self.full {
            report.skipped.push(Skipped {
                file: self.file.clone(),
                reason: reason.to_string(),
            });
        }
        report.instructions.extend(self.instructions);
        report.accounts_structs.extend(self.accounts_structs);
        report.pdas.extend(self.pdas);
        report.arithmetic_sites.extend(self.arithmetic_sites);
        report.panic_sites.extend(self.panic_sites);
        report.unsafe_blocks.extend(self.unsafe_blocks);
        report.cpi_sites.extend(self.cpi_sites);
        report
            .remaining_accounts_sites
            .extend(self.remaining_accounts_sites);
        report.functions.extend(self.functions);
        report.brought_in.extend(self.brought_in);
    }

    /// The first token of `e`, found down its left operands; every expression on
    /// the way is remembered with it.
    fn first(&mut self, e: &Expr) -> Span {
        Self::end_of(&mut self.firsts, e, first_step)
    }

    /// The last token of `e`, found down its right operands, the same way.
    fn last(&mut self, e: &Expr) -> Span {
        Self::end_of(&mut self.lasts, e, last_step)
    }

    fn end_of(known: &mut HashMap<usize, Span>, e: &Expr, step: fn(&Expr) -> Step<'_>) -> Span {
        let mut on_the_way = Vec::new();
        let mut e = e;
        let at = loop {
            let key = e as *const Expr as usize;
            if let Some(&at) = known.get(&key) {
                break at;
            }
            on_the_way.push(key);
            match step(e) {
                Step::At(at) => break at,
                Step::Expr(next) => e = next,
            }
        };
        for key in on_the_way {
            known.insert(key, at);
        }
        at
    }

    /// The snippet of `node`, whose tokens run from `first` to `last`, rendered
    /// from the file's tokens; from the node itself when they are not found there.
    fn snippet<T: ToTokens>(&self, node: &T, first: Span, last: Span) -> String {
        self.tokens
            .first_at(first.start())
            .zip(self.tokens.last_before(last.end()))
            .filter(|(a, b)| a <= b)
            .and_then(|(a, b)| self.tokens.render(a, b))
            .unwrap_or_else(|| truncate_snippet(&tokens_string(node)))
    }

    fn record_instruction(&mut self, func: &syn::ItemFn) {
        let instruction = Instruction {
            name: func.sig.ident.to_string(),
            file: self.file.clone(),
            line: func.sig.ident.span().start().line,
            args: collect_instruction_args(&func.sig),
        };
        self.list(1 + instruction.args.len(), instruction, |v| {
            &mut v.instructions
        });
    }

    fn record_accounts_struct(&mut self, item: &syn::ItemStruct) {
        let mut fields = Vec::new();
        // Each PDA names its struct: the name goes in only once the struct is
        // known to fit, so a long one is not copied for each PDA before that.
        let mut pdas = Vec::new();

        if let syn::Fields::Named(named) = &item.fields {
            for field in &named.named {
                let field_name = match &field.ident {
                    Some(id) => id.to_string(),
                    None => continue,
                };
                let ty = tokens_string(&field.ty);
                let (constraints, seeds) = parse_account_attr(&field.attrs);

                if !seeds.is_empty() {
                    pdas.push(Pda {
                        struct_name: String::new(),
                        field: field_name.clone(),
                        kind: "seeds".to_string(),
                        seeds: seeds.clone(),
                        file: self.file.clone(),
                        line: field.ident.span().start().line,
                    });
                }

                fields.push(AccountField {
                    name: field_name,
                    ty: ty.clone(),
                    unchecked: is_unchecked_account_ty(&ty),
                    constraints,
                });
            }
        }

        let accounts = AccountsStruct {
            name: item.ident.to_string(),
            file: self.file.clone(),
            line: item.ident.span().start().line,
            fields,
        };
        // A PDA's JSON with its struct's name in place of `""`.
        let name = json_size(&accounts.name);
        let bytes = pdas
            .iter()
            .map(|pda| json_size(pda).saturating_sub(2).saturating_add(name))
            .fold(json_size(&accounts), usize::saturating_add);
        if !self.room(1 + accounts.fields.len() + pdas.len(), bytes) {
            return;
        }
        for mut pda in pdas {
            pda.struct_name = accounts.name.clone();
            self.pdas.push(pda);
        }
        self.accounts_structs.push(accounts);
    }

    /// A call that derives a program address, called by `name`, with `seeds`, each
    /// as its snippet: for `PDA_CALLS` what its first argument gives, each element
    /// of an array, `[a, b]` or `&[a, b]`, or else the argument itself; for
    /// `ATA_CALLS` each argument. The seeds are rendered only while the file's
    /// answer has room for them.
    fn record_derivation(&mut self, name: &syn::Ident, seeds: Vec<&Expr>, kind: String) {
        if self.full.is_some() {
            return;
        }
        let mut pda = Pda {
            struct_name: String::new(),
            field: String::new(),
            kind,
            seeds: Vec::new(),
            file: self.file.clone(),
            line: name.span().start().line,
        };
        let mut bytes = json_size(&pda);
        for seed in seeds {
            let (first, last) = (self.first(seed), self.last(seed));
            let text = self.snippet(seed, first, last);
            // The seed and the comma before the next.
            bytes = bytes.saturating_add(json_size(&text)).saturating_add(1);
            if self.size.saturating_add(bytes) > confine::MAX_ANSWER {
                self.full = Some(LISTS_WHAT_FITS);
                return;
            }
            pda.seeds.push(text);
        }
        self.list(1, pda, |v| &mut v.pdas);
    }
}

impl<'ast> Visit<'ast> for FileVisitor<'_> {
    // Once the file has listed all it may (`room`), nothing below is visited.
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if self.full.is_none() {
            syn::visit::visit_item(self, node);
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if self.full.is_none() {
            syn::visit::visit_expr(self, node);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        // A module declared without a body, from the file each of its `path`
        // attributes names, or by its own name unless one of them always applies;
        // one with a body adds a directory to those inside it.
        let paths = path_values(&node.attrs);
        let inline = node.content.is_some();
        if inline {
            let dir = paths.into_iter().next();
            self.mods
                .push(dir.unwrap_or_else(|| ident_name(&node.ident)));
        } else {
            for name in paths {
                let brought = BroughtIn {
                    line: node.mod_token.span.start().line,
                    by: "#[path]".to_string(),
                    name: Some(name),
                    within: self.mods.clone(),
                };
                self.list(1, brought, |v| &mut v.brought_in);
            }
            if !has_attr_path(&node.attrs, "path") {
                let brought = BroughtIn {
                    line: node.mod_token.span.start().line,
                    by: PLAIN_MOD.to_string(),
                    name: Some(ident_name(&node.ident)),
                    within: self.mods.clone(),
                };
                self.list(1, brought, |v| &mut v.brought_in);
            }
        }
        let is_program = has_attr_path(&node.attrs, "program");
        if is_program {
            self.program_depth += 1;
            // Instructions are the fns directly in the program module.
            if let Some((_brace, items)) = &node.content {
                for item in items {
                    if let syn::Item::Fn(func) = item {
                        self.record_instruction(func);
                    }
                }
            }
        }
        syn::visit::visit_item_mod(self, node);
        if is_program {
            self.program_depth -= 1;
        }
        if inline {
            self.mods.pop();
        }
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if derive_contains(&node.attrs, "Accounts") {
            self.record_accounts_struct(node);
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let function = FunctionDef {
            name: node.sig.ident.to_string(),
            file: self.file.clone(),
            line: node.sig.ident.span().start().line,
            is_pub: matches!(node.vis, syn::Visibility::Public(_)),
        };
        self.list(1, function, |v| &mut v.functions);
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let function = FunctionDef {
            name: node.sig.ident.to_string(),
            file: self.file.clone(),
            line: node.sig.ident.span().start().line,
            is_pub: matches!(node.vis, syn::Visibility::Public(_)),
        };
        self.list(1, function, |v| &mut v.functions);
        syn::visit::visit_impl_item_fn(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        // syn 2 models both plain arithmetic (`a + b`) and compound assignment
        // (`a += b`) as `ExprBinary`, distinguished by the `BinOp` variant.
        let op = match node.op {
            syn::BinOp::Add(_) => Some("+"),
            syn::BinOp::Sub(_) => Some("-"),
            syn::BinOp::Mul(_) => Some("*"),
            syn::BinOp::Div(_) => Some("/"),
            syn::BinOp::AddAssign(_) => Some("+="),
            syn::BinOp::SubAssign(_) => Some("-="),
            syn::BinOp::MulAssign(_) => Some("*="),
            syn::BinOp::DivAssign(_) => Some("/="),
            _ => None,
        };
        if let Some(op) = op {
            let first = attrs_first(&node.attrs).unwrap_or_else(|| self.first(&node.left));
            let last = self.last(&node.right);
            let site = ArithmeticSite {
                file: self.file.clone(),
                line: first.start().line,
                op: op.to_string(),
                snippet: self.snippet(node, first, last),
            };
            self.list(1, site, |v| &mut v.arithmetic_sites);
        }
        syn::visit::visit_expr_binary(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = ident_name(&node.method);
        let cpi = is_cpi_name(&method);
        if method == "unwrap" || method == "expect" || cpi {
            let first = attrs_first(&node.attrs).unwrap_or_else(|| self.first(&node.receiver));
            let (file, line) = (self.file.clone(), node.method.span().start().line);
            let snippet = self.snippet(node, first, node.paren_token.span.close());
            if cpi {
                let kind = format!("method:{method}");
                let site = CpiSite {
                    file,
                    line,
                    kind,
                    snippet,
                };
                self.list(1, site, |v| &mut v.cpi_sites);
            } else {
                let site = PanicSite {
                    file,
                    line,
                    kind: method,
                    snippet,
                };
                self.list(1, site, |v| &mut v.panic_sites);
            }
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        let first = attrs_first(&node.attrs).unwrap_or_else(|| self.first(&node.expr));
        let site = PanicSite {
            file: self.file.clone(),
            line: first.start().line,
            kind: "index".to_string(),
            snippet: self.snippet(node, first, node.bracket_token.span.close()),
        };
        self.list(1, site, |v| &mut v.panic_sites);
        syn::visit::visit_expr_index(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Some(seg) = node.path.segments.last() {
            let name = ident_name(&seg.ident);
            if matches!(name.as_str(), "panic" | "unreachable" | "unwrap") {
                let first = path_first(&node.path);
                let site = PanicSite {
                    file: self.file.clone(),
                    line: first.start().line,
                    kind: "panic".to_string(),
                    snippet: self.snippet(node, first, delimiter_close(&node.delimiter)),
                };
                self.list(1, site, |v| &mut v.panic_sites);
            } else if name == "include" {
                let brought = BroughtIn {
                    line: path_first(&node.path).start().line,
                    by: "include!".to_string(),
                    name: node.parse_body::<syn::LitStr>().ok().map(|l| l.value()),
                    within: Vec::new(),
                };
                self.list(1, brought, |v| &mut v.brought_in);
            }
        }
        syn::visit::visit_macro(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        let block = UnsafeBlock {
            file: self.file.clone(),
            line: node.unsafe_token.span().start().line,
        };
        self.list(1, block, |v| &mut v.unsafe_blocks);
        syn::visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if let syn::Member::Named(ident) = &node.member {
            if ident == "remaining_accounts" || ident == "r#remaining_accounts" {
                let first = attrs_first(&node.attrs).unwrap_or_else(|| self.first(&node.base));
                let site = RemainingAccountsSite {
                    file: self.file.clone(),
                    line: ident.span().start().line,
                    snippet: self.snippet(node, first, ident.span()),
                };
                self.list(1, site, |v| &mut v.remaining_accounts_sites);
            }
        }
        syn::visit::visit_expr_field(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path_expr) = callee(&node.func) {
            self.callees
                .insert(path_expr as *const syn::ExprPath as usize);
            if let Some(seg) = path_expr.path.segments.last() {
                let name = ident_name(&seg.ident);
                if is_cpi_name(&name) {
                    let first = attrs_first(&node.attrs).unwrap_or_else(|| self.first(&node.func));
                    let site = CpiSite {
                        file: self.file.clone(),
                        line: seg.ident.span().start().line,
                        kind: name,
                        snippet: self.snippet(node, first, node.paren_token.span.close()),
                    };
                    self.list(1, site, |v| &mut v.cpi_sites);
                } else if PDA_CALLS.contains(&name.as_str()) {
                    let seeds = node.args.first().map_or_else(Vec::new, elements);
                    self.record_derivation(&seg.ident, seeds, name);
                } else if name.starts_with(ATA_CALLS) {
                    self.record_derivation(&seg.ident, node.args.iter().collect(), name);
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        // A function taken as a value, not called where it is named (`let cpi =
        // invoke_signed;`, or passed on), whose name holds `invoke`: kind
        // `ref:<name>`, the path as its snippet. A call by such a value under
        // another name (`cpi(…)`) is not listed.
        let called = self
            .callees
            .remove(&(node as *const syn::ExprPath as usize));
        if let Some(seg) = node.path.segments.last().filter(|_| !called) {
            let name = ident_name(&seg.ident);
            if is_cpi_name(&name) {
                let first = attrs_first(&node.attrs)
                    .unwrap_or_else(|| qpath_first(&node.qself, &node.path));
                let last = match path_tail(&node.path) {
                    Tail::At(at) => at,
                    Tail::Ty(ty) => type_last(ty),
                };
                let site = CpiSite {
                    file: self.file.clone(),
                    line: seg.ident.span().start().line,
                    kind: format!("ref:{name}"),
                    snippet: self.snippet(node, first, last),
                };
                self.list(1, site, |v| &mut v.cpi_sites);
            }
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        // Any path with `CpiContext`, Anchor's context for a cross-program call, in
        // it: the type, and the calls that make one, `CpiContext::new(…)` and
        // `CpiContext::new_with_signer(…)`, the path as its snippet. A call by name
        // (`invoke_signed(…)`, `Transfer { … }.invoke()`) is listed by
        // `visit_expr_call` and `visit_expr_method_call`.
        let named = node
            .segments
            .iter()
            .find(|seg| seg.ident == "CpiContext" || seg.ident == "r#CpiContext");
        if let Some(seg) = named {
            let last = match path_tail(node) {
                Tail::At(at) => at,
                Tail::Ty(ty) => type_last(ty),
            };
            let site = CpiSite {
                file: self.file.clone(),
                line: seg.ident.span().start().line,
                kind: "CpiContext".to_string(),
                snippet: self.snippet(node, path_first(node), last),
            };
            self.list(1, site, |v| &mut v.cpi_sites);
        }
        syn::visit::visit_path(self, node);
    }
}

/// What a call calls, through the parentheses around it (`(invoke_signed)(…)`) and
/// the invisible groups a macro's output can put there: the compiler calls the
/// same function.
fn callee(mut func: &Expr) -> &Expr {
    loop {
        match func {
            Expr::Paren(p) => func = &p.expr,
            Expr::Group(g) => func = &g.expr,
            _ => return func,
        }
    }
}

/// The elements of an array, `[a, b]` or `&[a, b]`; any other expression alone.
fn elements(e: &Expr) -> Vec<&Expr> {
    match e {
        Expr::Array(array) => array.elems.iter().collect(),
        Expr::Reference(r) => match r.expr.as_ref() {
            Expr::Array(array) => array.elems.iter().collect(),
            _ => vec![e],
        },
        _ => vec![e],
    }
}

/// Collect the instruction-data arguments of an Anchor handler.
///
/// Skips `self` receivers and the leading Anchor `Context<..>` parameter so the
/// reported args are exactly the caller-supplied instruction data (`amount`,
/// `params`, ...), which is what an auditor reasons about.
fn collect_instruction_args(sig: &syn::Signature) -> Vec<Arg> {
    let mut args = Vec::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            let ty = tokens_string(&pat_type.ty);
            if is_context_ty(&pat_type.ty) {
                continue;
            }
            let name = match pat_type.pat.as_ref() {
                syn::Pat::Ident(id) => id.ident.to_string(),
                other => tokens_string(other),
            };
            args.push(Arg { name, ty });
        }
    }
    args
}

/// True when an Accounts field type is Anchor's `UncheckedAccount` (any path qualification).
fn is_unchecked_account_ty(ty_str: &str) -> bool {
    ty_str.contains("UncheckedAccount")
}

/// True if the type is Anchor's `Context<..>` (possibly path-qualified).
fn is_context_ty(ty: &syn::Type) -> bool {
    if let syn::Type::Path(type_path) = ty {
        if let Some(seg) = type_path.path.segments.last() {
            return seg.ident == "Context";
        }
    }
    false
}

/// An identifier's name without the `r#` a raw identifier is written with: the
/// compiler takes `r#invoke_signed` for `invoke_signed`, and so does the scan.
fn ident_name(ident: &syn::Ident) -> String {
    let mut name = ident.to_string();
    if name.starts_with("r#") {
        name.drain(..2);
    }
    name
}

/// True if `path` is the single name `name` (`r#name` too), as the compiler
/// resolves an attribute's or a derive's path.
fn is_name(path: &syn::Path, name: &str) -> bool {
    path.get_ident()
        .is_some_and(|ident| ident_name(ident) == name)
}

/// The files a module's `path` attributes name, in their order: each `#[path =
/// "…"]`, and each `path = "…"` a `#[cfg_attr(…)]` holds, nested ones too.
fn path_values(attrs: &[syn::Attribute]) -> Vec<String> {
    fn of(meta: &syn::Meta, values: &mut Vec<String>) {
        match meta {
            syn::Meta::NameValue(nv) if nv.path.is_ident("path") => {
                if let Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    values.push(s.value());
                }
            }
            syn::Meta::List(list) if list.path.is_ident("cfg_attr") => {
                let parsed =
                    list.parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated);
                for meta in parsed.iter().flatten().skip(1) {
                    of(meta, values);
                }
            }
            _ => {}
        }
    }
    let mut values = Vec::new();
    for attr in attrs {
        of(&attr.meta, &mut values);
    }
    values
}

/// True if any attribute's path is the single name `ident`.
fn has_attr_path(attrs: &[syn::Attribute], ident: &str) -> bool {
    attrs.iter().any(|a| is_name(a.path(), ident))
}

/// True if any `#[derive(...)]` attribute lists a trait named `trait_name`.
fn derive_contains(attrs: &[syn::Attribute], trait_name: &str) -> bool {
    for attr in attrs {
        if !is_name(attr.path(), "derive") {
            continue;
        }
        let mut found = false;
        // parse_nested_meta walks each path inside the derive list.
        let _ = attr.parse_nested_meta(|meta| {
            if is_name(&meta.path, trait_name) {
                found = true;
            }
            Ok(())
        });
        if found {
            return true;
        }
    }
    false
}

/// Parse the `#[account(...)]` attribute of an Accounts field, returning the
/// structured constraints plus the extracted `seeds` list (also surfaced
/// separately for the top-level `pdas` array).
fn parse_account_attr(attrs: &[syn::Attribute]) -> (AccountConstraints, Vec<String>) {
    let mut constraints = AccountConstraints {
        init: false,
        init_if_needed: false,
        is_mut: false,
        signer: false,
        has_one: Vec::new(),
        seeds: Vec::new(),
        bump: false,
        close: None,
        owner: None,
        token: false,
        associated_token: false,
        realloc: false,
        raw: String::new(),
    };

    // Written plain only: `derive(Accounts)` reads no `#[r#account(...)]`, so no
    // constraint is in one.
    let account_attr = attrs.iter().find(|a| a.path().is_ident("account"));
    let attr = match account_attr {
        Some(a) => a,
        None => return (constraints, Vec::new()),
    };

    constraints.raw = tokens_string(attr);

    // The inner tokens of `account(...)` are a comma-separated meta list. We
    // tokenize once and scan structurally: `parse_nested_meta` handles the
    // scalar flags and `key = value` pairs; `seeds = [ ... ]` needs the raw
    // token walk because its value is a bracketed array.
    let inner_tokens = match attr.meta.require_list() {
        Ok(list) => list.tokens.clone(),
        Err(_) => proc_macro2::TokenStream::new(),
    };
    let metas = split_top_level_metas(inner_tokens);
    for meta in &metas {
        apply_meta(meta, &mut constraints);
    }

    let seeds = constraints.seeds.clone();
    (constraints, seeds)
}

/// A single top-level constraint fragment, e.g. `init`, `mut`, `has_one = x`,
/// or `seeds = [ a, b ]`, preserved as its own token stream.
struct MetaFragment {
    key: String,
    /// Tokens after the `=`, if any.
    value: Option<proc_macro2::TokenStream>,
}

/// Split the inner tokens of `account(...)` on top-level commas, capturing the
/// leading identifier and any `= <value>` tail for each fragment. Commas inside
/// `[]`, `()`, or `{}` are ignored so `seeds = [a, b]` stays intact.
fn split_top_level_metas(tokens: proc_macro2::TokenStream) -> Vec<MetaFragment> {
    use proc_macro2::TokenTree;

    let mut fragments = Vec::new();
    let mut key = String::new();
    let mut value: Option<proc_macro2::TokenStream> = None;
    let mut seen_eq = false;
    let mut value_acc = proc_macro2::TokenStream::new();

    let flush = |key: &mut String,
                 value: &mut Option<proc_macro2::TokenStream>,
                 seen_eq: &mut bool,
                 value_acc: &mut proc_macro2::TokenStream,
                 fragments: &mut Vec<MetaFragment>| {
        if key.is_empty() && value_acc.is_empty() && !*seen_eq {
            return;
        }
        let val = if *seen_eq {
            Some(std::mem::take(value_acc))
        } else {
            value.take()
        };
        fragments.push(MetaFragment {
            key: std::mem::take(key),
            value: val,
        });
        *seen_eq = false;
        *value_acc = proc_macro2::TokenStream::new();
    };

    for tt in tokens {
        match &tt {
            TokenTree::Punct(p) if p.as_char() == ',' => {
                flush(
                    &mut key,
                    &mut value,
                    &mut seen_eq,
                    &mut value_acc,
                    &mut fragments,
                );
            }
            TokenTree::Punct(p) if p.as_char() == '=' && !seen_eq => {
                seen_eq = true;
            }
            other => {
                if seen_eq {
                    value_acc.extend(std::iter::once(other.clone()));
                } else if key.is_empty() {
                    // First token of the fragment: expect the constraint name.
                    if let TokenTree::Ident(id) = other {
                        key = id.to_string();
                    } else {
                        // Path-like keys such as `token::mint`. Accumulate.
                        key = other.to_string();
                    }
                } else {
                    // Path continuation, e.g. the `::mint` in `token::mint`.
                    key.push_str(&other.to_string());
                }
            }
        }
    }
    flush(
        &mut key,
        &mut value,
        &mut seen_eq,
        &mut value_acc,
        &mut fragments,
    );

    fragments
}

fn apply_meta(meta: &MetaFragment, c: &mut AccountConstraints) {
    let key = meta.key.as_str();
    match key {
        "init" => c.init = true,
        "init_if_needed" => c.init_if_needed = true,
        "mut" => c.is_mut = true,
        "signer" => c.signer = true,
        "bump" => c.bump = true,
        "realloc" => c.realloc = true,
        "has_one" => {
            if let Some(v) = &meta.value {
                // has_one = x  (may carry `@ Error`; keep just the identifier).
                let s = v.to_string();
                let ident = s.split_whitespace().next().unwrap_or("").to_string();
                if !ident.is_empty() {
                    c.has_one.push(ident);
                }
            }
        }
        "close" => {
            if let Some(v) = &meta.value {
                c.close = Some(
                    v.to_string()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
        }
        "owner" => {
            if let Some(v) = &meta.value {
                c.owner = Some(
                    v.to_string()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
        }
        "seeds" => {
            if let Some(v) = &meta.value {
                c.seeds = parse_seed_array(v.clone());
            }
        }
        _ => {
            if key.starts_with("token::") || key == "token" {
                c.token = true;
            }
            if key.starts_with("associated_token::") || key == "associated_token" {
                c.associated_token = true;
            }
            if key.starts_with("realloc::") {
                c.realloc = true;
            }
        }
    }
}

/// Parse the `[ ... ]` value of a `seeds = [...]` constraint into one string
/// per top-level element.
fn parse_seed_array(tokens: proc_macro2::TokenStream) -> Vec<String> {
    use proc_macro2::TokenTree;

    // The value should be a single bracket Group; unwrap it if so.
    let inner = {
        let mut iter = tokens.clone().into_iter();
        match (iter.next(), iter.next()) {
            (Some(TokenTree::Group(g)), None)
                if g.delimiter() == proc_macro2::Delimiter::Bracket =>
            {
                g.stream()
            }
            _ => tokens,
        }
    };

    let mut elems = Vec::new();
    let mut current = proc_macro2::TokenStream::new();
    for tt in inner {
        match &tt {
            TokenTree::Punct(p) if p.as_char() == ',' => {
                let s = current.to_string();
                let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if !s.is_empty() {
                    elems.push(s);
                }
                current = proc_macro2::TokenStream::new();
            }
            other => current.extend(std::iter::once(other.clone())),
        }
    }
    let s = current.to_string();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if !s.is_empty() {
        elems.push(s);
    }
    elems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn laid_out(source: &str) -> bool {
        Tokens::lay_out(source.parse().expect("the source lexes")).is_some()
    }

    #[test]
    fn a_file_counts_its_answer_at_or_above_what_it_takes() {
        let source = r#"
#[program]
pub mod p {
    pub fn handle(ctx: Context<Do>, amount: u64, note: String) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Do<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    #[account(has_one = owner, constraint = a.b == "CTRL \" \\")]
    pub user: Signer<'info>,
}
fn f(v: &[u8], ctx: Ctx) -> u8 {
    let x = v[0] + 1;
    let y = Some(1).unwrap();
    if x > 2 { panic!("no {}", "CTRL") }
    unsafe { g() };
    let r = ctx.remaining_accounts;
    invoke(&ix, &accounts)?;
    let c: CpiContext<T> = todo();
    Transfer { from: a, to: b, lamports: 1 }.invoke_signed(&["CTRL"])?;
    let (k, bump) = Pubkey::find_program_address(&[b"v", "CTRL".as_ref()], &ID);
    x
}
impl S { fn m(&self) {} }
"#
        .replace("CTRL", "\u{1}\t");
        let label = "dir/a \"b\".rs";
        let (ast, tokens) = parse(&source).expect("the source parses");
        let mut visitor = FileVisitor::new(label, &tokens);
        visitor.visit_file(&ast);
        assert_eq!(visitor.full, None);
        let counted = visitor.size;
        let mut report = ScanReport::new(label.to_string(), 1);
        visitor.drain_into(&mut report);
        assert!(
            report.cpi_sites.len() >= 3 && report.pdas.len() == 2,
            "{report:?}"
        );
        let took = serde_json::to_vec(&report).expect("JSON").len();
        assert!(took <= counted, "{took} bytes, {counted} counted");
        assert!(counted - took < 256, "{took} bytes, {counted} counted");
    }

    #[test]
    fn groups_nest_up_to_the_limit() {
        let nest = |n: usize| format!("const X: u8 = {}1{};", "(".repeat(n), ")".repeat(n));
        assert!(laid_out(&nest(MAX_DEPTH)));
        assert!(!laid_out(&nest(MAX_DEPTH + 1)));
    }

    #[test]
    fn a_chain_runs_up_to_the_limit() {
        // `const X : bool =` and `true` are 6 tokens of the chain; `;` ends it.
        let chain = |n: usize| format!("const X: bool = {}true;", "!".repeat(n));
        assert!(laid_out(&chain(MAX_CHAIN - 6)));
        assert!(!laid_out(&chain(MAX_CHAIN - 5)));
        // A chain counts on through the groups it is nested in.
        let inner = "!".repeat(MAX_CHAIN / 2);
        assert!(!laid_out(&format!("const X: bool = {inner}({inner}true);")));
        assert!(!laid_out(&format!(
            "const X: bool = {inner}{{ {inner}true }};"
        )));
    }

    #[test]
    fn chains_end_only_where_the_tree_cannot_nest_on() {
        let half = "!".repeat(MAX_CHAIN * 3 / 4);
        let two = |sep: &str| format!("fn f() {{ let x = {half}true{sep} let y = {half}true; }}");
        assert!(laid_out(&two(";")), "a statement ends at ;");
        let ones = vec!["1"; MAX_CHAIN * 2].join(", ");
        assert!(
            laid_out(&format!("const X: [u8; 2] = [{ones}];")),
            "elements end at ,"
        );
        let args = vec!["B"; MAX_CHAIN].join(", ");
        assert!(
            !laid_out(&format!("type T = A<{args}>;")),
            "inside <…>, a , ends nothing"
        );
        let arrows = "fn() -> B, ".repeat(MAX_CHAIN / 5);
        assert!(
            !laid_out(&format!("type T = A<{arrows}u8>;")),
            "-> closes no <"
        );
        let items = "fn a() {} ".repeat(MAX_CHAIN / 2);
        assert!(laid_out(&items), "an item after a block starts anew");
        let docs = "#![doc = \"x\"]\n".repeat(MAX_CHAIN);
        assert!(laid_out(&docs), "an inner attribute ends a chain");
        let blocks = " + {1}".repeat(MAX_CHAIN);
        assert!(
            !laid_out(&format!("const X: u8 = {{1}}{blocks};")),
            "an operator after a block goes on"
        );
        let calls = "(1)".repeat(MAX_CHAIN);
        assert!(
            !laid_out(&format!("const X: u8 = {{f}}{calls};")),
            "a call after a block goes on"
        );
        let elses = " else if a {}".repeat(MAX_CHAIN / 4);
        assert!(
            !laid_out(&format!("fn f() {{ if a {{}}{elses} }}")),
            "else after a block goes on"
        );
        let outer = "#[doc = \"x\"] 1 + ".repeat(MAX_CHAIN / 3);
        assert!(
            !laid_out(&format!("const X: u8 = {outer}1;")),
            "an outer attribute ends nothing"
        );
    }

    #[test]
    fn a_comma_in_a_closures_parameters_ends_no_chain() {
        let pairs = "|a, b| ".repeat(MAX_CHAIN / 5 + 1);
        assert!(
            !laid_out(&format!("fn f() {{ let x = {pairs}1; }}")),
            "each closure nests in the one before"
        );
        let closures = "|a, b| a, ".repeat(MAX_CHAIN);
        assert!(
            laid_out(&format!("const X: [u8; 1] = [{closures}];")),
            "a , after a closure's body ends the chain"
        );
        let ors = "a || b, ".repeat(MAX_CHAIN);
        assert!(
            laid_out(&format!("const X: [bool; 1] = [{ors}];")),
            "|| opens no parameters"
        );
        let arms = "A | B => 1, ".repeat(MAX_CHAIN / 2);
        assert!(
            laid_out(&format!("fn f() {{ match x {{ {arms} }} }}")),
            "=> closes them"
        );
    }

    #[test]
    fn an_attribute_that_starts_an_item_ends_the_chain() {
        let docs = "/// a line\n".repeat(MAX_CHAIN);
        assert!(laid_out(&format!("{docs}fn f() {{}}")), "before an item");
        let attrs = "#[allow(dead_code)] ".repeat(MAX_CHAIN);
        assert!(laid_out(&format!("{attrs}fn f() {{}}")), "before an item");
        assert!(
            laid_out(&format!("fn f() {{ {attrs}let x = 1; }}")),
            "before a statement"
        );
        assert!(
            laid_out(&format!("struct S {{ a: u8, {attrs}b: u8 }}")),
            "before a field"
        );
    }

    #[test]
    fn a_file_nested_too_deeply_is_not_parsed() {
        let deep = format!("fn f() {{ let x = {}true; }}", "!".repeat(MAX_CHAIN));
        assert_eq!(
            parse(&deep).err().as_deref(),
            Some("nested or chained too deeply to parse")
        );
        assert!(scan_source("deep.rs", &deep).is_none());
        assert_eq!(
            parse("fn f( {").err().as_deref(),
            Some("does not parse as Rust")
        );
    }

    #[test]
    fn a_byte_order_mark_and_a_shebang_are_left_out_as_syn_leaves_them() {
        let (ast, _) =
            parse("\u{feff}#!/usr/bin/env run-cargo-script\nfn main() {}\n").expect("parses");
        assert_eq!(
            ast.shebang.as_deref(),
            Some("#!/usr/bin/env run-cargo-script")
        );
        let (ast, _) = parse("#![allow(dead_code)]\nfn main() {}\n").expect("parses");
        assert_eq!(ast.shebang, None);
        let report = scan_source("s.rs", "#!/bin/x\nfn f() { let y = a + b; }\n").expect("parses");
        assert_eq!(report.arithmetic_sites[0].line, 2);
    }

    /// Checks every expression outside an attribute: its first and last tokens, as
    /// found down its operands, are where syn's span of it starts and ends.
    struct Ends<'t> {
        visitor: FileVisitor<'t>,
        checked: usize,
    }

    impl<'ast> Visit<'ast> for Ends<'_> {
        fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

        fn visit_expr(&mut self, e: &'ast Expr) {
            let whole = e.span();
            let (first, last) = (self.visitor.first(e), self.visitor.last(e));
            assert_eq!(
                (first.start(), last.end()),
                (whole.start(), whole.end()),
                "{}",
                tokens_string(e)
            );
            self.checked += 1;
            syn::visit::visit_expr(self, e);
        }
    }

    const SHAPES: &str = r#"
        fn shapes() {
            let a = x.checked_add(y).unwrap().pow(2) as u64 + b[i][j] * -c;
            let b = 'outer: loop { break 'outer 1; };
            let c = move |p: u8| -> u8 { p + 1 };
            let d = async move { f().await? };
            let e = <T as Trait>::f::<u8>(1) + S::<u8> { a: 1, ..d };
            let f = if a { 1 } else if b { 2 } else { 3 };
            let g = match x { #![allow(x)] 1..=-1 => 0, _ => 1 };
            let h = &mut *p as *const dyn Fn(u8) -> u8 as usize;
            let i = (1, 2).0 + t.0.1 + [0u8; 4][..2].len() + (a..).len() + (..=b).len();
            let j = #[cfg(x)] unsafe { g() } + const { 1 } + 'b: { 2 };
            let k = x as fn() -> u8 as Box<dyn Fn() -> u8 + Send>;
            let l = return;
            let m = || continue;
            let n = vec![1, 2] + m!{} + n![];
            let o = || yield 1;
            let p = a = b;
            let q = while x {} == for _ in y {};
            let r = x as Box<dyn A<B> + 'a>;
            let s = &raw const x;
        }
    "#;

    #[test]
    fn an_expressions_ends_are_where_syns_span_of_it_ends() {
        let mut checked = 0;
        for source in [
            SHAPES,
            include_str!("scan.rs"),
            include_str!("mem.rs"),
            include_str!("confine.rs"),
            include_str!("bin/audit-mem.rs"),
            include_str!("bin/audit-scan.rs"),
        ] {
            let (ast, tokens) = parse(source).expect("parses");
            let mut ends = Ends {
                visitor: FileVisitor::new("x.rs", &tokens),
                checked: 0,
            };
            ends.visit_file(&ast);
            checked += ends.checked;
            proc_macro2::extra::invalidate_current_thread_spans();
        }
        assert!(checked > 5_000, "{checked} expressions");
    }

    #[test]
    fn a_snippet_is_the_expressions_tokens_collapsed_and_cut() {
        let source = "fn f() {\n    let v = ctx.accounts\n        .vault.amount.checked_add(x).unwrap();\n    \
                      let w = a + b;\n    let s = msg(\"a   b\").expect(\"e\");\n    let t = g(|| {}).unwrap();\n    \
                      let long = aaaaaaaaaa + bbbbbbbbbb + cccccccccc + dddddddddd + eeeeeeeeee + ffffffffff + gggggggggg;\n}\n";
        let report = scan_source("f.rs", source).expect("parses");
        let panics: Vec<&str> = report
            .panic_sites
            .iter()
            .map(|p| p.snippet.as_str())
            .collect();
        assert_eq!(
            panics,
            [
                "ctx . accounts . vault . amount . checked_add (x) . unwrap ()",
                "msg (\"a b\") . expect (\"e\")",
                "g (|| { }) . unwrap ()",
            ]
        );
        let sums: Vec<&str> = report
            .arithmetic_sites
            .iter()
            .map(|a| a.snippet.as_str())
            .collect();
        assert_eq!(sums[0], "a + b");
        assert_eq!(
            sums[1],
            "aaaaaaaaaa + bbbbbbbbbb + cccccccccc + dddddddddd + eeeeeeeeee + ffffffffff + gg..."
        );
        assert_eq!(report.panic_sites[0].line, 3);
        assert_eq!(report.arithmetic_sites[0].line, 4);
    }

    /// The snippet of each `a + b` in the file, as `truncate_snippet` makes it from
    /// the whole expression: what a render from the file's tokens must give.
    struct Sums(Vec<String>);

    impl<'ast> Visit<'ast> for Sums {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            self.0.push(truncate_snippet(&tokens_string(node)));
            syn::visit::visit_expr_binary(self, node);
        }
    }

    #[test]
    fn a_token_is_kept_only_as_far_as_a_snippet_shows_it() {
        // A literal of a million spaces that both sites' snippets start at.
        let spaces = " ".repeat(1_000_000);
        let source = format!("fn f() {{ let x = \"a{spaces}b\" + c + d; }}\n");
        let (_, tokens) = parse(&source).expect("parses");
        assert!(tokens.text.len() < 200, "{} bytes kept", tokens.text.len());
        let report = scan_source("f.rs", &source).expect("parses");
        let sums: Vec<&str> = report
            .arithmetic_sites
            .iter()
            .map(|a| a.snippet.as_str())
            .collect();
        assert_eq!(sums, ["\"a b\" + c + d", "\"a b\" + c"]);
        // A token cut near 80 characters, with and without whitespace at the cut,
        // where the snippet starts and further in, renders as the whole one does.
        let x = |n: usize| "x".repeat(n);
        let literals = [
            format!("\"{}\"", x(79)),
            format!("\"{}y\"", x(79)),
            format!("\"{}\t\n  yy\"", x(79)),
            format!("\"{}\u{3000}\"", x(79)),
            format!("\"{}{spaces}\"", x(79)),
            format!("\"{}  z  \"", x(78)),
            format!("r#\"  {}  \"#", x(90)),
        ];
        for prefix in [String::new(), "c + ".to_string(), format!("{} + ", x(70))] {
            for literal in &literals {
                let source = format!("fn f() {{ let v = {prefix}{literal} + d; }}\n");
                let mut whole = Sums(Vec::new());
                whole.visit_file(&syn::parse_file(&source).expect("parses"));
                let report = scan_source("f.rs", &source).expect("parses");
                let rendered: Vec<&str> = report
                    .arithmetic_sites
                    .iter()
                    .map(|a| a.snippet.as_str())
                    .collect();
                assert_eq!(rendered, whole.0, "{prefix:.20} {literal:.90}");
            }
        }
    }
}
