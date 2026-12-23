//! Where audit-scan and audit-mem may read and write: the rules of
//! `scripts/lib/confine.sh`, which the bundled shell entry points source, in its
//! words. The items audit-logs' `confine.rs` holds too (`Stop`, `refuse`,
//! `working_tree`, `self_check`, `stays_inside`, `os_message`, `invalid`, `c_name`
//! and `open_at`) are copied from it unchanged, and `hgit`'s pins are the ones
//! confine.sh's `hgit` passes; `scripts/tests/test-auditor-tools.sh` checks both.
//!
//! The working tree (WT) is the physical working directory, resolved once. A path
//! argument is relative, non-empty, at most 1024 bytes and free of control
//! characters; it does not start with `-` or `~`, has no empty, `.` or `..`
//! component once one leading `./` is dropped, passes through no symbolic link and
//! resolves inside WT. A run directory is `audit_<n>` or `incident_<n>` (n of 1 to
//! 6 digits), as the disk spells it, directly in WT: a real directory, holding no
//! symbolic link (in default mode, none that leads out of it), tracked by no
//! repository in any letter case, whose `.gitignore` holds exactly `*`, as
//! `scripts/rundir.sh check` checks it. git runs only as `hgit` runs it: found on
//! a PATH with every entry inside WT, or inside the tree WT lies in, removed
//! (by identity, not spelling), with an environment of its own that allows no
//! transport, and with the repository's config pinned off; it never starts on a
//! repository holding a file it would wait on for good (a named pipe or device,
//! as confine.sh's `confine_git_check` finds one), and it is killed when it has
//! not answered in time. The only other program started is
//! audit-scan itself, by the path it runs from, to parse one file in a child: the
//! file's bytes on its stdin, no environment, killed past a time limit. A file is
//! made through its directory's descriptor, never through a link and never over a
//! name that exists.
//!
//! The mode (OUTPUT-RULES.md Rule 11f) is read once, as confine.sh's
//! `confine_mode` reads it (`mode`): default, where a check that would refuse a
//! repository for what it contains goes on, or strict, which keeps those
//! refusals. The tools take no `--strict`.

use std::cell::OnceCell;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::c_int;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
use libc::__errno as errno_location;
#[cfg(any(target_os = "linux", target_os = "emscripten"))]
use libc::__errno_location as errno_location;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
use libc::__error as errno_location;
use walkdir::WalkDir;

/// The longest path argument accepted, in bytes.
pub const MAX_PATH: usize = 1024;

/// The largest file read whole: a source file audit-scan parses, or a guard
/// audit-mem hashes.
pub const MAX_FILE: u64 = 4 << 20;

/// The marker of the contract this build keeps. Every call a rule pre-approves
/// names it (`audit-scan --contract=1 …`, `audit-mem <subcommand> --contract=1
/// …`), and a build made before the contract refuses it, so such a rule never
/// runs one. It changes nothing; a later contract would be `--contract=2`, which
/// this build refuses.
pub const CONTRACT: &str = "--contract=1";

/// Why a word that starts with `--contract` is refused where it stands: this
/// build's marker out of its place (`place` says where it goes), or a contract
/// this build does not keep.
pub fn contract_word(word: &[u8], place: &str) -> String {
    if word == CONTRACT.as_bytes() {
        format!("{CONTRACT} comes {place}, once")
    } else {
        format!(
            "{} names a contract this build does not keep (it keeps {CONTRACT}); rebuild it with \
             cargo build --release --locked in tools/auditor-tools",
            shown(word)
        )
    }
}

/// Ends a run with an exit status and one stderr line: 2 for a refusal, 1 for a
/// file that cannot be read or written.
pub struct Stop(pub u8, pub String);

/// A refusal (exit 2): `refused: <why>`.
pub fn refuse(why: String) -> Stop {
    Stop(2, format!("refused: {why}"))
}

/// The physical working directory, resolved once (a link above it is the
/// operator's and is followed here, and only here).
pub fn working_tree() -> Result<PathBuf, Stop> {
    std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .map_err(|e| {
            refuse(format!(
                "cannot resolve the working directory: {}",
                os_message(&e)
            ))
        })
}

/// Refuses a working directory whose physical path holds a control character,
/// in the words of `scripts/lib/confine.sh`, which refuses it too.
pub fn plain_working_tree(wt: &Path) -> Result<(), Stop> {
    if wt
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|&c| c < 0x20 || c == 0x7F)
    {
        return Err(refuse(
            "the working directory path holds a control character".into(),
        ));
    }
    Ok(())
}

/// Refuses to run from a path that a quoted `Bash("<root>/…")` rule could not match
/// as written, or from an installation inside the working directory (Rule 11e),
/// in the words of `scripts/lib/confine.sh`. The path is checked as it was invoked
/// (argv[0], when it names a path), as the system names the executable, and with
/// every link resolved, as the recipes check theirs; whether it lies inside the
/// working directory is decided by identity (device and inode) along its
/// ancestors, as `confine_inside` decides it, since one directory has several
/// spellings (through `/System/Volumes/Data` on macOS).
pub fn self_check(wt: &Path) -> Result<(), Stop> {
    let exe = std::env::current_exe()
        .map_err(|e| refuse(format!("cannot resolve its own path: {}", os_message(&e))))?;
    let real = exe
        .canonicalize()
        .map_err(|e| refuse(format!("cannot resolve its own path: {}", os_message(&e))))?;
    let invoked = std::env::args_os()
        .next()
        .map(PathBuf::from)
        .filter(|p| p.as_os_str().as_bytes().contains(&b'/'))
        .map(|p| wt.join(p))
        .unwrap_or_else(|| exe.clone());
    for p in [&invoked, &exe, &real] {
        if p.as_os_str()
            .as_bytes()
            .iter()
            .any(|&c| matches!(c, b'"' | b'$' | b'`' | b'\\') || c < 0x20 || c == 0x7F)
        {
            return Err(refuse(
                "the installation path holds a quote, $, a backtick, a backslash or a control \
                 character, so its quoted call cannot match as written"
                    .into(),
            ));
        }
    }
    let inside = fs::metadata(wt).is_ok_and(|w| {
        real.ancestors()
            .any(|a| fs::metadata(a).is_ok_and(|m| m.dev() == w.dev() && m.ino() == w.ino()))
    });
    if real.starts_with(wt) || inside {
        return Err(refuse(
            "the installation lies inside the working directory; install it outside the tree \
             under audit, or run from a directory that does not contain it (Rule 11e)"
                .into(),
        ));
    }
    Ok(())
}

/// Whether this process may search the directory `dir`: `access(dir, X_OK)`.
fn searchable(dir: &Path) -> bool {
    let Ok(name) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `name` is NUL-terminated; access only reads it.
    unsafe { libc::access(name.as_ptr(), libc::X_OK) == 0 }
}

/// `realpath(WT/p)` must stay under WT, and not be WT itself. Whether it lies
/// there is decided by identity (device and inode) along its ancestors, as
/// `self_check` decides it, since one directory has several spellings (through
/// `/System/Volumes/Data` on macOS, or in other letters on a volume that ignores
/// letter case).
pub fn stays_inside(wt: &Path, path: &Path) -> bool {
    let (Ok(real), Ok(w)) = (path.canonicalize(), fs::metadata(wt)) else {
        return false;
    };
    let is_wt = |a: &Path| fs::metadata(a).is_ok_and(|m| m.dev() == w.dev() && m.ino() == w.ino());
    !is_wt(&real) && real.ancestors().any(is_wt)
}

/// An OS error's text without Rust's " (os error N)" suffix, as Python's
/// `strerror` reads.
pub fn os_message(e: &io::Error) -> String {
    let text = e.to_string();
    match text.find(" (os error ") {
        Some(i) => text[..i].to_string(),
        None => text,
    }
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

fn c_name(name: &[u8]) -> io::Result<CString> {
    CString::new(name).map_err(|_| invalid("a NUL in a name"))
}

/// `openat(dir, name, flags | O_CLOEXEC, mode)`.
fn open_at(dir: RawFd, name: &[u8], flags: c_int, mode: libc::c_uint) -> io::Result<OwnedFd> {
    let name = c_name(name)?;
    // SAFETY: `name` is a NUL-terminated string that outlives the call, and `dir` is
    // AT_FDCWD or a descriptor the caller holds open.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor openat just returned, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A character never accepted in a stored field and never printed raw: a C0
/// control, DEL, a C1 control, the line and paragraph separators, a bidirectional
/// control, or a code point Unicode marks default-ignorable. The list is
/// audit-logs' `unsafe_char`, the recipes' `_UNSAFE`.
pub fn unsafe_char(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{1f}'
        | '\u{7f}'..='\u{9f}'
        | '\u{ad}'
        | '\u{34f}'
        | '\u{61c}'
        | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{fff8}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}')
}

/// Text for a message, as confine.sh's `confine_shown` prints it: each control
/// character as `?`, cut after 200 bytes. It masks more than `confine_shown`,
/// which under LC_ALL=C takes the C0 controls and DEL alone: each byte that is
/// not UTF-8 and each character `unsafe_char` lists is a `?` here as well, and
/// the cut falls between characters. The two print the same for ASCII text, and
/// for other UTF-8 text that holds no character `unsafe_char` lists, up to the cut.
pub fn shown(raw: &[u8]) -> String {
    let mut s = String::new();
    for c in String::from_utf8_lossy(raw).chars() {
        let c = if unsafe_char(c) || c == char::REPLACEMENT_CHARACTER {
            '?'
        } else {
            c
        };
        if s.len() + c.len_utf8() > 200 {
            s.push_str("...");
            break;
        }
        s.push(c);
    }
    s
}

/// JSON text with every character `unsafe_char` lists from DEL up written as a
/// `\u` escape, so no output prints one raw. serde_json escapes the C0 controls in
/// strings already (a newline left is the layout of `--pretty`); this adds DEL,
/// the C1 controls, the bidirectional and the invisible ones. They occur only
/// inside strings, where an escape stands for the same character.
pub fn json_text(json: String) -> String {
    let escaped = |c: char| c >= '\u{7f}' && unsafe_char(c);
    if !json.chars().any(escaped) {
        return json;
    }
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        if escaped(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A path argument that passed the grammar: as given (`arg`), as given less one
/// leading `./` (`raw`), and its components (none for `.`, the working directory
/// itself). `check` names it as given in a refusal, as `confine_path` does, and so
/// does a tool that refuses what `check` found there; the messages of `--out` name
/// the file it writes, `raw`.
pub struct Rel {
    pub arg: Vec<u8>,
    pub raw: Vec<u8>,
    pub parts: Vec<Vec<u8>>,
}

impl Rel {
    /// The path relative to WT, `.` for WT itself.
    pub fn path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.raw))
    }

    pub fn shown(&self) -> String {
        shown(&self.raw)
    }

    /// The argument as given, `./` and all, as `confine_path` names a path in
    /// its refusals.
    pub fn given(&self) -> String {
        shown(&self.arg)
    }

    pub fn full(&self, wt: &Path) -> PathBuf {
        self.prefix(wt, self.parts.len())
    }

    fn prefix(&self, wt: &Path, n: usize) -> PathBuf {
        let mut p = wt.to_path_buf();
        for part in &self.parts[..n] {
            p.push(OsStr::from_bytes(part));
        }
        p
    }
}

/// The grammar every path argument must meet before anything is looked up, as
/// `confine_path` checks it, in its words. `what` names the argument in a
/// message; `dot` accepts `.` for the working directory.
pub fn rel(what: &str, arg: &OsStr, dot: bool) -> Result<Rel, Stop> {
    let raw = arg.as_bytes();
    if dot && raw == b"." {
        return Ok(Rel {
            arg: raw.to_vec(),
            raw: raw.to_vec(),
            parts: Vec::new(),
        });
    }
    let s = shown(raw);
    if raw.is_empty() {
        return Err(refuse(format!("{what} is empty")));
    }
    if raw.len() > MAX_PATH {
        return Err(refuse(format!("{what} is longer than {MAX_PATH} bytes")));
    }
    if raw.iter().any(|&c| c < 0x20 || c == 0x7F) {
        return Err(refuse(format!("{what} holds a control character: {s}")));
    }
    if raw[0] == b'/' {
        return Err(refuse(format!(
            "{what} must be relative to the working directory: {s}"
        )));
    }
    if matches!(raw[0], b'-' | b'~') {
        return Err(refuse(format!("{what} may not start with - or ~: {s}")));
    }
    let p = raw.strip_prefix(b"./").unwrap_or(raw);
    let parts: Vec<Vec<u8>> = p.split(|&c| c == b'/').map(<[u8]>::to_vec).collect();
    if parts
        .iter()
        .any(|c| c.is_empty() || c == b"." || c == b"..")
    {
        return Err(refuse(format!(
            "{what} has an empty, . or .. component: {s}"
        )));
    }
    Ok(Rel {
        arg: raw.to_vec(),
        raw: p.to_vec(),
        parts,
    })
}

/// What a confined path names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Dir,
    File,
    Absent,
}

/// Checks a path that passed `rel` against the tree, as `confine_path` does:
/// every name on the way is checked with lstat and must not be a symbolic link,
/// every name before the last must be a directory, an existing last name must be a
/// regular file or a directory, and what it names (or, when absent, the directory
/// it would be made in) must resolve inside WT to a directory this process may
/// search, as `cd -P` needs. A name lstat cannot find or cannot name (one longer
/// than a name may be, say) is absent, as `[ -e ]` reads it.
pub fn check(wt: &Path, r: &Rel, what: &str) -> Result<Kind, Stop> {
    let s = r.given();
    let mut kind = Kind::Dir;
    let mut resolve = wt.to_path_buf();
    for n in 1..=r.parts.len() {
        let here = r.prefix(wt, n);
        match fs::symlink_metadata(&here) {
            Ok(md) if md.file_type().is_symlink() => {
                return Err(refuse(format!(
                    "{what} passes through a symbolic link: {s}"
                )))
            }
            Ok(md) if n < r.parts.len() => {
                if !md.is_dir() {
                    return Err(refuse(format!(
                        "{what} has a component that is not a directory: {s}"
                    )));
                }
                resolve = here;
            }
            Ok(md) => {
                if md.is_dir() {
                    kind = Kind::Dir;
                    resolve = here;
                } else if md.is_file() {
                    kind = Kind::File;
                } else {
                    return Err(refuse(format!(
                        "{what} is not a regular file or a directory: {s}"
                    )));
                }
            }
            Err(_) => {
                kind = Kind::Absent;
                break;
            }
        }
    }
    let real = resolve
        .canonicalize()
        .ok()
        .filter(|real| searchable(real))
        .ok_or_else(|| refuse(format!("{what} cannot be resolved: {s}")))?;
    if !real.starts_with(wt) {
        return Err(refuse(format!(
            "{what} resolves outside the working directory: {s}"
        )));
    }
    Ok(kind)
}

/// `audit_<n>` or `incident_<n>`, n of 1 to 6 digits (`confine_rundir_name`).
pub fn is_run_dir_name(part: &[u8]) -> bool {
    let n = part
        .strip_prefix(b"audit_")
        .or_else(|| part.strip_prefix(b"incident_"));
    match n {
        Some(n) => (1..=6).contains(&n.len()) && n.iter().all(u8::is_ascii_digit),
        None => false,
    }
}

/// The name WT's listing gives the entry that holds the run directory `name`, when
/// it spells it otherwise, as `confine_spelled` finds it: on a volume that ignores
/// letter case, `audit_1` also opens a folder `AUDIT_1`. The first such name in
/// byte order; `None` when the listing holds `name` itself, or no spelling of it.
fn spelled_otherwise(wt: &Path, name: &[u8]) -> Option<Vec<u8>> {
    let mut others = Vec::new();
    for entry in fs::read_dir(wt).ok()?.filter_map(Result::ok) {
        let n = entry.file_name().into_vec();
        if n == name {
            return None;
        }
        if n.eq_ignore_ascii_case(name) {
            others.push(n);
        }
    }
    others.into_iter().min()
}

/// Whether nothing is at `path`: lstat finds no entry there.
pub fn absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// A regular file, not a link, holding exactly `*`, one newline allowed after it
/// (`confine_ignore_all`).
pub fn ignores_all(path: &Path) -> bool {
    let regular = fs::symlink_metadata(path).is_ok_and(|md| md.file_type().is_file());
    let mut text = Vec::new();
    regular
        && fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .and_then(|f| f.take(16).read_to_end(&mut text))
            .is_ok()
        && (text == b"*" || text == b"*\n")
}

/// Whether the tree under `dir`, an absolute path, holds a symbolic link,
/// never following one (`find <dir> -type l`): in strict mode any link; in
/// default mode one that cannot be resolved, or resolves neither to `dir` nor
/// below it (`inside`), as `confine_rundir` takes it. An entry that cannot be
/// read is an error.
pub fn holds_link(dir: &Path) -> io::Result<bool> {
    let any = strict();
    for entry in WalkDir::new(dir).follow_links(false) {
        let entry = entry.map_err(io::Error::from)?;
        if entry.path_is_symlink()
            && (any
                || !entry
                    .path()
                    .canonicalize()
                    .is_ok_and(|real| inside(&real, dir)))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Checks a run directory as `confine_rundir` does, in its words, with `what`
/// naming the argument it came from: the name, then a real directory, holding no
/// symbolic link (`holds_link`: in default mode none that leads out of it), in a
/// repository holding no file git would wait on (`Git::files`), tracked by no
/// repository in any letter case, named as the disk spells it
/// (`spelled_otherwise`), with a `.gitignore` of exactly `*`. In default
/// mode, when git cannot tell whether it is tracked, or is not on PATH, the
/// `.gitignore` alone decides, as `confine_rundir` takes it there; and for a call
/// that only reads (`reading`), a run directory with no `.gitignore` is taken
/// when git says it is untracked. Returns its lstat.
pub fn run_dir(
    wt: &Path,
    git: &mut Git,
    name: &[u8],
    what: &str,
    reading: bool,
) -> Result<Metadata, Stop> {
    let strict = strict();
    let found = if strict {
        git.need().map(|()| true)?
    } else {
        git.found()?
    };
    let s = shown(name);
    if !is_run_dir_name(name) {
        return Err(refuse(format!(
            "{what} must be a run directory named audit_<n> or incident_<n> in the working directory: {s}"
        )));
    }
    let dir = wt.join(OsStr::from_bytes(name));
    let md = match fs::symlink_metadata(&dir) {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(refuse(format!("{what} is a symbolic link: {s}")))
        }
        Ok(md) if md.is_dir() => md,
        _ => return Err(refuse(format!("{what} is not an existing directory: {s}"))),
    };
    match holds_link(&dir) {
        Ok(false) => {}
        Ok(true) => return Err(refuse(format!("{what} holds a symbolic link: {s}"))),
        Err(_) => return Err(refuse(format!("{what} cannot be fully read: {s}"))),
    }
    let mut untracked = false;
    if found {
        git.files()?;
        match git.tracked(&[name]) {
            Some(listed) if listed.is_empty() => untracked = true,
            Some(_) => return Err(refuse(format!("{what} is tracked by git: {s}"))),
            None if strict => {
                return Err(refuse(format!(
                    "git cannot tell whether {what} is tracked: {s}"
                )))
            }
            None => {}
        }
    }
    // Named as the disk spells it, as `rundir.sh new` makes it and as the markers
    // are read; after the tracked check, which looks in any letter case, so a
    // folder git tracks is refused for that.
    if let Some(disk) = spelled_otherwise(wt, name) {
        return Err(refuse(format!(
            "{what} is spelled {} on disk, and a run directory's name is lowercase: {s}",
            shown(&disk)
        )));
    }
    let ignore = dir.join(".gitignore");
    if !ignores_all(&ignore) && !(reading && !strict && untracked && absent(&ignore)) {
        return Err(refuse(format!(
            "{what} has no .gitignore holding exactly *: {s}"
        )));
    }
    Ok(md)
}

/// The installation audit-scan and audit-mem were built in, as audit-logs takes
/// its own: the safe-directory file (`Mode`) is read there.
const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// The mode, as confine.sh's `confine_mode` reads it (OUTPUT-RULES.md Rule 11f).
pub struct Mode {
    /// Strict mode, which keeps the refusals Rule 11f lists; else default mode.
    pub strict: bool,
    /// For an `AUDITOR_STRICT` value read as on that is no word for on, the note
    /// `AUDITOR_STRICT is '<v>', read as on`, which each tool prints once.
    pub note: Option<String>,
    /// What git reads as its global config (`CONFINE_GIT_GLOBAL`): no file in
    /// strict mode; in default mode the installation's
    /// `scripts/lib/safe-directory.gitconfig`, which trusts a repository another
    /// user owns (git's safe.directory), or no file when the installation cannot
    /// be resolved. `hgit`'s pins switch off every key known to name a program, so
    /// git's ownership check adds nothing to these reads.
    global: OsString,
}

static MODE: OnceLock<Mode> = OnceLock::new();

/// The mode, read once. Strict mode is on when `AUDITOR_STRICT` is `1`, `true`,
/// `yes` or `on` in any letter case, or any value but those, `0`, `false`, `no`
/// and `off` (read as on, with a note); or when a run directory of WT holds a
/// marker (`marked`). Nothing turns it off again.
pub fn mode() -> &'static Mode {
    MODE.get_or_init(|| {
        let v = std::env::var_os("AUDITOR_STRICT").unwrap_or_default();
        let is = |words: &[&str]| {
            words
                .iter()
                .any(|w| v.as_bytes().eq_ignore_ascii_case(w.as_bytes()))
        };
        let (on, note) = if v.is_empty() || is(&["0", "false", "no", "off"]) {
            (false, None)
        } else if is(&["1", "true", "yes", "on"]) {
            (true, None)
        } else {
            let v = shown(v.as_bytes());
            (true, Some(format!("AUDITOR_STRICT is '{v}', read as on")))
        };
        let strict = on || working_tree().is_ok_and(|wt| marked(&wt));
        let global = match Path::new(ROOT).canonicalize() {
            Ok(root) if !strict => root
                .join("scripts/lib/safe-directory.gitconfig")
                .into_os_string(),
            _ => OsString::from("/dev/null"),
        };
        Mode {
            strict,
            note,
            global,
        }
    })
}

/// Whether strict mode is on (`mode`).
pub fn strict() -> bool {
    mode().strict
}

/// Whether a run directory of WT holds a marker that counts, as `confine_mode`
/// reads the markers: an entry named `strict`, of any kind, in a directory whose
/// name `is_run_dir_name` takes, unless git tracks anything under that directory,
/// which is then the repository's. git is asked once, for them all, and only when
/// there is one, with strict mode's global config (none), whatever the mode; when
/// it cannot tell, every marker counts.
fn marked(wt: &Path) -> bool {
    let Ok(entries) = fs::read_dir(wt) else {
        return false;
    };
    let found: Vec<Vec<u8>> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().into_vec())
        .filter(|n| {
            is_run_dir_name(n)
                && fs::symlink_metadata(wt.join(OsStr::from_bytes(n)).join("strict")).is_ok()
        })
        .collect();
    if found.is_empty() {
        return false;
    }
    let mut git = Git::with_global(wt, OsStr::new("/dev/null"));
    let names: Vec<&[u8]> = found.iter().map(Vec::as_slice).collect();
    let listed = match git.need() {
        Ok(()) => git.tracked(&names),
        Err(_) => None,
    };
    let Some(listed) = listed else {
        return true;
    };
    let tracked: Vec<Vec<u8>> = listed
        .split(|&b| b == b'\n')
        .filter_map(run_dir_of)
        .collect();
    found.iter().any(|n| !tracked.contains(n))
}

/// The run directory a path `ls-files` printed lies under, as `confine_mode`
/// reads it: past a quote git may open the path with, up to its first `/`, with
/// `audit_` or `incident_` in lowercase.
fn run_dir_of(line: &[u8]) -> Option<Vec<u8>> {
    let line = line.strip_prefix(b"\"").unwrap_or(line);
    let first = line.split(|&b| b == b'/').next()?;
    let (kind, rest) = first.split_at(first.iter().position(|&b| b == b'_')?);
    let kind: &[u8] = if kind.eq_ignore_ascii_case(b"audit") {
        b"audit"
    } else if kind.eq_ignore_ascii_case(b"incident") {
        b"incident"
    } else {
        return None;
    };
    Some([kind, rest].concat())
}

/// The `-c` pins of confine.sh's `hgit`, in its order.
pub const HGIT_PINS: &[&str] = &[
    "core.fsmonitor=false",
    "core.pager=cat",
    "core.hooksPath=/dev/null",
    "core.untrackedCache=false",
    "log.showSignature=false",
    "gpg.program=false",
    "gpg.ssh.program=false",
    "gpg.x509.program=false",
    "protocol.allow=never",
    "diff.external=",
    "core.bigFileThreshold=512m",
    "core.attributesFile=/dev/null",
    "core.excludesFile=/dev/null",
    "diff.orderFile=/dev/null",
    "mailmap.file=/dev/null",
    "color.ui=never",
    "color.diff=never",
    "color.grep=never",
    "color.decorate=never",
    "core.quotePath=false",
    "i18n.logOutputEncoding=UTF-8",
    "format.pretty=medium",
    "log.diffMerges=separate",
    "submodule.recurse=false",
    "diff.submodule=short",
    "grep.patternType=basic",
    "grep.extendedRegexp=false",
    "log.showRoot=true",
    "core.useReplaceRefs=false",
    "core.commitGraph=false",
];

/// How long git may take to answer one question. git that has not answered by
/// then, one blocked opening a named pipe in the repository, say, is killed, and
/// cannot tell.
pub const GIT_TIME: Duration = Duration::from_secs(10);

/// Whether git, asked about a directory, answered that no repository there is one
/// it can use, as `confine_no_repo` takes it: exit 128 and stderr starting with
/// "fatal: not a git repository", or with "fatal: gitfile does not point to a valid
/// repository", the words git 2.56 and later use where a `.git` file names none
/// (earlier versions say "not a git repository: <dir>" there). No part of other
/// text counts: git's messages can quote a name the repository chose. Nor do the
/// words git 2.54 and later stop with at a `.git` that is neither a regular file
/// nor a directory, or that stat cannot read ("not a regular file", "error
/// reading"): git looks no further, but a repository above may still hold the
/// directory in its work tree.
fn no_repository(code: Option<i32>, stderr: &[u8]) -> bool {
    const WORDS: [&[u8]; 2] = [
        b"fatal: not a git repository",
        b"fatal: gitfile does not point to a valid repository",
    ];
    code == Some(128) && WORDS.iter().any(|w| stderr.starts_with(w))
}

/// Whether two stats name the same file: its device and inode.
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Whether `path` (absolute) is `dir` or lies below it, as `confine_inside`
/// decides it: by identity along `path`'s ancestors, never by spelling, since one
/// directory has several spellings (through `/System/Volumes/Data` on macOS, or in
/// other letters on a volume that ignores letter case).
fn inside(path: &Path, dir: &Path) -> bool {
    let Ok(want) = fs::metadata(dir) else {
        return false;
    };
    path.ancestors()
        .any(|a| fs::metadata(a).is_ok_and(|md| same(&md, &want)))
}

/// The tree WT lies in, as `confine_init` takes it: the outermost of WT and the
/// directories above it, below HOME (up to `/` when WT is not under HOME), that
/// holds a `.git` of any kind. Its tree is under audit too, and a `.git` the tree
/// puts nearer (an empty one, which git walks past) does not shrink it.
fn repository_top(wt: &Path) -> Option<&Path> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .and_then(|h| fs::metadata(h).ok());
    let mut top = None;
    let mut dir = wt;
    loop {
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            top = Some(dir);
        }
        let Some(up) = dir.parent() else {
            return top;
        };
        dir = up;
        if home
            .as_ref()
            .is_some_and(|h| fs::metadata(dir).is_ok_and(|md| same(&md, h)))
        {
            return top;
        }
    }
}

/// git, run as confine.sh's `hgit` runs it. Found on first use: on a PATH that
/// keeps only absolute entries resolving outside WT and outside the tree WT lies in
/// (`repository_top`), each compared by identity (`inside`), as `confine_init`
/// cleans it.
pub struct Git {
    wt: PathBuf,
    /// git and the PATH it runs with, once looked for; `None` inside when git
    /// is not on that PATH.
    found: Option<Option<(PathBuf, OsString)>>,
    /// Why git, asked from WT, would wait for good on a file it opens; found once.
    waits: OnceCell<Option<String>>,
    /// What git reads as its global config (`Mode`).
    global: OsString,
}

impl Git {
    /// git with the mode's global config.
    pub fn new(wt: &Path) -> Git {
        Git::with_global(wt, &mode().global)
    }

    fn with_global(wt: &Path, global: &OsStr) -> Git {
        Git {
            wt: wt.to_path_buf(),
            found: None,
            waits: OnceCell::new(),
            global: global.to_os_string(),
        }
    }

    /// Refuses, in confine.sh's words, when no PATH entry is left outside WT or
    /// git is not on what is left. Call it, or `found`, before any other method.
    pub fn need(&mut self) -> Result<(), Stop> {
        if self.found()? {
            Ok(())
        } else {
            Err(refuse("git is not on PATH".into()))
        }
    }

    /// Whether git is on PATH, looked for once; refuses, in confine.sh's words,
    /// when no PATH entry is left outside WT.
    pub fn found(&mut self) -> Result<bool, Stop> {
        if self.found.is_none() {
            self.found = Some(self.find()?);
        }
        Ok(matches!(self.found, Some(Some(_))))
    }

    fn find(&self) -> Result<Option<(PathBuf, OsString)>, Stop> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let top = repository_top(&self.wt);
        let mut clean: Vec<PathBuf> = Vec::new();
        for entry in path.as_bytes().split(|&c| c == b':') {
            if entry.first() != Some(&b'/') {
                continue;
            }
            let Ok(real) = Path::new(OsStr::from_bytes(entry)).canonicalize() else {
                continue;
            };
            if !real.is_dir()
                || real
                    .as_os_str()
                    .as_bytes()
                    .iter()
                    .any(|&c| c < 0x20 || c == 0x7F)
                || real.starts_with(&self.wt)
                || inside(&real, &self.wt)
                || top.is_some_and(|t| inside(&real, t))
            {
                continue;
            }
            clean.push(real);
        }
        if clean.is_empty() {
            return Err(refuse(
                "no PATH entry is left outside the working directory".into(),
            ));
        }
        let Some(exe) = clean.iter().map(|d| d.join("git")).find(|g| {
            fs::metadata(g).is_ok_and(|md| md.is_file() && md.permissions().mode() & 0o111 != 0)
        }) else {
            return Ok(None);
        };
        let joined = OsString::from_vec(
            clean
                .iter()
                .map(|d| d.as_os_str().as_bytes().to_vec())
                .collect::<Vec<_>>()
                .join(&b':'),
        );
        Ok(Some((exe, joined)))
    }

    /// `hgit <dir> <args>` with GIT_CEILING_DIRECTORIES set to `ceiling`: no
    /// environment but its own, GIT_ALLOW_PROTOCOL empty (no transport, which no
    /// config of the repository's can widen), no system config and the global
    /// config `global`, the repository's config pinned off, and its output read
    /// until it ends. Past `GIT_TIME` it is killed, and that is an error.
    fn run(&self, ceiling: &OsStr, dir: &Path, args: &[&OsStr]) -> io::Result<Output> {
        let (exe, path) = self
            .found
            .as_ref()
            .and_then(Option::as_ref)
            .ok_or_else(|| invalid("git was not looked for, or is not on PATH"))?;
        let mut cmd = Command::new(exe);
        cmd.env_clear();
        if let Some(home) = std::env::var_os("HOME") {
            cmd.env("HOME", home);
        }
        cmd.env("PATH", path)
            .env(
                "TMPDIR",
                std::env::var_os("TMPDIR")
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "/tmp".into()),
            )
            .env("LC_ALL", "C")
            .env(
                "TZ",
                std::env::var_os("TZ")
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "UTC".into()),
            )
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &self.global)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_CEILING_DIRECTORIES", ceiling)
            .env("GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS", "true")
            .arg("--no-pager")
            .arg("-C")
            .arg(dir);
        for pin in HGIT_PINS {
            cmd.arg("-c").arg(pin);
        }
        cmd.args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        collect(cmd.spawn()?, Instant::now() + GIT_TIME)
    }

    /// What git tracks at each of `paths` (relative to WT), in any letter case, as
    /// `confine_tracked` asks it: outside every repository nothing is tracked, and
    /// discovery may go above WT for this one question, since a repository there
    /// decides it. `None` when git cannot tell, cannot be run, has not answered
    /// within `GIT_TIME`, or would wait for good on a file it opens (`files`).
    pub fn tracked(&self, paths: &[&[u8]]) -> Option<Vec<u8>> {
        if paths.is_empty() {
            return Some(Vec::new());
        }
        if self.waits().is_some() {
            return None;
        }
        let none = OsStr::new("");
        let inside = self
            .run(
                none,
                &self.wt,
                &[OsStr::new("rev-parse"), OsStr::new("--is-inside-work-tree")],
            )
            .ok()?;
        if !inside.status.success() {
            // Outside every repository only on git's own answer.
            return no_repository(inside.status.code(), &inside.stderr).then(Vec::new);
        }
        let specs: Vec<OsString> = paths
            .iter()
            .map(|p| OsString::from_vec([&b":(literal,icase)"[..], p].concat()))
            .collect();
        let mut args = vec![
            OsStr::new("--icase-pathspecs"),
            OsStr::new("ls-files"),
            OsStr::new("--"),
        ];
        args.extend(specs.iter().map(OsString::as_os_str));
        let listed = self.run(none, &self.wt, &args).ok()?;
        listed.status.success().then_some(listed.stdout)
    }

    /// Refuses, in confine.sh's words, when git, asked from WT whether a path is
    /// tracked, would wait for good on a file it opens (`confine_git_files`, as
    /// `confine_rundir` runs it before it asks). Call `need` first: the check asks
    /// git what a config file includes.
    pub fn files(&self) -> Result<(), Stop> {
        match self.waits() {
            Some(why) => Err(refuse(why.to_string())),
            None => Ok(()),
        }
    }

    /// Why git, asked from WT with no ceiling, would wait for good on a file it
    /// opens, as `confine_git_check` finds it; found once.
    fn waits(&self) -> Option<&str> {
        self.waits
            .get_or_init(|| self.walk(&self.wt).err())
            .as_deref()
    }

    /// `confine_git_walk` from `start` up to `/`: in each directory `.git`, then
    /// the directory itself as a bare repository, up to the first git takes. A
    /// `.git` file names the directory to look at instead, and git goes no
    /// further whatever it finds there. A `.git` that is neither a file nor a
    /// directory (a named pipe, say) is passed over, as git 2.53 and earlier pass
    /// over it; git 2.54 and later stop there (`no_repository`). The walk goes on
    /// for both: stopping would miss what git 2.53 opens above, and with a later
    /// git it can only refuse more.
    fn walk(&self, start: &Path) -> Result<(), String> {
        let mut p = start.to_path_buf();
        loop {
            let dotgit = p.join(".git");
            if fs::metadata(&dotgit).is_ok_and(|md| md.is_file()) {
                match named_dir(&dotgit, b"gitdir: ") {
                    Named::Dir(d) => {
                        self.candidate(&d)?;
                    }
                    Named::Unread => return Err(unread(&dotgit)),
                    Named::None => {}
                }
                return Ok(());
            }
            for g in [dotgit, p.clone()] {
                if !fs::metadata(&g).is_ok_and(|md| md.is_dir()) {
                    continue;
                }
                match self.candidate(&g)? {
                    Candidate::Repository | Candidate::Stops => return Ok(()),
                    Candidate::PassedOver => {}
                }
            }
            if !p.pop() {
                return Ok(());
            }
        }
    }

    /// `confine_git_candidate`: what git's discovery makes of `g` as a git
    /// directory. git opens HEAD first, and commondir only past a HEAD it takes;
    /// a repository has objects and refs in its common directory, and each one
    /// that may be a repository is checked as `dir_files` checks it.
    fn candidate(&self, g: &Path) -> Result<Candidate, String> {
        if special(&g.join("HEAD")) {
            return Err(waits_on(
                "is in the git directory",
                g.as_os_str().as_bytes(),
            ));
        }
        let head = git_head(g);
        if head == Head::Invalid {
            return Ok(Candidate::PassedOver);
        }
        let named = g.join("commondir");
        if special(&named) {
            return Err(waits_on(
                "is in the git directory",
                g.as_os_str().as_bytes(),
            ));
        }
        let mut common = g.to_path_buf();
        if fs::metadata(&named).is_ok() {
            match named_dir(&named, b"") {
                Named::Dir(d) => common = d,
                Named::None => return Ok(Candidate::Stops),
                Named::Unread => return Err(unread(&named)),
            }
        }
        if !(searchable(&common.join("objects")) && searchable(&common.join("refs"))) {
            return Ok(Candidate::PassedOver);
        }
        self.dir_files(g, &common)?;
        Ok(if head == Head::Valid {
            Candidate::Repository
        } else {
            Candidate::PassedOver
        })
    }

    /// `confine_git_dir_files`: the git directory `g` and the common directory
    /// `c`, each resolved, then searched (`scan_git_dir`), then the files their
    /// config includes (`includes`).
    fn dir_files(&self, g: &Path, c: &Path) -> Result<(), String> {
        let resolve = |d: &Path| {
            d.canonicalize().map_err(|_| {
                format!(
                    "the git directory cannot be resolved: {}",
                    shown(d.as_os_str().as_bytes())
                )
            })
        };
        let g = resolve(g)?;
        let c = resolve(c)?;
        for d in [&g, &c] {
            scan_git_dir(d)?;
            if same_file(&c, &g) {
                break;
            }
        }
        self.includes(vec![c.join("config"), g.join("config.worktree")])
    }

    /// `confine_git_includes`: each `include.path` and `includeIf.<condition>.path`
    /// value in `first`, and in each file they include in turn, read once, nearest
    /// first, to git's 10 levels. git lists each file's values with no repository
    /// (`--git-dir=/dev/null`), following none. A value written `~user/` or
    /// `%(prefix)/` names a place outside the tree and is not followed.
    fn includes(&self, first: Vec<PathBuf>) -> Result<(), String> {
        let mut seen = first.clone();
        let mut cur = first;
        let mut files = 0;
        let mut level = 0;
        while !cur.is_empty() && level <= INCLUDE_LEVELS {
            let mut next = Vec::new();
            for f in &cur {
                if !fs::metadata(f).is_ok_and(|md| md.is_file())
                    || mentions_include(f) == Some(false)
                {
                    continue;
                }
                let at = shown(f.as_os_str().as_bytes());
                let cannot = || format!("git cannot list what this config file includes: {at}");
                let listed = self
                    .run(
                        OsStr::new(""),
                        Path::new("/"),
                        &[
                            OsStr::new("--git-dir=/dev/null"),
                            OsStr::new("config"),
                            OsStr::new("--file"),
                            f.as_os_str(),
                            OsStr::new("--no-includes"),
                            OsStr::new("-z"),
                            OsStr::new("--get-regexp"),
                            OsStr::new(r"^include(if\..+)?\.path$"),
                        ],
                    )
                    .map_err(|_| cannot())?;
                let base = f.parent().unwrap_or(Path::new("/"));
                let home = std::env::var_os("HOME").unwrap_or_default();
                let mut values = 0;
                for record in listed.stdout.split(|&b| b == 0) {
                    let Some(nl) = record.iter().position(|&b| b == b'\n') else {
                        continue;
                    };
                    let value = &record[nl + 1..];
                    values += 1;
                    if values > INCLUDES {
                        return Err(format!(
                            "a config file of the repository lists more than 64 includes, more than \
                             these checks follow: {at}"
                        ));
                    }
                    let target = if let Some(rest) = value.strip_prefix(b"~/") {
                        PathBuf::from(OsString::from_vec([home.as_bytes(), b"/", rest].concat()))
                    } else if value.starts_with(b"~") || value.starts_with(b"%(prefix)/") {
                        continue;
                    } else if value.starts_with(b"/") {
                        PathBuf::from(OsStr::from_bytes(value))
                    } else {
                        base.join(OsStr::from_bytes(value))
                    };
                    if target.as_os_str().as_bytes().contains(&b'\n') {
                        return Err(
                            "the repository's config includes a file whose name holds a line end"
                                .into(),
                        );
                    }
                    if special(&target) {
                        return Err(waits_on("is included by the repository's config", value));
                    }
                    if !fs::metadata(&target).is_ok_and(|md| md.is_file())
                        || seen.iter().any(|s| same_file(&target, s))
                    {
                        continue;
                    }
                    files += 1;
                    if files > INCLUDES {
                        return Err(
                            "the repository's config includes more than 64 files, more than \
                                    these checks follow"
                                .into(),
                        );
                    }
                    seen.push(target.clone());
                    next.push(target);
                }
                if !matches!(listed.status.code(), Some(0 | 1)) {
                    return Err(cannot());
                }
            }
            cur = next;
            level += 1;
        }
        Ok(())
    }
}

/// The deepest include `includes` follows, as git does, and the most include
/// values of one file, and files in all, it reads.
const INCLUDE_LEVELS: usize = 10;
const INCLUDES: usize = 64;

/// The most bytes of a `.git` file or a `commondir` file read as git reads it.
const NAMED_MAX: u64 = 16 << 10;

/// What git's discovery makes of a directory as a git directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Candidate {
    /// git takes it for a repository, and stops there.
    Repository,
    /// git passes it over (or may: a HEAD that is a link), and goes on up.
    PassedOver,
    /// git stops there, unable to read its commondir.
    Stops,
}

/// How git's discovery takes `<dir>/HEAD` (`validate_headref`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Head {
    /// A regular file whose text, to its first NUL within its first 255 bytes, is
    /// `ref:`, blanks, then `refs/…`, or starts with 40 hexadecimal digits.
    Valid,
    /// A symbolic link, which git takes when it points into `refs/` (where it
    /// points is not read here).
    Link,
    /// Anything else, which git does not take for a HEAD.
    Invalid,
}

fn git_head(g: &Path) -> Head {
    let head = g.join("HEAD");
    if fs::symlink_metadata(&head).is_ok_and(|md| md.file_type().is_symlink()) {
        return Head::Link;
    }
    if !fs::metadata(&head).is_ok_and(|md| md.is_file()) || !readable(&head) {
        return Head::Invalid;
    }
    let mut text = Vec::new();
    if fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&head)
        .and_then(|f| f.take(255).read_to_end(&mut text))
        .is_err()
    {
        return Head::Invalid;
    }
    let text = text.split(|&b| b == 0).next().unwrap_or_default();
    if let Some(rest) = text.strip_prefix(b"ref:") {
        // The blanks git's own isspace() knows: never a vertical tab or form feed.
        let at = rest
            .iter()
            .position(|&b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .unwrap_or(rest.len());
        return if rest[at..].starts_with(b"refs/") {
            Head::Valid
        } else {
            Head::Invalid
        };
    }
    if text.len() >= 40 && text[..40].iter().all(u8::is_ascii_hexdigit) {
        Head::Valid
    } else {
        Head::Invalid
    }
}

/// What a `.git` file (`gitdir: <dir>`) or a `commondir` file names, as git
/// reads it (`confine_named_dir`).
enum Named {
    /// The directory: the text after the prefix, without its trailing line ends,
    /// relative to the file's directory (a commondir of line ends alone names
    /// that directory).
    Dir(PathBuf),
    /// No directory git takes: not a regular file it can read, no prefix, or
    /// nothing after a `.git` file's.
    None,
    /// A NUL byte or more than 16 KiB, which these checks do not read as git does.
    Unread,
}

fn named_dir(file: &Path, prefix: &[u8]) -> Named {
    if !fs::metadata(file).is_ok_and(|md| md.is_file()) || !readable(file) {
        return Named::None;
    }
    let mut text = Vec::new();
    let read = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(file)
        .and_then(|f| f.take(NAMED_MAX + 1).read_to_end(&mut text));
    if read.is_err() {
        return Named::None;
    }
    if text.len() as u64 > NAMED_MAX || text.contains(&0) {
        return Named::Unread;
    }
    while matches!(text.last(), Some(b'\n' | b'\r')) {
        text.pop();
    }
    let Some(rest) = text.strip_prefix(prefix) else {
        return Named::None;
    };
    if rest.is_empty() && !prefix.is_empty() {
        return Named::None;
    }
    let rest = OsStr::from_bytes(rest);
    Named::Dir(if rest.as_bytes().starts_with(b"/") {
        PathBuf::from(rest)
    } else {
        file.parent().unwrap_or(Path::new("/")).join(rest)
    })
}

/// What `confine_git_dir_files` finds in one directory, already resolved, in its
/// order: a directory that cannot be read, a named pipe or device, a name holding
/// a line end (git makes none), then a symbolic link to a named pipe or device.
/// The walk is `confine_walk`'s (`walked`): one that meets only entries that
/// vanished while it ran stands.
fn scan_git_dir(d: &Path) -> Result<(), String> {
    let at = shown(d.as_os_str().as_bytes());
    let (odd, line_end, links) =
        walked(|| walk_git_dir(d), WALK_TRIES, WALK_PAUSE).ok_or_else(|| {
            format!(
                "the git directory holds a directory that cannot be read, so a named pipe or \
             device in it cannot be ruled out: {at}"
            )
        })?;
    if odd {
        return Err(waits_on(
            "is in the git directory",
            d.as_os_str().as_bytes(),
        ));
    }
    if line_end {
        return Err(format!(
            "a name in the git directory holds a line end: {at}"
        ));
    }
    if links.iter().any(|l| special(l)) {
        return Err(waits_on(
            "is named by a link in the git directory",
            d.as_os_str().as_bytes(),
        ));
    }
    Ok(())
}

/// What one walk of `d`, never following a link, finds for `scan_git_dir`: a named
/// pipe or device, a name holding a line end, and the links; and the kind of each
/// error it met, the walk going on past it.
fn walk_git_dir(d: &Path) -> ((bool, bool, Vec<PathBuf>), Vec<io::ErrorKind>) {
    let (mut odd, mut line_end, mut links, mut errors) = (false, false, Vec::new(), Vec::new());
    for entry in WalkDir::new(d).follow_links(false) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                errors.push(e.io_error().map_or(io::ErrorKind::Other, io::Error::kind));
                continue;
            }
        };
        let t = entry.file_type();
        odd |= t.is_fifo() || t.is_block_device() || t.is_char_device();
        line_end |= entry.file_name().as_bytes().contains(&b'\n');
        if t.is_symlink() {
            links.push(entry.into_path());
        }
    }
    ((odd, line_end, links), errors)
}

/// How many times a walk of a git directory is made before one that failed is
/// refused, and the pause between, as `confine_walk` makes them.
const WALK_TRIES: usize = 3;
const WALK_PAUSE: Duration = Duration::from_millis(200);

/// `confine_walk`: what `walk` found, once a walk meets no error, or only entries
/// that vanished while it ran (`NotFound`), as when git's gc prunes loose
/// objects: an entry that is gone cannot be waited on, and the walk went on past
/// it. A walk that meets any other error is made again, `pause` later, up to
/// `tries` walks in all; `None` when each one did.
fn walked<T>(
    mut walk: impl FnMut() -> (T, Vec<io::ErrorKind>),
    tries: usize,
    pause: Duration,
) -> Option<T> {
    for n in 1..=tries {
        let (found, errors) = walk();
        if errors.iter().all(|&k| k == io::ErrorKind::NotFound) {
            return Some(found);
        }
        if n < tries {
            std::thread::sleep(pause);
        }
    }
    None
}

/// Whether `path`, a link followed, is a named pipe or a device
/// (`confine_special`): git opens such a file with a blocking open and waits on
/// it for good. A socket fails to open at once, and passes.
fn special(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|md| {
        let t = md.file_type();
        t.is_fifo() || t.is_block_device() || t.is_char_device()
    })
}

/// `confine_git_wait`: the reason for a file git would wait on.
fn waits_on(place: &str, what: &[u8]) -> String {
    format!(
        "a named pipe or device {place}, and git would wait on it for good: {}",
        shown(what)
    )
}

/// `confine_git_unread`: the reason for a `.git` or `commondir` file these
/// checks cannot read as git does.
fn unread(file: &Path) -> String {
    format!(
        "a .git file or commondir file holds a NUL byte or more than 16 KiB, so where git would \
         look cannot be told: {}",
        shown(file.as_os_str().as_bytes())
    )
}

/// Whether two paths, links followed, name one file (`[ a -ef b ]`).
fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => same(&a, &b),
        _ => false,
    }
}

/// Whether this process may read `path`: `access(path, R_OK)`.
fn readable(path: &Path) -> bool {
    let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `name` is NUL-terminated; access only reads it.
    unsafe { libc::access(name.as_ptr(), libc::R_OK) == 0 }
}

/// Whether a config file holds `include` in any letter case, as `grep -i -q -e
/// include` tells: only such a file can include another, so git is not asked
/// about the rest. `None` when it cannot be read (git is asked then).
fn mentions_include(f: &Path) -> Option<bool> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(f)
        .ok()?;
    let word = b"include";
    let mut buf = vec![0u8; 1 << 16];
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => return Some(false),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        carry.extend_from_slice(&buf[..n]);
        if carry
            .windows(word.len())
            .any(|w| w.eq_ignore_ascii_case(word))
        {
            return Some(true);
        }
        let keep = carry.len().saturating_sub(word.len() - 1);
        carry.drain(..keep);
    }
}

/// A directory directly in WT (a run directory, or the store's), opened once
/// without following a link and checked to be the directory that was checked; the
/// files below are made and opened through it.
pub struct Dir {
    fd: OwnedFd,
}

impl Dir {
    pub fn open(name: &[u8], checked: &Metadata) -> io::Result<Dir> {
        let fd = open_at(
            libc::AT_FDCWD,
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )?;
        let st = File::from(fd.try_clone()?).metadata()?;
        if st.dev() != checked.dev() || st.ino() != checked.ino() {
            return Err(invalid("the directory changed after it was checked"));
        }
        Ok(Dir { fd })
    }

    /// A new file, made exclusively (never through a link, never over a name that
    /// exists), mode 0600, open for writing.
    pub fn create(&self, name: &[u8]) -> io::Result<File> {
        open_at(
            self.fd.as_raw_fd(),
            name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        )
        .map(File::from)
    }

    /// A file that exists, opened without following a link or blocking on a FIFO,
    /// read-only or for reading and writing; it must be a regular file with one
    /// name, so nothing written to it reaches another name.
    pub fn open_regular(&self, name: &[u8], write: bool) -> io::Result<File> {
        let mode = if write { libc::O_RDWR } else { libc::O_RDONLY };
        let file = File::from(open_at(
            self.fd.as_raw_fd(),
            name,
            mode | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )?);
        let md = file.metadata()?;
        if !md.file_type().is_file() {
            return Err(invalid("not a regular file"));
        }
        if md.nlink() != 1 {
            return Err(invalid("it has more than one name (a hard link)"));
        }
        Ok(file)
    }

    /// A name in the directory, whatever it is, opened read-only without
    /// following a link or blocking on a FIFO; the caller checks what it opened.
    pub fn open_any(&self, name: &[u8]) -> io::Result<File> {
        open_file(self.fd.as_raw_fd(), name)
    }
}

/// A directory in the directory `dir` (a descriptor, or `libc::AT_FDCWD` for the
/// working directory), opened without following a link.
pub fn open_dir(dir: RawFd, name: &[u8]) -> io::Result<OwnedFd> {
    open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )
}

/// A file in the directory `dir`, opened read-only without following a link or
/// blocking on a FIFO.
pub fn open_file(dir: RawFd, name: &[u8]) -> io::Result<File> {
    open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )
    .map(File::from)
}

/// The file type (`S_IFMT` bits) of a name in the directory `dir`, a link read
/// as a link.
pub fn kind_at(dir: RawFd, name: &[u8]) -> io::Result<libc::mode_t> {
    let name = c_name(name)?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is NUL-terminated, `st` is room for one stat, and `dir` is a
    // descriptor the caller holds open.
    let r = unsafe {
        libc::fstatat(
            dir,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded, so it filled `st`.
    Ok(unsafe { st.assume_init() }.st_mode & libc::S_IFMT)
}

/// The names in the directory `dir`, but `.` and `..`, in byte order, read
/// through a second descriptor so that `dir` stays open for the names below it.
pub fn names(dir: &OwnedFd) -> io::Result<Vec<Vec<u8>>> {
    // SAFETY: F_DUPFD_CLOEXEC only copies a descriptor the caller holds open, and
    // keeps the copy out of a child this process starts.
    let fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor dup just returned; fdopendir takes it over.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so `fd` is still this function's to close.
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let mut names = Vec::new();
    let result = loop {
        // SAFETY: errno is this thread's; it is cleared to tell the end of the
        // directory (NULL, errno untouched) from an error (NULL, errno set).
        unsafe { *errno_location() = 0 };
        // SAFETY: `stream` is open until the closedir below.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let e = io::Error::last_os_error();
            break if e.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(e)
            };
        }
        // SAFETY: readdir returned an entry whose name is NUL-terminated, valid
        // until the next readdir on this stream.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    };
    // SAFETY: `stream` came from fdopendir and is closed once, with its descriptor.
    unsafe { libc::closedir(stream) };
    result?;
    names.sort();
    Ok(names)
}

/// A file inside WT read whole, at most `MAX_FILE` bytes: `r` passed `rel`, and
/// each directory on its way is opened from WT without following a link, then
/// the file itself, which must be a regular file with one name. `Err` says why
/// it cannot be read.
pub fn read_file(r: &Rel) -> Result<Vec<u8>, String> {
    let (last, on_the_way) = r
        .parts
        .split_last()
        .ok_or_else(|| "it is the working directory".to_string())?;
    let failed = |e: io::Error| match e.raw_os_error() {
        Some(libc::ELOOP) => "it is, or is reached through, a symbolic link".to_string(),
        Some(libc::ENOTDIR) => "a name on its way is not a directory".to_string(),
        Some(libc::ENOENT) => "it does not exist".to_string(),
        _ => os_message(&e),
    };
    let mut dir =
        open_at(libc::AT_FDCWD, b".", libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(failed)?;
    for part in on_the_way {
        dir = open_at(
            dir.as_raw_fd(),
            part,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .map_err(failed)?;
    }
    let file = File::from(
        open_at(
            dir.as_raw_fd(),
            last,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )
        .map_err(failed)?,
    );
    let md = file.metadata().map_err(failed)?;
    if !md.file_type().is_file() {
        return Err("it is not a regular file".into());
    }
    if md.nlink() != 1 {
        return Err("it has more than one name (a hard link)".into());
    }
    if md.len() > MAX_FILE {
        return Err("it is larger than 4 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err("it is larger than 4 MiB".into());
    }
    Ok(bytes)
}

/// The word audit-scan starts itself with, as its only argument, to parse files
/// in a child (`scan::parse_stdin`). Anywhere else the grammar refuses it, as an
/// option it does not know.
pub const PARSE_STDIN: &str = "--internal-parse-stdin";

/// How long the child may take to answer for one file before it is killed.
pub const PARSE_TIME: Duration = Duration::from_secs(10);

/// The longest answer the child may give for one file; a longer one is refused,
/// and the child killed.
pub const MAX_ANSWER: usize = 32 << 20;

/// Sets this process's CPU limit to the CPU it has used so far, rounded up to a
/// second, and `more`: past it the kernel ends the process (SIGXCPU, its default
/// action restored here, should the parent have left it ignored), whether or not a
/// parent is left to kill it. Its core-file limit goes to none, so that end writes
/// nothing.
pub fn limit_cpu(more: Duration) -> io::Result<()> {
    // SAFETY: SIG_DFL is a valid disposition; signal only sets it.
    if unsafe { libc::signal(libc::SIGXCPU, libc::SIG_DFL) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: an all-zero rusage is valid; getrusage only writes it.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is a rusage this function owns.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let time = |t: libc::timeval| {
        let secs = u64::try_from(t.tv_sec).unwrap_or(0);
        let micros = u32::try_from(t.tv_usec).unwrap_or(0);
        Duration::from_secs(secs).saturating_add(Duration::from_micros(micros.into()))
    };
    let used = time(usage.ru_utime).saturating_add(time(usage.ru_stime));
    let soft = used
        .as_secs()
        .saturating_add(u64::from(used.subsec_nanos() > 0))
        .saturating_add(more.as_secs());
    let set = |resource, soft: u64| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is an rlimit this closure owns; getrlimit only writes
        // it, setrlimit only reads it.
        let set = unsafe {
            libc::getrlimit(resource, &mut limit) == 0 && {
                limit.rlim_cur = soft.min(limit.rlim_max);
                libc::setrlimit(resource, &limit) == 0
            }
        };
        if set {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    set(libc::RLIMIT_CPU, soft)?;
    set(libc::RLIMIT_CORE, 0)
}

/// The executable this process runs from, every link resolved: the binary a
/// child of audit-scan is started from.
pub fn own_exe() -> io::Result<PathBuf> {
    std::env::current_exe()?.canonicalize()
}

/// The child that parses a scan's files, one at a time: audit-scan started by the
/// path it runs from with `PARSE_STDIN`, no environment, `/` as its directory and
/// its stderr discarded. Each file's bytes go to its stdin as a frame, their
/// length in 8 bytes (little-endian) and then the bytes, and the report of that
/// one file comes back on its stdout the same way. A child that does not answer
/// in time, exits or dies on a signal is killed, and the next file starts another.
pub struct Parser {
    program: PathBuf,
    args: Vec<OsString>,
    child: Option<Child>,
}

impl Parser {
    /// The parser of this binary, `exe` (`own_exe`).
    pub fn new(exe: &Path) -> Parser {
        Parser::with(exe, &[OsStr::new(PARSE_STDIN)])
    }

    /// A parser run as `program args`, answering as audit-scan's child does.
    pub fn with(program: &Path, args: &[&OsStr]) -> Parser {
        Parser {
            program: program.to_path_buf(),
            args: args.iter().map(|a| a.to_os_string()).collect(),
            child: None,
        }
    }

    /// The child's answer for one file's bytes, or `None` when it cannot be
    /// started, does not answer within `limit`, or exits or dies before it
    /// answers. It is then killed, and the next call starts another.
    pub fn parse(&mut self, bytes: &[u8], limit: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + limit;
        let mut child = match self.child.take() {
            Some(child) => child,
            None => self.start()?,
        };
        let mut frame = Vec::with_capacity(8 + bytes.len());
        frame.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        frame.extend_from_slice(bytes);
        match exchange(&mut child, &frame, deadline) {
            Some(answer) => {
                self.child = Some(child);
                Some(answer)
            }
            None => {
                stop(child);
                None
            }
        }
    }

    fn start(&self) -> Option<Child> {
        let child = Command::new(&self.program)
            .args(&self.args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let ready = child
            .stdin
            .as_ref()
            .is_some_and(|i| nonblocking(i.as_raw_fd()))
            && child
                .stdout
                .as_ref()
                .is_some_and(|o| nonblocking(o.as_raw_fd()));
        if ready {
            Some(child)
        } else {
            stop(child);
            None
        }
    }
}

impl Drop for Parser {
    /// Closes the child's stdin, which ends it, and kills it if it still runs a
    /// second later.
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            if wait_until(&mut child, Instant::now() + Duration::from_secs(1)).is_none() {
                stop(child);
            }
        }
    }
}

/// Kills a child and reaps it.
fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// The child's answer to `frame`: `frame` written to its stdin while its stdout is
/// read, each as it is ready, and the bytes after the answer's 8-byte length
/// returned once they are all in. `None` past `deadline`, when its stdin or stdout
/// closes first, when the answer would be longer than `MAX_ANSWER`, or when it
/// says more than its answer.
fn exchange(child: &mut Child, frame: &[u8], deadline: Instant) -> Option<Vec<u8>> {
    let stdin = child.stdin.as_mut()?;
    let stdout = child.stdout.as_mut()?;
    let mut sent = 0;
    let mut got = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        if let Some(head) = got.get(..8) {
            let len = usize::try_from(u64::from_le_bytes(head.try_into().ok()?)).ok()?;
            if len > MAX_ANSWER {
                return None;
            }
            let whole = len.checked_add(8)?;
            if got.len() > whole || (got.len() == whole && sent < frame.len()) {
                return None;
            }
            if got.len() == whole {
                return Some(got.split_off(8));
            }
        }
        let wait = deadline.checked_duration_since(Instant::now())?;
        let mut fds = [
            libc::pollfd {
                fd: stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if sent < frame.len() {
                    stdin.as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        let ms = c_int::try_from(wait.as_millis())
            .unwrap_or(c_int::MAX)
            .max(1);
        // SAFETY: `fds` holds two pollfd structs, and poll skips the one whose
        // descriptor is negative.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) } < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if fds[1].revents != 0 {
            match stdin.write(&frame[sent..]) {
                Ok(n) => sent += n,
                Err(e) if blocked(&e) => {}
                Err(_) => return None,
            }
        }
        if fds[0].revents != 0 {
            match stdout.read(&mut buf) {
                Ok(0) => return None,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if blocked(&e) => {}
                Err(_) => return None,
            }
        }
    }
}

/// What a child given no input prints and how it ends: its stdout and its stderr,
/// each read as it is ready, to their ends, then its exit status. Past
/// `deadline` it is killed, and that is an error (`TimedOut`).
fn collect(mut child: Child, deadline: Instant) -> io::Result<Output> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "it did not end in time");
    let mut pipes = [
        child.stdout.take().map(|p| File::from(OwnedFd::from(p))),
        child.stderr.take().map(|p| File::from(OwnedFd::from(p))),
    ];
    let ready = pipes
        .iter()
        .all(|p| p.as_ref().is_some_and(|f| nonblocking(f.as_raw_fd())));
    if !ready {
        stop(child);
        return Err(invalid("its output cannot be read"));
    }
    let mut got = [Vec::new(), Vec::new()];
    let mut buf = vec![0u8; 1 << 16];
    while pipes.iter().any(Option::is_some) {
        let Some(wait) = deadline.checked_duration_since(Instant::now()) else {
            stop(child);
            return Err(late());
        };
        let fd = |p: &Option<File>| p.as_ref().map_or(-1, |f| f.as_raw_fd());
        let mut fds = [
            libc::pollfd {
                fd: fd(&pipes[0]),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: fd(&pipes[1]),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ms = c_int::try_from(wait.as_millis())
            .unwrap_or(c_int::MAX)
            .max(1);
        // SAFETY: `fds` holds two pollfd structs, and poll skips the one whose
        // descriptor is negative.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            stop(child);
            return Err(e);
        }
        for (i, polled) in fds.iter().enumerate() {
            let Some(pipe) = pipes[i].as_mut().filter(|_| polled.revents != 0) else {
                continue;
            };
            match pipe.read(&mut buf) {
                Ok(0) => pipes[i] = None,
                Ok(n) => got[i].extend_from_slice(&buf[..n]),
                Err(e) if blocked(&e) => {}
                Err(e) => {
                    stop(child);
                    return Err(e);
                }
            }
        }
    }
    let Some(status) = wait_until(&mut child, deadline) else {
        stop(child);
        return Err(late());
    };
    let [stdout, stderr] = got;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Whether an error on a non-blocking pipe only means it is not ready.
fn blocked(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// The child's exit status once it exits; `None` when it still runs at
/// `deadline`.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(1)),
            _ => return None,
        }
    }
}

/// Sets `O_NONBLOCK` on a descriptor the caller holds open.
fn nonblocking(fd: RawFd) -> bool {
    // SAFETY: fcntl reads and sets the status flags of a descriptor the caller
    // holds open.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One answer of `program args` to `input`.
    fn answer(program: &str, args: &[&str], input: &[u8], limit: Duration) -> Option<Vec<u8>> {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        Parser::with(Path::new(program), &args).parse(input, limit)
    }

    /// The frame `printf` writes for a two-byte answer, "ok".
    const OK: &str = r"printf '\002\000\000\000\000\000\000\000ok'";

    #[test]
    fn only_git_s_own_words_with_exit_128_say_there_is_no_repository() {
        let own = "fatal: not a git repository (or any of the parent directories): .git";
        let gitfile = "fatal: gitfile does not point to a valid repository: /x/.git";
        let quoted = "fatal: detected dubious ownership in repository at '/x/not a git repository'";
        for (code, stderr, no_repo) in [
            (Some(128), own, true),
            (Some(128), "fatal: not a git repository: /x/nowhere", true),
            (Some(128), gitfile, true),
            (Some(128), quoted, false),
            (Some(128), "fatal: not a regular file: '/x/.git'", false),
            (Some(128), "fatal: error reading '/x/.git'", false),
            (Some(1), own, false),
            (Some(1), gitfile, false),
            (None, gitfile, false),
        ] {
            assert_eq!(
                no_repository(code, stderr.as_bytes()),
                no_repo,
                "{code:?} {stderr}"
            );
        }
    }

    #[test]
    fn a_child_is_fed_one_file_and_read_to_the_end_of_its_answer() {
        // cat answers with the frame it is sent: the file's bytes.
        let input: Vec<u8> = (0..MAX_FILE as usize).map(|i| (i % 251) as u8).collect();
        let mut cat = Parser::with(Path::new("/bin/cat"), &[]);
        for input in [&input[..], b"fn a() {}", b""] {
            let out = cat.parse(input, Duration::from_secs(60));
            assert!(out.as_deref() == Some(input), "{} bytes", input.len());
        }
    }

    #[test]
    fn a_child_has_no_environment_and_runs_from_the_root() {
        let script = format!(
            "case \"$(/usr/bin/env)\" in *HOME=*|*PATH=*|*TMPDIR=*|*CARGO*) exit 1;; esac; \
             [ \"$(/bin/pwd)\" = / ] || exit 1; {OK}; exec /bin/sleep 5"
        );
        let out = answer("/bin/sh", &["-c", &script], b"x", Duration::from_secs(10));
        assert_eq!(out, Some(b"ok".to_vec()));
    }

    #[test]
    fn a_child_that_exits_or_dies_on_a_signal_gives_nothing() {
        let ten = Duration::from_secs(10);
        for script in [
            "exit 0",
            "exit 3",
            "kill -s SEGV $$",
            "kill -s KILL $$",
            "kill -s ABRT $$",
            r"printf '\002\000\000\000\000\000\000\000o'; exit 0",
            r"printf '\001\000\000\000\000\000\000\000oo'; exec /bin/sleep 5",
            "exec 1>&-; exec /bin/sleep 30",
        ] {
            assert_eq!(
                answer("/bin/sh", &["-c", script], b"x", ten),
                None,
                "{script}"
            );
        }
        assert_eq!(answer("/nonexistent/parser", &[], b"x", ten), None);
    }

    #[test]
    fn an_answer_longer_than_32_mib_is_refused_at_once() {
        // 32 MiB + 1, then nothing: refused on its length, not at the deadline.
        let script = r"printf '\001\000\000\002\000\000\000\000'; exec /bin/sleep 30";
        let start = Instant::now();
        let out = answer("/bin/sh", &["-c", script], b"x", Duration::from_secs(10));
        assert_eq!(out, None);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(MAX_ANSWER, 32 << 20);
    }

    #[test]
    fn a_child_that_hangs_is_killed_at_its_limit() {
        let big = vec![b'x'; 1 << 20];
        for (script, input) in [
            ("exec /bin/sleep 30", &big[..]),
            ("exec /bin/sleep 30", b"x".as_slice()),
        ] {
            let start = Instant::now();
            let out = answer("/bin/sh", &["-c", script], input, Duration::from_secs(1));
            let took = start.elapsed();
            assert_eq!(out, None, "{script}");
            assert!(
                took >= Duration::from_secs(1) && took < Duration::from_secs(5),
                "{script}: {took:?}"
            );
        }
    }

    #[test]
    fn a_new_child_takes_the_next_file_after_one_fails() {
        let dir = std::env::temp_dir().join(format!("parser-restart-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("a scratch directory");
        let mark = dir.join("started");
        let _ = fs::remove_file(&mark);
        // The first child hangs; every child after it is cat.
        let script = format!(
            "if [ -e '{m}' ]; then exec /bin/cat; fi; : > '{m}'; exec /bin/sleep 30",
            m = mark.display()
        );
        let mut parser = Parser::with(
            Path::new("/bin/sh"),
            &[OsStr::new("-c"), OsStr::new(&script)],
        );
        assert_eq!(parser.parse(b"one", Duration::from_secs(1)), None);
        assert_eq!(
            parser.parse(b"two", Duration::from_secs(10)),
            Some(b"two".to_vec())
        );
        assert_eq!(
            parser.parse(b"three", Duration::from_secs(10)),
            Some(b"three".to_vec())
        );
        let _ = fs::remove_file(&mark);
        let _ = fs::remove_dir(&dir);
    }

    /// What `collect` reads of `/bin/sh -c <script>`, given no input.
    fn collected(script: &str, limit: Duration) -> io::Result<Output> {
        let child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start /bin/sh");
        collect(child, Instant::now() + limit)
    }

    #[test]
    fn a_child_is_read_to_the_end_of_both_outputs() {
        // More than a pipe holds on each, stdout first, then a status of its own.
        let out = collected(
            "head -c 1048576 /dev/zero; head -c 1048576 /dev/zero >&2; exit 3",
            Duration::from_secs(60),
        )
        .expect("its output");
        assert_eq!(out.status.code(), Some(3));
        assert_eq!((out.stdout.len(), out.stderr.len()), (1 << 20, 1 << 20));
    }

    #[test]
    fn a_child_that_does_not_end_in_time_is_killed() {
        // One that keeps its outputs open, and one that closes them first.
        for script in ["exec /bin/sleep 30", "exec >&- 2>&-; exec /bin/sleep 30"] {
            let start = Instant::now();
            let out = collected(script, Duration::from_secs(1));
            let took = start.elapsed();
            assert_eq!(
                out.map_err(|e| e.kind()).err(),
                Some(io::ErrorKind::TimedOut),
                "{script}"
            );
            assert!(
                took >= Duration::from_secs(1) && took < Duration::from_secs(5),
                "{script}: {took:?}"
            );
        }
    }

    #[test]
    fn a_path_lies_inside_a_directory_by_identity_and_the_tree_is_the_outermost() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("the temporary directory resolves")
            .join(format!("confine-inside-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("repo/.git")).expect("a scratch repository");
        fs::create_dir_all(dir.join("repo/programs/v/src")).expect("a program in it");
        std::os::unix::fs::symlink(dir.join("repo/programs"), dir.join("other"))
            .expect("another spelling");
        let v = dir.join("repo/programs/v");
        assert!(inside(&v, &v));
        assert!(inside(&v.join("src"), &v));
        assert!(inside(&dir.join("other/v/src"), &v));
        assert!(!inside(&dir.join("repo"), &v));
        assert!(!inside(&dir.join("missing"), &v));
        assert!(!inside(&v, &dir.join("missing")));
        assert_eq!(repository_top(&v), Some(dir.join("repo").as_path()));
        // A .git of any kind nearer to WT (a file, as a linked worktree has, or a
        // dangling link) counts, and the outermost one is the tree.
        fs::write(v.join(".git"), b"gitdir: /nowhere\n").expect("a .git file");
        assert_eq!(
            repository_top(&v.join("src")),
            Some(dir.join("repo").as_path())
        );
        fs::remove_file(v.join(".git")).expect("rm");
        std::os::unix::fs::symlink("/nowhere", v.join("src/.git")).expect("a dangling link");
        assert_eq!(
            repository_top(&v.join("src")),
            Some(dir.join("repo").as_path())
        );
        fs::remove_dir_all(dir.join("repo/.git")).expect("rm");
        assert_eq!(
            repository_top(&v.join("src")),
            Some(v.join("src").as_path())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_walk_that_meets_only_vanished_entries_stands_and_another_failure_is_tried_again() {
        use io::ErrorKind::{NotFound, PermissionDenied};
        let zero = Duration::ZERO;
        // No error, or entries that vanished while it ran (git's gc pruning loose
        // objects): the first walk stands.
        for errors in [vec![], vec![NotFound], vec![NotFound, NotFound]] {
            let mut calls = 0;
            let got = walked(
                || {
                    calls += 1;
                    ("found", errors.clone())
                },
                3,
                zero,
            );
            assert_eq!((got, calls), (Some("found"), 1), "{errors:?}");
        }
        // Another error, alone or beside a vanished entry: three walks, then none.
        for errors in [vec![PermissionDenied], vec![NotFound, PermissionDenied]] {
            let mut calls = 0;
            let got = walked(
                || {
                    calls += 1;
                    ((), errors.clone())
                },
                3,
                zero,
            );
            assert_eq!((got, calls), (None, 3), "{errors:?}");
        }
        // A walk that passes on a later try stands, with what that walk found.
        let mut calls = 0;
        let got = walked(
            || {
                calls += 1;
                let errors = if calls < 3 {
                    vec![PermissionDenied]
                } else {
                    vec![]
                };
                (calls, errors)
            },
            3,
            zero,
        );
        assert_eq!(got, Some(3));
        // The pause comes between walks, not after the last.
        let start = Instant::now();
        let got = walked(
            || ((), vec![PermissionDenied]),
            3,
            Duration::from_millis(50),
        );
        let took = start.elapsed();
        assert_eq!(got, None);
        assert!(
            took >= Duration::from_millis(100) && took < Duration::from_secs(1),
            "{took:?}"
        );
        assert_eq!((WALK_TRIES, WALK_PAUSE), (3, Duration::from_millis(200)));
    }

    fn ok(s: &str) -> bool {
        rel("p", OsStr::new(s), true).is_ok()
    }

    #[test]
    fn path_grammar() {
        for good in [
            ".",
            "a",
            "./a",
            "a/b.rs",
            "audit_1/prescan.json",
            "a..b",
            ".hidden",
        ] {
            assert!(ok(good), "{good}");
        }
        let long = "a".repeat(MAX_PATH + 1);
        for bad in [
            "", "/abs", "-x", "~", "~/x", "./", "./.", "a//b", "a/", "a/./b", "a/../b", "..",
            "././a", "a\nb", "a\u{7f}b", &long,
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
        assert!(rel("p", OsStr::new("."), false).is_err());
        assert_eq!(
            rel("p", OsStr::new("./a/b"), false).ok().map(|r| r.raw),
            Some(b"a/b".to_vec())
        );
    }

    #[test]
    fn refusal_words() {
        let why = |s: &str| match rel("--out", OsStr::new(s), false) {
            Err(Stop(2, m)) => m,
            _ => String::new(),
        };
        assert_eq!(why(""), "refused: --out is empty");
        assert_eq!(
            why("/x"),
            "refused: --out must be relative to the working directory: /x"
        );
        assert_eq!(why("-x"), "refused: --out may not start with - or ~: -x");
        assert_eq!(
            why("a/../b"),
            "refused: --out has an empty, . or .. component: a/../b"
        );
        assert_eq!(why("a\tb"), "refused: --out holds a control character: a?b");
    }

    #[test]
    fn run_dir_names() {
        for good in ["audit_1", "incident_123456", "audit_007"] {
            assert!(is_run_dir_name(good.as_bytes()), "{good}");
        }
        for bad in [
            "audit_",
            "audit_1234567",
            "Audit_1",
            "audit_1a",
            "audit_-1",
            "report_1",
            "audit_1/",
        ] {
            assert!(!is_run_dir_name(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn shown_text() {
        assert_eq!(shown(b"a\x1b[31mb"), "a?[31mb");
        assert_eq!(shown("x\u{202e}y".as_bytes()), "x?y");
        assert_eq!(shown(b"\xff"), "?");
        let long = shown("é".repeat(150).as_bytes());
        assert!(long.ends_with("...") && long.len() <= 203);
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_text("\"a\u{202e}b\"".into()), "\"a\\u202eb\"");
        assert_eq!(json_text("\"\u{e0041}\"".into()), "\"\\udb40\\udc41\"");
        assert_eq!(json_text("\"\u{7f}\"".into()), "\"\\u007f\"");
        assert_eq!(json_text("plain".into()), "plain");
        assert_eq!(
            json_text("{\n  \"a\": \"\u{85}\"\n}".into()),
            "{\n  \"a\": \"\\u0085\"\n}"
        );
    }
}
