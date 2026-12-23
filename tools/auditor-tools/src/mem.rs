//! Cross-audit findings memory backed by SQLite (bundled `rusqlite`).
//!
//! Provides exact-dedup of findings, regression detection (a `FIXED` finding
//! re-observed becomes `REGRESSED`), false-positive suppression rulings anchored
//! to the commit and the guard lines they cite, the protocol profile and
//! invariants of a program, and a warm-start context block for re-audits.
//!
//! A store is opened only when it exists: read-only for the subcommands that read
//! it ([`open_read_only`]), for reading and writing for the ones that write it
//! ([`open_read_write`]). Either way it must hold only the tables audit-mem makes,
//! and SQLite runs in its defensive mode, with triggers and views off and
//! `trusted_schema` off, so a crafted store cannot run anything through its
//! schema. Each writer writes in one transaction that takes the write lock before
//! it reads, so writers that meet wait for each other. A reader holds the shared
//! lock from its open to its end, so no write lands while it reads.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::ops::Deref;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rusqlite::config::DbConfig;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::confine::{self, shown};

/// The tables of a store, as `ensure_schema` makes them.
pub const TABLES: [&str; 5] = [
    "findings",
    "occurrences",
    "fp_rulings",
    "invariants",
    "protocol_profile",
];

/// Each table with the text `ensure_schema` makes it with, what follows `CREATE
/// TABLE IF NOT EXISTS `: SQLite keeps it as the table's `sql`, after `CREATE TABLE `.
/// The first five are the text audit-mem has made them with since its first
/// release, so a store made then reads as it did. `history` keeps each value
/// `profile`, `invariant` and `put-finding` replace; a store made before it gains
/// it when it is next written, and reads as having replaced none.
const SCHEMA: [(&str, &str); 6] = [
    (
        "findings",
        "findings (
            finding_id        TEXT PRIMARY KEY,
            program_id        TEXT,
            first_seen_commit TEXT,
            last_seen_commit  TEXT,
            severity          INTEGER,
            root_cause        TEXT,
            code_signature    TEXT,
            title             TEXT,
            status            TEXT,
            first_audit_n     TEXT,
            last_audit_n      TEXT
        )",
    ),
    (
        "occurrences",
        "occurrences (
            finding_id TEXT,
            audit_n    TEXT,
            commit_sha TEXT,
            file       TEXT,
            line       INTEGER,
            verdict    TEXT,
            rule5b_json TEXT
        )",
    ),
    (
        "fp_rulings",
        "fp_rulings (
            ruling_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id     TEXT,
            code_signature TEXT,
            ruling         TEXT,
            rationale      TEXT,
            ruled_by       TEXT,
            ruled_at       TEXT,
            scope          TEXT
        )",
    ),
    (
        "invariants",
        "invariants (
            inv_id         INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id     TEXT,
            protocol_class TEXT,
            statement      TEXT,
            source_fn      TEXT,
            cited_line     TEXT,
            status         TEXT
        )",
    ),
    (
        "protocol_profile",
        "protocol_profile (
            program_id            TEXT PRIMARY KEY,
            protocol_class        TEXT,
            trust_assumptions_json TEXT,
            oracle_set            TEXT,
            admin_set             TEXT,
            notes                 TEXT
        )",
    ),
    (
        "history",
        "history (
            history_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id  TEXT,
            inv_id      INTEGER,
            finding_id  TEXT,
            field       TEXT,
            previous    TEXT,
            recorded_at TEXT
        )",
    ),
];

/// The most rows a list of `warm`'s or `regressions`' answer holds: the newest,
/// with `truncated` counting the rest.
const ROWS: u32 = 200;

/// The most replaced values listed under one profile's, invariant's or
/// finding's `changed`, the newest, and in all the lists of one answer; `truncated`
/// counts the rest.
const CHANGES_EACH: usize = 10;
const CHANGES: usize = 200;

/// The indexes SQLite makes for the tables' primary keys, by name and table.
const AUTO_INDEXES: [(&str, &str); 2] = [
    ("sqlite_autoindex_findings_1", "findings"),
    ("sqlite_autoindex_protocol_profile_1", "protocol_profile"),
];

/// The columns that anchor a ruling, added to `fp_rulings` by `ensure_schema`
/// when a store made before them is next written: its commit, its guard, and
/// the site (the candidate's `file:line`) it rules on.
const ANCHOR_COLUMNS: [(&str, &str); 6] = [
    ("anchor_commit", "TEXT"),
    ("guard_file", "TEXT"),
    ("guard_line", "INTEGER"),
    ("guard_end", "INTEGER"),
    ("guard_hash", "TEXT"),
    ("site", "TEXT"),
];

/// How many of `ANCHOR_COLUMNS`, in their order, a store of audit-mem's has
/// held: none, the five a store held before rulings named their site, or all.
const ANCHORED: [usize; 3] = [0, 5, 6];

/// A store audit-mem refuses to use: not one it wrote, or one its schema check
/// refuses. The CLI prints it as a refusal.
#[derive(Debug)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

fn refusal(why: String) -> anyhow::Error {
    anyhow::Error::new(Refusal(why))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

/// Compute the stable finding id: `sha256(program_id \n code_signature \n root_cause)`.
pub fn finding_id(program_id: &str, code_signature: &str, root_cause: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(program_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(code_signature.as_bytes());
    hasher.update(b"\n");
    hasher.update(root_cause.as_bytes());
    hex(&hasher.finalize())
}

/// Current unix timestamp (seconds) as a string. Fine in a compiled binary.
fn now_ts() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs.to_string()
}

/// The longest string or row SQLite reads or writes for audit-mem, in bytes: far
/// above what the writers store (4096 bytes a field), so only a crafted store
/// meets it.
const MAX_VALUE: i32 = 1 << 20;

/// SQLite's defensive mode, with triggers, views and `trusted_schema` off,
/// temporary tables in memory and values of at most `MAX_VALUE` bytes: what a
/// store's schema holds can run nothing, no file is made outside the store, and
/// no value it holds can flood the output.
fn harden(conn: &Connection) -> Result<()> {
    // SAFETY: the handle is this connection's own, open for the whole call.
    unsafe {
        rusqlite::ffi::sqlite3_limit(conn.handle(), rusqlite::ffi::SQLITE_LIMIT_LENGTH, MAX_VALUE);
    }
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY; PRAGMA cell_size_check = ON;",
    )?;
    Ok(())
}

/// The `sql` SQLite keeps for a table of audit-mem's: the text `ensure_schema`
/// makes it with, and for `fp_rulings` that text with the anchor columns it adds
/// as `ALTER TABLE … ADD COLUMN` (SQLite writes each one before the closing
/// parenthesis), as many as a store has held (`ANCHORED`), the form a store made
/// since takes too. None for another table.
fn table_sql(name: &str) -> Option<Vec<String>> {
    let (_, text) = SCHEMA.iter().find(|(table, _)| *table == name)?;
    let made = format!("CREATE TABLE {text}");
    if name != "fp_rulings" {
        return Some(vec![made]);
    }
    let open = made.strip_suffix(')')?;
    let added: Vec<String> = ANCHOR_COLUMNS
        .iter()
        .map(|(column, kind)| format!("{column} {kind}"))
        .collect();
    Some(
        ANCHORED
            .iter()
            .map(|&n| match n {
                0 => made.clone(),
                n => format!("{open}, {})", added[..n].join(", ")),
            })
            .collect(),
    )
}

/// The tables `ANALYZE` makes, as SQLite writes them: `sqlite_stat1`, and where
/// it is compiled in `sqlite_stat4` (`sqlite_stat2` and `sqlite_stat3` from
/// versions before 3.30). They hold the query planner's statistics and change no
/// answer.
const STAT_TABLES: [(&str, &str); 4] = [
    ("sqlite_stat1", "CREATE TABLE sqlite_stat1(tbl,idx,stat)"),
    (
        "sqlite_stat2",
        "CREATE TABLE sqlite_stat2(tbl,idx,sampleno,sample)",
    ),
    (
        "sqlite_stat3",
        "CREATE TABLE sqlite_stat3(tbl,idx,neq,nlt,ndlt,sample)",
    ),
    (
        "sqlite_stat4",
        "CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)",
    ),
];

/// Refuses a store holding anything but audit-mem's tables as `ensure_schema`
/// makes them, the text of each `CREATE TABLE` exactly, the indexes SQLite makes
/// for their primary keys and `sqlite_sequence` as SQLite makes it, and in
/// default mode (`confine::mode`) the tables `ANALYZE` makes (`STAT_TABLES`), as
/// SQLite makes them: a table of its name with another column, constraint,
/// default or option, a view, a trigger, a virtual table, an index of its own or
/// another table. Returns the tables of audit-mem's it holds.
fn verify_schema(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut tables = Vec::new();
    for row in rows {
        let (kind, name, table, sql) = row?;
        let forms = table_sql(&name);
        let ok = match kind.as_str() {
            "table" if name == "sqlite_sequence" => {
                table == name && sql.as_deref() == Some("CREATE TABLE sqlite_sequence(name,seq)")
            }
            "table" if STAT_TABLES.iter().any(|(n, _)| *n == name) && !confine::strict() => {
                table == name
                    && STAT_TABLES
                        .iter()
                        .any(|&(n, made)| n == name && sql.as_deref() == Some(made))
            }
            "table" if forms.is_some() && name == table => {
                if !forms
                    .as_ref()
                    .is_some_and(|f| sql.as_ref().is_some_and(|s| f.contains(s)))
                {
                    return Err(refusal(format!(
                        "its {} table is not the one audit-mem makes, so it is not a store audit-mem wrote",
                        shown(name.as_bytes())
                    )));
                }
                true
            }
            "index" => AUTO_INDEXES.contains(&(name.as_str(), table.as_str())) && sql.is_none(),
            _ => false,
        };
        if !ok {
            return Err(refusal(format!(
                "it holds the {} {}, which audit-mem never makes, so it is not a store audit-mem wrote",
                shown(kind.as_bytes()),
                shown(name.as_bytes())
            )));
        }
        if kind == "table" && forms.is_some() {
            tables.push(name);
        }
    }
    Ok(tables)
}

/// Opens a store that exists for reading only: read-only, through no symbolic
/// link, never made or written (`query_only`), hardened as `harden` does. SQLite
/// itself opens it with no lock (`file:<path>?mode=ro&nolock=1`), so it makes no
/// file beside the store; it cannot read a WAL without one, so a store in WAL mode
/// or with a `-wal` beside it is refused, one put there after the caller's checks
/// included; and a `-journal` that a write left unfinished, one SQLite reads as hot
/// (`unfinished_write`), is refused, since only a writer can roll it back. The
/// shared lock SQLite would take is taken here instead (`shared_lock`), before
/// anything is read, and held until the `Reader` is dropped, so all it reads is one
/// state of the store. It must hold every table of audit-mem's and nothing else.
/// `path` is relative, of the letters, digits and `._/-` that a store's path holds.
pub fn open_read_only(path: &Path) -> Result<Reader> {
    let name = path
        .to_str()
        .filter(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
        })
        .ok_or_else(|| refusal("its path cannot be written as a SQLite URI".to_string()))?;
    let conn = Connection::open_with_flags(
        format!("file:{name}?mode=ro&nolock=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let lock = shared_lock(path)?;
    harden(&conn)?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    let tables = verify_schema(&conn)?;
    for table in TABLES {
        if !tables.iter().any(|t| t == table) {
            return Err(refusal(format!(
                "it has no {table} table, so it is not a store audit-mem wrote; audit-mem init makes the tables"
            )));
        }
    }
    Ok(Reader { conn, _lock: lock })
}

/// A store open for reading (`open_read_only`), used as its connection. The
/// connection is closed before the file its lock is held through.
pub struct Reader {
    conn: Connection,
    _lock: File,
}

impl Deref for Reader {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

/// The bytes of a database file SQLite's unix locks are taken on (`PENDING_BYTE`,
/// `SHARED_FIRST` and `SHARED_SIZE`): a reader holds a read lock on the shared
/// range, and a writer takes a write lock on all of it before it changes the file.
const PENDING_BYTE: libc::off_t = 0x4000_0000;
const SHARED_FIRST: libc::off_t = PENDING_BYTE + 2;
const SHARED_SIZE: libc::off_t = 510;

/// The shared lock on the store at `path`, taken as SQLite takes it (`unixLock`):
/// a read lock on the pending byte, which a writer waiting for the readers to end
/// holds, then one on the shared range, then the pending byte let go. It waits up
/// to `BUSY` for a writer. The lock lasts while the file returned is open, and
/// while this process closes no other descriptor of the store: closing any one
/// lets go every lock the process has on the file, so the connection is opened
/// before the lock is taken and closed after the last read.
fn shared_lock(path: &Path) -> Result<File> {
    let failed =
        |e: io::Error| anyhow::anyhow!("it cannot be locked: {}", confine::os_message(&e));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(failed)?;
    let until = Instant::now() + BUSY;
    loop {
        if set_lock(&file, libc::F_RDLCK as libc::c_short, PENDING_BYTE, 1).map_err(failed)? {
            let shared = set_lock(
                &file,
                libc::F_RDLCK as libc::c_short,
                SHARED_FIRST,
                SHARED_SIZE,
            );
            set_lock(&file, libc::F_UNLCK as libc::c_short, PENDING_BYTE, 1).map_err(failed)?;
            if shared.map_err(failed)? {
                return Ok(file);
            }
        }
        if Instant::now() >= until {
            return Err(anyhow::anyhow!("database is locked"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sets the lock `kind` on `len` bytes of `file` from `start`, without waiting:
/// false when another process holds one against it, or for the other errors
/// SQLite takes for a busy lock.
fn set_lock(
    file: &File,
    kind: libc::c_short,
    start: libc::off_t,
    len: libc::off_t,
) -> io::Result<bool> {
    // SAFETY: an all-zero flock is valid.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = kind;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    lock.l_start = start;
    lock.l_len = len;
    // SAFETY: the descriptor is `file`'s, open for the whole call, and F_SETLK only
    // reads `lock`, a flock this function owns.
    let set = unsafe {
        libc::fcntl(
            file.as_raw_fd(),
            libc::F_SETLK,
            &lock as *const libc::flock,
        )
    };
    if set != -1 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(
            libc::EACCES
            | libc::EAGAIN
            | libc::EBUSY
            | libc::EINTR
            | libc::ENOLCK
            | libc::ETIMEDOUT,
        ) => Ok(false),
        _ => Err(e),
    }
}

/// Whether `e` is SQLite's refusal to read a store beside a `-journal` it reads
/// as hot (`SQLITE_READONLY_ROLLBACK`): one that a write left, unfinished, with no
/// writer left holding the store, and that only a writer's open rolls back. A
/// write that ends just as a reader looks can show the same for a moment (SQLite's
/// own race, its ticket 3883), so a reader asks again before it gives up.
pub fn unfinished_write(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(f, _))
                if f.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK
        )
    })
}

/// What `{e:#}` prints, the error and each of its causes, with the code of SQLite's
/// refusal to read a store beside a hot `-journal` (`SQLITE_READONLY_ROLLBACK`)
/// described as libsqlite3-sys 0.30 described it, "(requires write access)"
/// included: libsqlite3-sys 0.39 describes each code in SQLite's words, which for
/// this one are those of any read-only error.
pub fn message(e: &anyhow::Error) -> String {
    let causes: Vec<String> = e
        .chain()
        .map(|cause| match cause.downcast_ref::<rusqlite::ffi::Error>() {
            Some(f) if f.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK => format!(
                "Error code {}: Database has hot journal that must be rolled back \
                 (requires write access)",
                f.extended_code
            ),
            _ => cause.to_string(),
        })
        .collect();
    causes.join(": ")
}

/// How long a call waits for the store while another holds it.
const BUSY: Duration = Duration::from_secs(5);

/// Opens a store that exists for reading and writing, through no symbolic link
/// and never making the file, hardened as `harden` does; it must hold nothing but
/// audit-mem's tables. Each writer adds the tables and columns it lacks
/// (`migrate`) in the transaction it writes in (`write_transaction`), so a writer
/// that fails or refuses leaves the store as it was, and one that meets another
/// waits for it, up to `BUSY`.
pub fn open_read_write(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY)?;
    harden(&conn)?;
    verify_schema(&conn)?;
    Ok(conn)
}

/// The transaction a writer writes in, begun with the write lock taken (BEGIN
/// IMMEDIATE): a writer that meets another waits for it, up to the busy timeout.
/// One begun deferred reads first and then asks for the write lock, which SQLite
/// refuses at once ("database is locked") while another writer holds it, since it
/// waits only for a connection that holds no lock yet.
fn write_transaction(conn: &Connection) -> Result<Transaction<'_>> {
    Ok(Transaction::new_unchecked(
        conn,
        TransactionBehavior::Immediate,
    )?)
}

/// Open an in-memory database with the schema applied (used by tests).
pub fn open_in_memory() -> Result<Connection> {
    let conn = Connection::open_in_memory()?;
    harden(&conn)?;
    ensure_schema(&conn)?;
    Ok(conn)
}

/// The columns `fp_rulings` has.
fn ruling_columns(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info('fp_rulings')")?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(names)
}

/// Create all tables if they do not already exist, and add the anchor columns to
/// `fp_rulings` when it lacks them: a store made before them has rulings with no
/// anchor, and a new one is made the same way, so both read alike. Safe to call
/// repeatedly; one transaction.
pub fn ensure_schema(conn: &Connection) -> Result<()> {
    let tx = write_transaction(conn)?;
    migrate(&tx)?;
    tx.commit()?;
    Ok(())
}

/// What `ensure_schema` does, in the transaction a writer writes in.
fn migrate(tx: &Connection) -> Result<()> {
    for (_, text) in SCHEMA {
        tx.execute_batch(&format!("CREATE TABLE IF NOT EXISTS {text};"))?;
    }
    let have = ruling_columns(tx)?;
    for (column, kind) in ANCHOR_COLUMNS {
        if !have.iter().any(|c| c == column) {
            tx.execute_batch(&format!(
                "ALTER TABLE fp_rulings ADD COLUMN {column} {kind};"
            ))?;
        }
    }
    Ok(())
}

/// The statuses a finding can hold: the ones `set-status` takes, `OPEN` for a new
/// one and `REGRESSED` for a `FIXED` one seen again.
const STATUSES: [&str; 5] = ["OPEN", "FIXED", "ACKNOWLEDGED", "DISPUTED", "REGRESSED"];

/// Arguments for [`put_finding`].
pub struct PutFinding<'a> {
    pub program_id: &'a str,
    pub signature: &'a str,
    pub root_cause: &'a str,
    pub title: &'a str,
    pub severity: i64,
    pub commit: Option<&'a str>,
    pub audit_n: Option<&'a str>,
    pub file: Option<&'a str>,
    pub line: Option<i64>,
    pub verdict: Option<&'a str>,
}

/// Outcome of a [`put_finding`] call, for the CLI to report.
pub struct PutOutcome {
    pub finding_id: String,
    pub status: String,
    pub regressed: bool,
}

/// Upsert a finding and append an occurrence.
///
/// Regression rule: if the finding already existed with status `FIXED` and this
/// call re-observes it, the status transitions to `REGRESSED`. Brand-new
/// findings start `OPEN`. A severity or a title it replaces is kept in `history`,
/// and `regressions` lists it under the finding's `changed`. A store holding a status audit-mem never sets is
/// refused (a `Refusal`), and is left as it was. One transaction.
pub fn put_finding(conn: &Connection, f: &PutFinding) -> Result<PutOutcome> {
    let id = finding_id(f.program_id, f.signature, f.root_cause);
    let commit = f.commit.unwrap_or("");
    let audit_n = f.audit_n.unwrap_or("");

    let tx = write_transaction(conn)?;
    migrate(&tx)?;
    let existing: Option<(String, Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT status, severity, title FROM findings WHERE finding_id = ?1",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let (new_status, regressed) = match existing.as_ref().map(|e| e.0.as_str()) {
        None => ("OPEN".to_string(), false),
        Some("FIXED") => ("REGRESSED".to_string(), true),
        Some(kept) if STATUSES.contains(&kept) => (kept.to_string(), false),
        Some(other) => {
            return Err(refusal(format!(
                "it holds the status {} for this finding, which audit-mem never sets, so it is not a store audit-mem wrote",
                shown(other.as_bytes())
            )))
        }
    };

    if let Some((_, severity, title)) = existing {
        let given = f.severity.to_string();
        keep_replaced(
            &tx,
            f.program_id,
            Owner::Finding(&id),
            &[
                (
                    "severity",
                    Some(&given),
                    severity.map(|s| s.to_string()).unwrap_or_default(),
                ),
                ("title", Some(f.title), title.unwrap_or_default()),
            ],
        )?;
        tx.execute(
            "UPDATE findings SET last_seen_commit = ?2, last_audit_n = ?3, status = ?4, \
             severity = ?5, title = ?6 WHERE finding_id = ?1",
            params![id, commit, audit_n, new_status, f.severity, f.title],
        )?;
    } else {
        tx.execute(
            "INSERT INTO findings (finding_id, program_id, first_seen_commit, last_seen_commit, \
             severity, root_cause, code_signature, title, status, first_audit_n, last_audit_n) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                id,
                f.program_id,
                commit,
                commit,
                f.severity,
                f.root_cause,
                f.signature,
                f.title,
                new_status,
                audit_n,
                audit_n,
            ],
        )?;
    }

    tx.execute(
        "INSERT INTO occurrences (finding_id, audit_n, commit_sha, file, line, verdict, rule5b_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            audit_n,
            commit,
            f.file.unwrap_or(""),
            f.line,
            f.verdict.unwrap_or(""),
            "",
        ],
    )?;
    tx.commit()?;

    Ok(PutOutcome {
        finding_id: id,
        status: new_status,
        regressed,
    })
}

/// Update the status of a finding identified by (program_id, signature, root_cause).
/// Returns the number of rows changed. One transaction.
pub fn set_status(
    conn: &Connection,
    program_id: &str,
    signature: &str,
    root_cause: &str,
    status: &str,
) -> Result<usize> {
    let id = finding_id(program_id, signature, root_cause);
    let tx = write_transaction(conn)?;
    migrate(&tx)?;
    let changed = tx.execute(
        "UPDATE findings SET status = ?2 WHERE finding_id = ?1",
        params![id, status],
    )?;
    tx.commit()?;
    Ok(changed)
}

/// The guard a ruling cites: a file relative to the working directory and a
/// range of its lines (1-based, inclusive), with the sha256 of those lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub file: String,
    pub first: u32,
    pub last: u32,
    pub hash: String,
}

impl Guard {
    /// `file:line`, or `file:first-last`.
    pub fn label(&self) -> String {
        guard_label(&self.file, i64::from(self.first), i64::from(self.last))
    }
}

fn guard_label(file: &str, first: i64, last: i64) -> String {
    if first == last {
        format!("{file}:{first}")
    } else {
        format!("{file}:{first}-{last}")
    }
}

/// The sha256 (hex) of lines `first..=last` of `text`, each with the newline that
/// ends it, as a ruling's anchor records them; `Err` says why they cannot be read.
pub fn guard_hash(text: &[u8], first: u32, last: u32) -> std::result::Result<String, String> {
    if first == 0 || last < first {
        return Err("is not a range of lines".to_string());
    }
    let lines: Vec<&[u8]> = text.split_inclusive(|&b| b == b'\n').collect();
    if last as usize > lines.len() {
        return Err(format!(
            "names line {last}, and the file has {} line(s)",
            lines.len()
        ));
    }
    let mut hasher = Sha256::new();
    for line in &lines[first as usize - 1..last as usize] {
        hasher.update(line);
    }
    Ok(hex(&hasher.finalize()))
}

/// Arguments for [`add_ruling`].
pub struct NewRuling<'a> {
    pub program_id: &'a str,
    pub signature: &'a str,
    pub ruling: &'a str,
    pub rationale: &'a str,
    pub by: &'a str,
    pub scope: Option<&'a str>,
    /// The commit the ruling is made at.
    pub commit: Option<&'a str>,
    /// The guard it cites, hashed as `guard_hash` hashes it.
    pub guard: Option<&'a Guard>,
    /// The site it rules on, the candidate's `file:line`: a sibling with the same
    /// signature elsewhere is another candidate, which the ruling does not cover.
    pub site: Option<&'a str>,
}

/// Insert a false-positive / accepted-risk ruling with a timestamp and its
/// anchor: the commit, the guard's file, lines and hash, and the site it rules
/// on. One transaction.
pub fn add_ruling(conn: &Connection, r: &NewRuling) -> Result<i64> {
    let tx = write_transaction(conn)?;
    migrate(&tx)?;
    tx.execute(
        "INSERT INTO fp_rulings (program_id, code_signature, ruling, rationale, ruled_by, ruled_at, scope, \
         anchor_commit, guard_file, guard_line, guard_end, guard_hash, site) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            r.program_id,
            r.signature,
            r.ruling,
            r.rationale,
            r.by,
            now_ts(),
            r.scope.unwrap_or("program"),
            r.commit,
            r.guard.map(|g| g.file.as_str()),
            r.guard.map(|g| g.first),
            r.guard.map(|g| g.last),
            r.guard.map(|g| g.hash.as_str()),
            r.site,
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(id)
}

/// Result of a suppression [`check`]: suppressed only by a `FALSE_POSITIVE`
/// ruling whose anchor still holds, for the site checked. A ruling whose anchor
/// changed, that has none, or that was made for another site, is `stale`, with
/// the reasons, and suppresses nothing.
#[derive(Debug, Serialize)]
pub struct CheckResult {
    pub suppressed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<String>,
    pub ruling: Option<RulingRow>,
}

#[derive(Debug, Serialize)]
pub struct RulingRow {
    pub ruling_id: i64,
    pub program_id: String,
    pub code_signature: String,
    pub ruling: String,
    pub rationale: String,
    pub ruled_by: String,
    pub ruled_at: String,
    pub scope: String,
    /// The commit the ruling was made at.
    pub commit: Option<String>,
    /// The guard it cites, `file:line` or `file:first-last`.
    pub guard: Option<String>,
    /// The sha256 of the guard's lines when it was made.
    pub guard_hash: Option<String>,
    /// The site it rules on, the candidate's `file:line`.
    pub site: Option<String>,
    #[serde(skip)]
    anchor: Option<(String, i64, i64)>,
}

/// The rulings of `fp_rulings` matching `filter` (an SQL condition, with `args`
/// bound to its `?1`, `?2`, …), newest first. A store made before the anchor
/// columns reads as rulings with no anchor, and one made before rulings named
/// their site as rulings with none.
fn rulings(
    conn: &Connection,
    filter: &str,
    args: &[&dyn rusqlite::ToSql],
    limit: Option<u32>,
) -> Result<Vec<RulingRow>> {
    let have = ruling_columns(conn)?;
    let anchor = ANCHOR_COLUMNS
        .iter()
        .map(|(column, _)| {
            if have.iter().any(|c| c == column) {
                *column
            } else {
                "NULL"
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT ruling_id, program_id, code_signature, ruling, rationale, ruled_by, ruled_at, scope, {anchor} \
         FROM fp_rulings WHERE {filter} ORDER BY ruling_id DESC{}",
        limit.map(|n| format!(" LIMIT {n}")).unwrap_or_default()
    );
    let mut stmt = conn.prepare(&sql)?;
    let map = |r: &rusqlite::Row| {
        let file: Option<String> = r.get(9)?;
        let first: Option<i64> = r.get(10)?;
        let last: Option<i64> = r.get(11)?;
        let anchor = match (file, first, last) {
            (Some(f), Some(a), Some(b)) => Some((f, a, b)),
            _ => None,
        };
        Ok(RulingRow {
            ruling_id: r.get(0)?,
            program_id: r.get(1)?,
            code_signature: r.get(2)?,
            ruling: r.get(3)?,
            rationale: r.get(4)?,
            ruled_by: r.get(5)?,
            ruled_at: r.get(6)?,
            scope: r.get(7)?,
            commit: r.get(8)?,
            guard: anchor.as_ref().map(|(f, a, b)| guard_label(f, *a, *b)),
            guard_hash: r.get(12)?,
            site: r.get(13)?,
            anchor,
        })
    };
    let rows = stmt
        .query_map(args, map)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Why a ruling's anchor no longer holds, given the commit the check is made at,
/// the site it is made for and a reader of a guard file's current text; empty
/// when it holds. A ruling with no guard has no anchor; one with no commit, or
/// checked with none, or at another commit (the full ids compared, as the CLI
/// takes them), is stale; so is one with no site, or checked with none, or for
/// another site (a sibling with the same signature, which the ruling does not
/// cover).
pub fn staleness(
    r: &RulingRow,
    commit: Option<&str>,
    site: Option<&str>,
    read: &dyn Fn(&str) -> std::result::Result<Vec<u8>, String>,
) -> Vec<String> {
    let (Some((file, first, last)), Some(hash)) = (&r.anchor, &r.guard_hash) else {
        return vec!["no anchor".to_string()];
    };
    let mut why = Vec::new();
    match (r.commit.as_deref(), commit) {
        (Some(was), Some(now)) if was == now => {}
        (Some(was), Some(now)) => why.push(format!(
            "ruled at commit {}, checked at {now}",
            shown(was.as_bytes())
        )),
        (Some(was), None) => why.push(format!(
            "ruled at commit {}, and no --commit was given to compare",
            shown(was.as_bytes())
        )),
        (None, _) => why.push("ruled with no commit".to_string()),
    }
    match (r.site.as_deref(), site) {
        (Some(was), Some(now)) if was == now => {}
        (Some(was), Some(now)) => why.push(format!(
            "ruled for the site {}, checked for {}",
            shown(was.as_bytes()),
            shown(now.as_bytes())
        )),
        (Some(was), None) => why.push(format!(
            "ruled for the site {}, and no --site was given to compare",
            shown(was.as_bytes())
        )),
        (None, _) => why.push("ruled with no site".to_string()),
    }
    let label = shown(guard_label(file, *first, *last).as_bytes());
    let (Ok(first), Ok(last)) = (u32::try_from(*first), u32::try_from(*last)) else {
        why.push(format!("the guard at {label} is not a range of lines"));
        return why;
    };
    match read(file).and_then(|text| guard_hash(&text, first, last)) {
        Ok(now) if &now == hash => {}
        Ok(_) => why.push(format!(
            "the guard at {label} no longer holds the lines ruled on"
        )),
        Err(e) => why.push(format!("the guard at {label} cannot be read: {e}")),
    }
    why
}

/// Check whether a (program_id, signature) candidate at `site` is suppressed: by
/// the most recent `FALSE_POSITIVE` ruling of that signature made for `site`, when
/// that ruling's anchor holds at `commit` (`staleness`, with `read` reading the
/// guard's file), so each sibling's own ruling suppresses it, whichever was made
/// last. With none made for `site`, the most recent ruling of the signature is
/// returned, stale (it names another site, or none). A stale ruling is returned
/// with the reasons, unsuppressed.
pub fn check(
    conn: &Connection,
    program_id: &str,
    signature: &str,
    commit: Option<&str>,
    site: Option<&str>,
    read: &dyn Fn(&str) -> std::result::Result<Vec<u8>, String>,
) -> Result<CheckResult> {
    const FALSE_POSITIVE: &str =
        "program_id = ?1 AND code_signature = ?2 AND ruling = 'FALSE_POSITIVE'";
    let mut row = None;
    if let Some(at) = site {
        if ruling_columns(conn)?.iter().any(|c| c == "site") {
            row = rulings(
                conn,
                &format!("{FALSE_POSITIVE} AND site = ?3"),
                params![program_id, signature, at],
                Some(1),
            )?
            .into_iter()
            .next();
        }
    }
    if row.is_none() {
        row = rulings(
            conn,
            FALSE_POSITIVE,
            params![program_id, signature],
            Some(1),
        )?
        .into_iter()
        .next();
    }
    let Some(row) = row else {
        return Ok(CheckResult {
            suppressed: false,
            stale: None,
            ruling: None,
        });
    };
    let why = staleness(&row, commit, site, read);
    Ok(CheckResult {
        suppressed: why.is_empty(),
        stale: (!why.is_empty()).then(|| why.join("; ")),
        ruling: Some(row),
    })
}

#[derive(Debug, Serialize)]
pub struct FindingRow {
    pub finding_id: String,
    pub program_id: String,
    pub severity: i64,
    pub root_cause: String,
    pub code_signature: String,
    pub title: String,
    pub status: String,
    /// The severities and titles `put-finding` replaced, newest first.
    pub changed: Vec<Change>,
}

/// `regressions`' answer: of the findings of a program whose status is
/// `REGRESSED`, the `ROWS` seen most recently (by their newest occurrence), the
/// most severe first and the most recently seen first among equals, each with the
/// severities and titles replaced in it, and how many more rows there are.
#[derive(Debug, Serialize, Default)]
pub struct Regressions {
    pub regressions: Vec<FindingRow>,
    pub truncated: u64,
}

/// The findings of a program whose status is `REGRESSED`, as [`Regressions`].
pub fn regressions(conn: &Connection, program_id: &str) -> Result<Regressions> {
    let total: i64 = conn.query_row(
        "SELECT count(*) FROM findings WHERE program_id = ?1 AND status = 'REGRESSED'",
        params![program_id],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT finding_id, program_id, severity, root_cause, code_signature, title, status FROM \
         (SELECT f.finding_id, f.program_id, f.severity, f.root_cause, f.code_signature, f.title, \
         f.status, max(o.rowid) AS seen, f.rowid AS made \
         FROM findings f LEFT JOIN occurrences o ON o.finding_id = f.finding_id \
         WHERE f.program_id = ?1 AND f.status = 'REGRESSED' \
         GROUP BY f.rowid ORDER BY seen DESC, made DESC LIMIT ?2) \
         ORDER BY severity DESC, seen DESC, made DESC",
    )?;
    let rows = stmt
        .query_map(params![program_id, ROWS], |r| {
            Ok(FindingRow {
                finding_id: r.get(0)?,
                program_id: r.get(1)?,
                severity: r.get(2)?,
                root_cause: r.get(3)?,
                code_signature: r.get(4)?,
                title: r.get(5)?,
                status: r.get(6)?,
                changed: Vec::new(),
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut rows = rows;
    let mut truncated = left(total, rows.len());
    if has_history(conn)? {
        let (lists, more) = {
            let owners: Vec<Owner> = rows.iter().map(|r| Owner::Finding(&r.finding_id)).collect();
            changes_of(conn, program_id, &owners)?
        };
        truncated += more;
        for (row, list) in rows.iter_mut().zip(lists) {
            row.changed = list;
        }
    }
    Ok(Regressions {
        truncated,
        regressions: rows,
    })
}

/// How many of `total` rows a list of `shown` leaves out.
fn left(total: i64, shown: usize) -> u64 {
    u64::try_from(total)
        .unwrap_or(0)
        .saturating_sub(u64::try_from(shown).unwrap_or(u64::MAX))
}

/// A value `profile`, `invariant` or `put-finding` replaced: the field, what it
/// held, and when it was replaced (unix seconds, as `ruled_at`).
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Change {
    pub field: String,
    pub previous: String,
    pub recorded_at: String,
}

/// Whether a store holds `history` (one made before it holds none until it is
/// next written).
fn has_history(conn: &Connection) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'history'",
        [],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// Whose values a `history` row keeps: the program's profile, one of its
/// invariants, or one of its findings.
#[derive(Clone, Copy)]
enum Owner<'a> {
    Profile,
    Invariant(i64),
    Finding(&'a str),
}

impl Owner<'_> {
    /// The row's `inv_id` and `finding_id`.
    fn ids(self) -> (Option<i64>, Option<String>) {
        match self {
            Owner::Profile => (None, None),
            Owner::Invariant(id) => (Some(id), None),
            Owner::Finding(id) => (None, Some(id.to_string())),
        }
    }
}

/// The values replaced in each of `owners`, the items one answer shows, in its
/// order: newest first, at most `CHANGES_EACH` an item and `CHANGES` in all,
/// handed out in that order; and how many more of theirs there are. `history` is
/// read twice whatever the number of items: a count by owner, then one pass
/// newest first that ends once every item has its share.
fn changes_of(
    conn: &Connection,
    program_id: &str,
    owners: &[Owner],
) -> Result<(Vec<Vec<Change>>, u64)> {
    type Key = (Option<i64>, Option<String>);
    let mut place: HashMap<Key, usize> = HashMap::new();
    for (i, owner) in owners.iter().enumerate() {
        place.entry(owner.ids()).or_insert(i);
    }
    let key = |r: &rusqlite::Row| -> rusqlite::Result<Key> { Ok((r.get(0)?, r.get(1)?)) };
    let mut totals = vec![0u64; owners.len()];
    let mut stmt = conn.prepare(
        "SELECT inv_id, finding_id, count(*) FROM history WHERE program_id = ?1 \
         GROUP BY inv_id, finding_id",
    )?;
    let mut rows = stmt.query(params![program_id])?;
    while let Some(r) = rows.next()? {
        if let Some(&i) = place.get(&key(r)?) {
            totals[i] = u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
        }
    }
    let mut budget = CHANGES;
    let shares: Vec<usize> = totals
        .iter()
        .map(|&total| {
            let share = usize::try_from(total)
                .unwrap_or(usize::MAX)
                .min(CHANGES_EACH)
                .min(budget);
            budget -= share;
            share
        })
        .collect();
    let mut lists: Vec<Vec<Change>> = shares.iter().map(|&n| Vec::with_capacity(n)).collect();
    let mut wanted: usize = shares.iter().sum();
    if wanted > 0 {
        let text = |r: &rusqlite::Row, i: usize| -> rusqlite::Result<String> {
            Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
        };
        let mut stmt = conn.prepare(
            "SELECT inv_id, finding_id, field, previous, recorded_at FROM history \
             WHERE program_id = ?1 ORDER BY history_id DESC",
        )?;
        let mut rows = stmt.query(params![program_id])?;
        while wanted > 0 {
            let Some(r) = rows.next()? else {
                break;
            };
            let Some(&i) = place.get(&key(r)?) else {
                continue;
            };
            if lists[i].len() < shares[i] {
                lists[i].push(Change {
                    field: text(r, 2)?,
                    previous: text(r, 3)?,
                    recorded_at: text(r, 4)?,
                });
                wanted -= 1;
            }
        }
    }
    let truncated = totals
        .iter()
        .zip(&lists)
        .map(|(&total, list)| total.saturating_sub(list.len() as u64))
        .sum();
    Ok((lists, truncated))
}

/// Keeps, in `history`, each value of `old` that `new` replaces in `owner`: a
/// field given (`Some`) whose recorded value is not empty and not the one given.
/// Returns the names of those fields.
fn keep_replaced(
    tx: &Connection,
    program_id: &str,
    owner: Owner,
    fields: &[(&'static str, Option<&str>, String)],
) -> Result<Vec<&'static str>> {
    let (inv_id, finding_id) = owner.ids();
    let now = now_ts();
    let mut replaced = Vec::new();
    for (field, new, old) in fields {
        let Some(new) = new else { continue };
        if old.is_empty() || old == new {
            continue;
        }
        tx.execute(
            "INSERT INTO history (program_id, inv_id, finding_id, field, previous, recorded_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![program_id, inv_id, finding_id, field, old, now],
        )?;
        replaced.push(*field);
    }
    Ok(replaced)
}

#[derive(Debug, Serialize)]
pub struct ProtocolProfile {
    pub program_id: String,
    pub protocol_class: String,
    pub trust_assumptions_json: String,
    pub oracle_set: String,
    pub admin_set: String,
    pub notes: String,
    /// The values replaced since each field was first recorded, newest first.
    pub changed: Vec<Change>,
}

/// The fields [`put_profile`] sets; `None` keeps what the profile holds.
#[derive(Default)]
pub struct ProfileFields<'a> {
    pub protocol_class: Option<&'a str>,
    pub trust_assumptions_json: Option<&'a str>,
    pub oracle_set: Option<&'a str>,
    pub admin_set: Option<&'a str>,
    pub notes: Option<&'a str>,
}

/// Record a program's protocol profile: a new profile takes the fields given and
/// empty text for the rest; an existing one takes the fields given and keeps the
/// others, and each recorded value a field given replaces is kept in `history`,
/// so none is lost. Returns the fields replaced. One transaction.
pub fn put_profile(
    conn: &Connection,
    program_id: &str,
    f: &ProfileFields,
) -> Result<Vec<&'static str>> {
    let tx = write_transaction(conn)?;
    migrate(&tx)?;
    let old: Option<[String; 5]> = tx
        .query_row(
            "SELECT protocol_class, trust_assumptions_json, oracle_set, admin_set, notes \
             FROM protocol_profile WHERE program_id = ?1",
            params![program_id],
            |r| {
                let text = |i: usize| -> rusqlite::Result<String> {
                    Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
                };
                Ok([text(0)?, text(1)?, text(2)?, text(3)?, text(4)?])
            },
        )
        .optional()?;
    let replaced = match old {
        Some([class, trust, oracles, admins, notes]) => keep_replaced(
            &tx,
            program_id,
            Owner::Profile,
            &[
                ("protocol_class", f.protocol_class, class),
                ("trust_assumptions_json", f.trust_assumptions_json, trust),
                ("oracle_set", f.oracle_set, oracles),
                ("admin_set", f.admin_set, admins),
                ("notes", f.notes, notes),
            ],
        )?,
        None => Vec::new(),
    };
    tx.execute(
        "INSERT OR IGNORE INTO protocol_profile (program_id, protocol_class, trust_assumptions_json, \
         oracle_set, admin_set, notes) VALUES (?1, '', '', '', '', '')",
        params![program_id],
    )?;
    tx.execute(
        "UPDATE protocol_profile SET protocol_class = COALESCE(?2, protocol_class), \
         trust_assumptions_json = COALESCE(?3, trust_assumptions_json), \
         oracle_set = COALESCE(?4, oracle_set), admin_set = COALESCE(?5, admin_set), \
         notes = COALESCE(?6, notes) WHERE program_id = ?1",
        params![
            program_id,
            f.protocol_class,
            f.trust_assumptions_json,
            f.oracle_set,
            f.admin_set,
            f.notes
        ],
    )?;
    tx.commit()?;
    Ok(replaced)
}

#[derive(Debug, Serialize)]
pub struct InvariantRow {
    pub inv_id: i64,
    pub program_id: String,
    pub protocol_class: String,
    pub statement: String,
    pub source_fn: String,
    pub cited_line: String,
    pub status: String,
    /// The values replaced since each field was first recorded, newest first: a
    /// status the invariant had, say.
    pub changed: Vec<Change>,
}

/// The fields [`put_invariant`] sets besides the statement; `None` keeps what an
/// existing invariant holds.
#[derive(Default)]
pub struct InvariantFields<'a> {
    pub protocol_class: Option<&'a str>,
    pub source_fn: Option<&'a str>,
    pub cited_line: Option<&'a str>,
    pub status: Option<&'a str>,
}

/// Record an invariant of a program: one per (program_id, statement). A new one
/// takes the fields given and empty text for the rest; recording the same
/// statement again updates the fields given, and each recorded value a field
/// given replaces, a status included, is kept in `history`. Returns its id,
/// whether it is new, and the fields replaced. One transaction.
pub fn put_invariant(
    conn: &Connection,
    program_id: &str,
    statement: &str,
    f: &InvariantFields,
) -> Result<(i64, bool, Vec<&'static str>)> {
    let tx = write_transaction(conn)?;
    migrate(&tx)?;
    let existing: Option<(i64, [String; 4])> = tx
        .query_row(
            "SELECT inv_id, protocol_class, source_fn, cited_line, status FROM invariants \
             WHERE program_id = ?1 AND statement = ?2 ORDER BY inv_id LIMIT 1",
            params![program_id, statement],
            |r| {
                let text = |i: usize| -> rusqlite::Result<String> {
                    Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
                };
                Ok((r.get(0)?, [text(1)?, text(2)?, text(3)?, text(4)?]))
            },
        )
        .optional()?;
    let outcome = match existing {
        Some((id, [class, source_fn, cited_line, status])) => {
            let replaced = keep_replaced(
                &tx,
                program_id,
                Owner::Invariant(id),
                &[
                    ("protocol_class", f.protocol_class, class),
                    ("source_fn", f.source_fn, source_fn),
                    ("cited_line", f.cited_line, cited_line),
                    ("status", f.status, status),
                ],
            )?;
            tx.execute(
                "UPDATE invariants SET protocol_class = COALESCE(?2, protocol_class), \
                 source_fn = COALESCE(?3, source_fn), cited_line = COALESCE(?4, cited_line), \
                 status = COALESCE(?5, status) WHERE inv_id = ?1",
                params![id, f.protocol_class, f.source_fn, f.cited_line, f.status],
            )?;
            (id, false, replaced)
        }
        None => {
            tx.execute(
                "INSERT INTO invariants (program_id, protocol_class, statement, source_fn, cited_line, status) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    program_id,
                    f.protocol_class.unwrap_or(""),
                    statement,
                    f.source_fn.unwrap_or(""),
                    f.cited_line.unwrap_or(""),
                    f.status.unwrap_or(""),
                ],
            )?;
            (tx.last_insert_rowid(), true, Vec::new())
        }
    };
    tx.commit()?;
    Ok(outcome)
}

/// The warm-start context block returned for a re-audit. Each list holds at most
/// `ROWS` rows, the newest, and each `changed` at most `CHANGES_EACH`, `CHANGES` in
/// all; `truncated` counts the rows left out of all of them.
#[derive(Debug, Serialize, Default)]
pub struct WarmContext {
    pub profile: Option<ProtocolProfile>,
    pub invariants: Vec<InvariantRow>,
    pub open_fp_rulings: Vec<RulingRow>,
    pub truncated: u64,
}

/// Assemble the warm-start context for `program_id`: its protocol profile, its
/// newest recorded invariants (in the order they were recorded), each with the
/// values replaced in it, and its newest standing false-positive/accepted-risk
/// rulings, each with its anchor.
pub fn warm(conn: &Connection, program_id: &str) -> Result<WarmContext> {
    let history = has_history(conn)?;
    let mut truncated = 0;
    let mut profile = conn
        .query_row(
            "SELECT program_id, protocol_class, trust_assumptions_json, oracle_set, admin_set, notes \
             FROM protocol_profile WHERE program_id = ?1",
            params![program_id],
            |r| {
                Ok(ProtocolProfile {
                    program_id: r.get(0)?,
                    protocol_class: r.get(1)?,
                    trust_assumptions_json: r.get(2)?,
                    oracle_set: r.get(3)?,
                    admin_set: r.get(4)?,
                    notes: r.get(5)?,
                    changed: Vec::new(),
                })
            },
        )
        .optional()?;

    let total: i64 = conn.query_row(
        "SELECT count(*) FROM invariants WHERE program_id = ?1",
        params![program_id],
        |r| r.get(0),
    )?;
    let mut inv_stmt = conn.prepare(
        "SELECT inv_id, program_id, protocol_class, statement, source_fn, cited_line, status \
         FROM invariants WHERE program_id = ?1 ORDER BY inv_id DESC LIMIT ?2",
    )?;
    let mut invariants = inv_stmt
        .query_map(params![program_id, ROWS], |r| {
            Ok(InvariantRow {
                inv_id: r.get(0)?,
                program_id: r.get(1)?,
                protocol_class: r.get(2)?,
                statement: r.get(3)?,
                source_fn: r.get(4)?,
                cited_line: r.get(5)?,
                status: r.get(6)?,
                changed: Vec::new(),
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    invariants.reverse();
    truncated += left(total, invariants.len());
    if history {
        let mut owners: Vec<Owner> = Vec::new();
        if profile.is_some() {
            owners.push(Owner::Profile);
        }
        owners.extend(invariants.iter().map(|i| Owner::Invariant(i.inv_id)));
        let (lists, more) = changes_of(conn, program_id, &owners)?;
        truncated += more;
        let mut lists = lists.into_iter();
        if let Some(p) = profile.as_mut() {
            p.changed = lists.next().unwrap_or_default();
        }
        for (invariant, list) in invariants.iter_mut().zip(lists) {
            invariant.changed = list;
        }
    }

    let total: i64 = conn.query_row(
        "SELECT count(*) FROM fp_rulings WHERE program_id = ?1",
        params![program_id],
        |r| r.get(0),
    )?;
    let open_fp_rulings = rulings(conn, "program_id = ?1", params![program_id], Some(ROWS))?;
    truncated += left(total, open_fp_rulings.len());

    Ok(WarmContext {
        profile,
        invariants,
        open_fp_rulings,
        truncated,
    })
}
