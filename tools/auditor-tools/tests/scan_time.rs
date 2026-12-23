//! What a scan of a long chain costs: syn is handed none that nests too deeply, and
//! the snippets of one it parses are cut as they are rendered. It is counted in
//! CPU, this process's and its parse child's, which is given more time than
//! audit-scan gives it, so a loaded host that runs them slowly fails nothing. One
//! test, since it enters the trees it scans and counts the CPU of the whole process.

mod common;

use std::path::Path;
use std::time::Duration;

use auditor_tools::confine::Parser;
use auditor_tools::scan::{scan_path_with, MAX_REPORT};
use common::Wt;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_audit-scan");

/// The most CPU one of these scans may use.
const MOST: Duration = Duration::from_secs(2);

/// The CPU time of this process and of its children that have ended.
fn cpu() -> Duration {
    let time = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec.try_into().unwrap())
            + Duration::from_micros(t.tv_usec.try_into().unwrap())
    };
    let mut used = Duration::ZERO;
    for who in [libc::RUSAGE_SELF, libc::RUSAGE_CHILDREN] {
        // SAFETY: an all-zero rusage is valid; getrusage only writes it.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a rusage this function owns.
        assert_eq!(unsafe { libc::getrusage(who, &mut usage) }, 0);
        used += time(usage.ru_utime) + time(usage.ru_stime);
    }
    used
}

/// The report of a scan of `root` in `wt`, and the CPU it used.
fn scan(wt: &Wt, root: &str) -> (Value, Duration) {
    std::env::set_current_dir(&wt.dir).expect("enter the tree");
    let before = cpu();
    let report = {
        let mut parser = Parser::new(Path::new(BIN));
        scan_path_with(
            Path::new(root),
            MAX_REPORT,
            Duration::from_secs(300),
            &mut |bytes| parser.parse(bytes, Duration::from_secs(300)),
        )
        // The parser ends here, and its child with it, so its CPU is counted.
    };
    let used = cpu() - before;
    let report = serde_json::to_value(&report).expect("the report prints");
    (report, used)
}

fn files(report: &Value, key: &str) -> Vec<String> {
    report[key]
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v["file"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// What `skipped` says of each file, by name.
fn skipped(report: &Value) -> Vec<(String, String)> {
    let mut seen: Vec<(String, String)> = report["skipped"]
        .as_array()
        .expect("skipped")
        .iter()
        .map(|s| {
            (
                s["file"].as_str().unwrap_or_default().into(),
                s["reason"].as_str().unwrap_or_default().into(),
            )
        })
        .collect();
    seen.sort();
    seen
}

#[test]
fn a_scan_of_a_long_chain_uses_little_cpu() {
    skips_a_file_nested_or_chained_too_deeply_and_scans_the_rest();
    skips_each_closure_chain();
    renders_the_snippets_of_a_long_chain();
}

fn skips_a_file_nested_or_chained_too_deeply_and_scans_the_rest() {
    let wt = Wt::new();
    let parens = format!(
        "fn f() {{ let x = {}1{}; }}\n",
        "(".repeat(5000),
        ")".repeat(5000)
    );
    let nots = format!("fn f() {{ let x = {}true; }}\n", "!".repeat(20000));
    let sum = format!("fn f() {{ let x = 1{}; }}\n", " + 1".repeat(20000));
    wt.write("src/parens.rs", parens.as_bytes());
    wt.write("src/nots.rs", nots.as_bytes());
    wt.write("src/sum.rs", sum.as_bytes());
    wt.write("src/lib.rs", b"fn ok() { let y = a + b; }\n");
    let (report, used) = scan(&wt, "src");
    assert!(used < MOST, "used {used:?} of CPU");
    assert_eq!(report["files_scanned"], 1);
    assert_eq!(files(&report, "functions"), vec!["src/lib.rs"]);
    let why = "nested or chained too deeply to parse";
    assert_eq!(
        skipped(&report),
        [
            ("src/nots.rs".into(), why.into()),
            ("src/parens.rs".into(), why.into()),
            ("src/sum.rs".into(), why.into()),
        ]
    );
}

fn skips_each_closure_chain() {
    let wt = Wt::new();
    let shapes = [
        (
            "pairs",
            format!("pub fn f() {{ let x = {}1; }}\n", "|a, b| ".repeat(200_000)),
        ),
        (
            "moves",
            format!(
                "pub fn f() {{ let x = {}1; }}\n",
                "move |a, b| ".repeat(150_000)
            ),
        ),
        (
            "calls",
            format!("pub fn f() {{ g({}1) }}\n", "|a, b| ".repeat(150_000)),
        ),
        (
            "typed",
            format!(
                "pub fn f() {{ let x = {}1; }}\n",
                "|a: u8, b: u8| ".repeat(100_000)
            ),
        ),
        (
            "tuples",
            format!(
                "pub fn f() {{ let x = {}1; }}\n",
                "|(a, b), c| ".repeat(100_000)
            ),
        ),
    ];
    for (dir, text) in &shapes {
        wt.write(&format!("src/{dir}/x.rs"), text.as_bytes());
        let (report, used) = scan(&wt, &format!("src/{dir}"));
        assert!(used < MOST, "{dir} used {used:?} of CPU");
        assert_eq!(report["files_scanned"], 0, "{dir}");
        assert_eq!(
            skipped(&report),
            [(
                format!("src/{dir}/x.rs"),
                "nested or chained too deeply to parse".into()
            )],
            "{dir}"
        );
    }
    wt.write(
        "src/ok/x.rs",
        b"fn ok() { let f = |a, b| a + b; let g = move |(a, b), c| a; h(|a, b| a, |c, d| d); }\n",
    );
    let (report, _) = scan(&wt, "src/ok");
    assert_eq!(report["files_scanned"], 1);
}

fn renders_the_snippets_of_a_long_chain() {
    let wt = Wt::new();
    let sum = format!("fn f() {{ let x = 1{}; }}\n", " + 1".repeat(9000));
    wt.write("src/sum.rs", sum.as_bytes());
    let (report, used) = scan(&wt, "src");
    assert!(used < MOST, "used {used:?} of CPU");
    let sites = report["arithmetic_sites"].as_array().expect("sites");
    assert_eq!(sites.len(), 9000);
    let first =
        "1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + ...";
    assert_eq!(sites[0]["snippet"], first);
    assert_eq!(sites[8999]["snippet"], "1 + 1");
}
