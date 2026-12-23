---
id: 89
title: "Unpatched Server Dependencies"
severity: 7
category: devops
---

### 89 — Unpatched Server Dependencies
**Severity: 7** | **Real: Log4Shell (2021), Left-Pad, any known CVE in deployed deps**

Known vulnerability in production dependency → attacker uses public exploit to compromise server.

#### Verification Procedure

**Step 1: Run npm audit**
```
# npm audit --omit=dev and npm outdated have no bundled runner (deps.sh npm-audit also audits dev
# dependencies), so Steps 1 and 2 ask for approval. They run from a scratch dir OUTSIDE the target
# tree, on copies of the manifest + lockfile, so the target's .npmrc cannot steer them (OUTPUT-RULES
# Rule 11a). $SCRATCH lasts only as long as its shell: run Steps 1 and 2 in one shell. Each step runs
# nothing unless $SCRATCH is an absolute directory outside the working directory, both compared with
# every symbolic link resolved, since `cd "$SCRATCH"` with it empty would stay in the target tree
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/auditor-scratch.XXXXXX")   # outside the target tree
case "$SCRATCH" in /*) SCRATCH=$(cd "$SCRATCH" && pwd -P) ;; *) SCRATCH= ;; esac   # an absolute path only, links resolved,
case "$SCRATCH/" in "$(pwd -P)"/*) SCRATCH= ;; esac     # never inside the working directory
if [ -z "$SCRATCH" ] || [ ! -d "$SCRATCH" ]; then
  echo "OUTCOME: no scratch copy (check TMPDIR)"
else
  # every package.json with a package-lock.json next to it, each copied to a numbered directory of its own
  n=0
  find . \( -name node_modules -o -name dist -o -name target \) -prune -o -type f -name package-lock.json -print |
  while IFS= read -r lock; do
    dir=$(dirname "$lock"); [ -f "$dir/package.json" ] || continue
    n=$((n + 1)); mkdir "$SCRATCH/$n"
    cp "$dir/package.json" "$lock" "$SCRATCH/$n/"; echo "$dir" > "$SCRATCH/$n/from.txt"
    echo "== $dir"; (cd "$SCRATCH/$n" && npm audit --omit=dev </dev/null)
  done
  [ -d "$SCRATCH/1" ] || echo "OUTCOME: no package.json with a package-lock.json next to it"
fi
```
- ✅ PASS: Zero high/critical vulnerabilities
- ⚠️ PARTIAL: Only moderate or low vulnerabilities
- ❌ FAIL: High/critical vulnerabilities in production dependencies
- ⚠️ Not run, never a PASS: `OUTCOME: no scratch copy (check TMPDIR)` — mktemp failed, or gave a relative path or one inside the working directory; point `TMPDIR` at an absolute directory outside the target tree and run the step again
- ⚠️ Not run, never a PASS: `OUTCOME: no package.json with a package-lock.json next to it` — npm audit needs an npm lockfile; audit a yarn, pnpm or bun lockfile with that manager's own command (asks for approval), or record the gap

**Step 2: Check for outdated packages**
```
# npm outdated has no bundled runner, so this step asks for approval, like Step 1.
# On the Step 1 copies. They have no node_modules, so Current reads MISSING:
# compare Wanted / Latest with the version the lockfile pins
case "${SCRATCH:-}" in /*) SCRATCH=$(cd "$SCRATCH" && pwd -P) ;; *) SCRATCH= ;; esac   # an absolute path only, links resolved,
case "$SCRATCH/" in "$(pwd -P)"/*) SCRATCH= ;; esac     # never inside the working directory
if [ -z "$SCRATCH" ] || [ ! -d "$SCRATCH" ]; then
  echo "OUTCOME: no scratch copy (run Step 1 first)"
else
  find "$SCRATCH" -mindepth 1 -maxdepth 1 -type d | while IFS= read -r copy; do
    echo "== $(cat "$copy/from.txt")"; (cd "$copy" && npm outdated </dev/null)
  done
fi
```
- ✅ PASS: All packages within 1-2 minor versions of latest
- ⚠️ PARTIAL: Some packages several versions behind
- ❌ FAIL: Major version behind with known security fixes in newer versions
- ⚠️ Not run, never a PASS: `OUTCOME: no scratch copy (run Step 1 first)` — run Step 1 and this step in one shell

**Step 3: Check Node.js version**
```
# The runtime the target declares (package.json engines, .nvmrc, .node-version, a Dockerfile's node image),
# not the auditor's own node
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="package.json" '"node"' .
grep -rH --exclude-dir=node_modules --include=.nvmrc --include=.node-version '' .
grep -rn --include='Dockerfile*' --exclude-dir=node_modules -E '^FROM[[:space:]]+node' . 2>/dev/null
```
- ✅ PASS: Active LTS or Current release (18.x, 20.x, 22.x as of 2025)
- ❌ FAIL: End-of-life Node.js version (16.x, 14.x, etc.)

**Step 4: Check for pinned versions**
```
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="package.json" -E "\"[~^]" .
```
- ✅ PASS: Critical dependencies pinned to exact versions (no ^/~)
- ⚠️ PARTIAL: Most use ^ (caret) — gets minor updates automatically

**Step 5: Check Cargo audit (Solana program)**
```
# The bundled deps.sh, as FULL-AUDIT Step 3.2 runs it: a copy of Cargo.lock in a scratch directory
# outside the target tree, the toolchain pinned (OUTPUT-RULES Rule 11a)
"<auditor-skill root>/scripts/runner/deps.sh" cargo-audit --run audit_<n> --manifest Cargo.lock
```
- ✅ PASS: exit 0 — zero vulnerabilities in Rust dependencies
- ❌ FAIL: exit 1 — known CVEs in Rust dependencies
- ⚠️ Not run, never a PASS: exit 3 with "no advisory database" (Coverage & Limitations records "advisory DB unavailable", or run it again with `--no-fetch`, which uses the database already in `CARGO_HOME`), exit 3 because cargo-audit is not on PATH (N/A, and Coverage & Limitations says so), or exit 64 (copy its `refused:` line into Coverage & Limitations)

**Overall verdict:**
- ✅: No audit vulnerabilities, packages up to date, LTS Node, pinned versions
- ⚠️: Some moderate vulnerabilities, packages slightly outdated
- ❌: Critical vulnerabilities in production dependencies
