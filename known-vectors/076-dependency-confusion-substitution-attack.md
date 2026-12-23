---
id: 76
title: "Dependency Confusion (Substitution Attack)"
severity: 9
category: devops
---

### 76 — Dependency Confusion (Substitution Attack)
**Severity: 9** | **Real: Alex Birsan attack ($130K+ bounties) on Apple, Microsoft, PayPal (2021)**

Attacker publishes a public npm package with the same name as an internal/private package but higher version. `npm install` fetches the public (malicious) version.

#### Verification Procedure

**Step 1: Check for private/scoped packages**
```
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="package.json" "\"name\":" .
```
- Record: All package names — are they scoped (`@scope/pkg`) or unscoped?

**Step 2: Verify scoped registry config**
```
grep -rHn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include=".npmrc" '' .
```
- ✅ PASS: Private packages use scoped names (`@myorg/pkg`) AND `.npmrc` points scope to private registry
- ❌ FAIL: Unscoped private package names (anyone can publish same name publicly)

**Step 3: Check lockfile integrity**
```
# Verify lockfile is committed and resolved registries are expected
grep "resolved" package-lock.json | sort -u | head -20
```
- ✅ PASS: All resolved URLs point to expected registries (npmjs.org or private registry)
- ❌ FAIL: Unexpected registry URLs in lockfile

**Step 4: Check for install scripts in dependencies**
```
# Malicious packages often use postinstall scripts: the count of locked packages that run one (npm 7+ lockfiles)
grep -c '"hasInstallScript": true' package-lock.json 2>/dev/null
grep -r "postinstall\|preinstall" node_modules/*/package.json 2>/dev/null | grep -v "node_modules/.*node_modules" | head -20
```
- ✅ PASS: No suspicious install scripts, or `--ignore-scripts` used for untrusted packages
- ⚠️ PARTIAL: Some install scripts from well-known packages (expected)

**Step 5: Check for package-lock.json in repo**
```
"<auditor-skill root>/scripts/git-ro.sh" ls-files package-lock.json   # read-only git (Rule 11c)
```
- ✅ PASS: Lockfile is committed (prevents resolution attacks)
- ❌ FAIL: Lockfile not committed — every install resolves fresh

**Overall verdict:**
- ✅: Scoped packages, private registry configured, lockfile committed, no suspicious scripts
- ⚠️: Lockfile committed, packages well-known, but not scoped
- ❌: Unscoped private packages, no lockfile, or unexpected registries
