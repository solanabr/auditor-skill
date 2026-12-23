# Audit Report Template

> Copy this template and fill it in during/after an audit.  
> The report is the final deliverable of a FULL audit (see FULL-AUDIT.md).  
> **ALL output rules in OUTPUT-RULES.md are mandatory.** This template implements them.

---

# Security Audit Report

## 1. Executive Summary

**Repository:** <!-- org/repo -->  
**Commit:** <!-- short SHA -->  
**Branch:** <!-- branch name -->  
**Generated:** <!-- the line `"<auditor-skill root>/scripts/rundir.sh" stamp` printed right before this report was written, as it stands -->  
**Auditor:** <!-- Agent or human name -->  
**Scope:** <!-- FULL / PROGRAM / BACKEND / FRONTEND / DEVOPS -->  
**Program ID:** <!-- On-chain program address (if applicable) -->  
**Languages Detected:** <!-- Rust, TypeScript, Python, etc. -->  
**Repository Risk Score:** <!-- 1-10 --> — <!-- CRITICAL/HIGH/MEDIUM/LOW/MINIMAL -->

### What We Found

<!-- 
2-4 sentences in plain language:
- What was audited (scope, size)
- Overall security posture
- Most important finding(s) if any severity ≥ 7 exist
- Whether the code is safe to deploy or not
-->

### Severity Distribution

| Score | Label | Count |
|-------|-------|-------|
| 10 | 🔴 CRITICAL | 0 |
| 9 | 🔴 CRITICAL | 0 |
| 8 | 🟠 HIGH | 0 |
| 7 | 🟠 HIGH | 0 |
| 6 | 🟡 MEDIUM | 0 |
| 5 | 🟡 MEDIUM | 0 |
| 4 | 🔵 LOW | 0 |
| 3 | 🔵 LOW | 0 |
| 2 | ⚪ INFO | 0 |
| 1 | ⚪ INFO | 0 |
| **Total Findings** | | **0** |

### Items Verified

| Metric | Count |
|--------|-------|
| Total checklist items | <!-- N --> |
| PASS | <!-- N --> |
| FAIL | <!-- N --> |
| PARTIAL | <!-- N --> |
| N/A | <!-- N --> |
| Completion | <!-- % --> |

---

## 2. Scope Coverage

> Which checklists and vector groups were in scope, and how many items were evaluated. Out-of-scope items render `[N/A — out of scope]` from the scope gate (Rule 0), not from reading each file.

| Checklist / vector group | In scope? | Items evaluated / total | Trigger / reason |
|---|---|---|---|
| 01–07 on-chain | Yes/No | N / N | `.rs` / `Anchor.toml` |
| 08–10 off-chain (TS/web) | Yes/No | N / N | `.ts` / `.tsx` |
| 14 python | Yes/No | N / N | `.py` |
| 15 general language | Yes/No | N / N | `.go`/`.java`/`.rb`/`.php` |
| 19 AI-agent | Yes/No | N / N | `.mcp.json` / agent SDK |
| 20 off-chain Rust | Yes/No | N / N | `.rs` outside `programs/` |
| 11–13, 16–18 universal | Yes | N / N | any repo |

### Scope Metrics

| Metric | Count |
|---|---:|
| In-scope checklist items | <!-- N --> |
| Items with a verdict | <!-- N --> |
| In-scope known-vectors | <!-- N --> |
| Completion (in-scope) | <!-- % --> |

---

## 3. Scope & Methodology

### Files Audited

| Domain | Language | Files | Lines of Code |
|---|---|---|---|
| Solana Program | Rust | <!-- count --> | <!-- LOC --> |
| Backend | TypeScript | <!-- count --> | <!-- LOC --> |
| Frontend | TSX | <!-- count --> | <!-- LOC --> |
| Scripts/Tools | Python | <!-- count --> | <!-- LOC --> |
| Shared/Config | Various | <!-- count --> | <!-- LOC --> |
| **Total** | | **<!-- count -->** | **<!-- LOC -->** |

### Checklists Applied

| # | Checklist | Items | Pass | Fail | Partial | N/A | Pass Rate |
|---|---|---|---|---|---|---|---|
| 01 | Account Validation | 93 | | | | | % |
| 02 | Access Control | 55 | | | | | % |
| 03 | Arithmetic Safety | 63 | | | | | % |
| 04 | CPI & PDA | 70 | | | | | % |
| 05 | State Machine | 74 | | | | | % |
| 06 | Economic & Logic | 100 | | | | | % |
| 07 | OpSec & Governance | 89 | | | | | % |
| 08 | TypeScript Safety | 64 | | | | | % |
| 09 | Backend Security | 133 | | | | | % |
| 10 | Frontend Security | 84 | | | | | % |
| 11 | Supply Chain | 65 | | | | | % |
| 12 | Secrets & OpSec | 59 | | | | | % |
| 13 | Deployment & Infra | 102 | | | | | % |
| 14 | Python Safety | 82 | | | | | % |
| 15 | General Language | 88 | | | | | % |
| 16 | Formal Verification & Testing | 74 | | | | | % |
| 17 | Logging, Monitoring & IR | 68 | | | | | % |
| 18 | Privacy, Compliance & Change Mgmt | 60 | | | | | % |
| 19 | AI Agent Security | 39 | | | | | % |
| 20 | Rust Off-Chain Services | 23 | | | | | % |
| | **Total** | **1485** | | | | | **%** |

> Note: Only applicable checklists are counted in totals. Non-applicable checklists are excluded entirely.

---

## 4. Findings

> Only items with severity ≥ 4 require a full finding block.  
> Items severity 1-3 are documented in the Item Results section (Section 4).

---

#### [F-XXX] Finding Title

| Field | Value |
|---|---|
| **Severity** | <!-- 1-10 --> — <!-- 🔴/🟠/🟡/🔵/⚪ CRITICAL/HIGH/MEDIUM/LOW/INFO --> |
| **Checklist Item** | <!-- XX-YYY --> |
| **Category** | <!-- e.g. Arithmetic, Access Control, Injection --> |
| **Language** | <!-- Rust / TypeScript / Python / Go / etc. --> |
| **File** | <!-- path/to/file:line --> |
| **Status** | Open |

**Description:**  
<!-- What is the vulnerability? Be specific to the code found. -->

**Impact:**  
<!-- What can an attacker do? What is the worst case? Quantify if possible. -->

**Proof of Concept:**  
```
<!-- Minimal code/steps to reproduce the issue -->
```

**Recommendation:**  
```
<!-- Specific code fix — not just "fix this" -->
```

---

### Findings by Severity (10 → 4)

#### Severity 10 — 🔴 CRITICAL
<!-- List F-XXX findings or "None" -->

#### Severity 9 — 🔴 CRITICAL
<!-- List F-XXX findings or "None" -->

#### Severity 8 — 🟠 HIGH
<!-- List F-XXX findings or "None" -->

#### Severity 7 — 🟠 HIGH
<!-- List F-XXX findings or "None" -->

#### Severity 6 — 🟡 MEDIUM
<!-- List F-XXX findings or "None" -->

#### Severity 5 — 🟡 MEDIUM
<!-- List F-XXX findings or "None" -->

#### Severity 4 — 🔵 LOW
<!-- List F-XXX findings or "None" -->

---

## 5. Detailed Item Results

> **Every single checklist item** is listed here with its verdict.  
> This is the proof that the auditor verified each item individually.  
> Items are in checklist order. No items are skipped.

### Checklist 01 — Account Validation

```
[PASS]      AV-001: {reason — cite file that proves it}
[PASS]      AV-002: {reason}
[FAIL-8]    AV-003: {reason}
              File: {path:line}
              Impact: {what can go wrong}
              Fix: {what to change}
[N/A]       AV-004: {why not applicable}
...through AV-093
```

### Checklist 02 — Access Control

```
[PASS]      AC-001: {reason}
...through AC-055
```

### Checklist 03 — Arithmetic Safety

```
[PASS]      AR-001: {reason}
...through AR-063
```

### Checklist 04 — CPI & PDA

```
[PASS]      CPI-001: {reason}
...through RE-007
```

### Checklist 05 — State Machine

```
[PASS]      SM-001: {reason}
...through SM-074
```

### Checklist 06 — Economic & Logic

```
[PASS]      ECON-001: {reason}
...through ECON-100
```

### Checklist 07 — OpSec & Governance

```
[PASS]      OPS-001: {reason}
...through OPS-089
```

### Checklist 08 — TypeScript Safety

```
[PASS]      TS-001: {reason}
...through TS-064
```

### Checklist 09 — Backend Security

```
[PASS]      BE-001: {reason}
...through BE-133
```

### Checklist 10 — Frontend Security

```
[PASS]      FE-001: {reason}
...through FE-084
```

### Checklist 11 — Supply Chain

```
[PASS]      SC-001: {reason}
...through SC-065
```

### Checklist 12 — Secrets & OpSec

```
[PASS]      SEC-001: {reason}
...through SEC-059
```

### Checklist 13 — Deployment & Infra

```
[PASS]      DEP-001: {reason}
...through DEP-102
```

### Checklist 14 — Python Safety (if applicable)

```
[N/A]       PY-001: No Python code in repository
...or full item-by-item if Python is present
```

### Checklist 15 — General Language Safety (if applicable)

```
[N/A]       GL-001: All languages have dedicated checklists
...or full item-by-item for languages without dedicated checklists through GL-088
```

### Checklist 16 — Formal Verification & Testing

```
[PASS]      FV-001: {reason}
...through FV-074
```

### Checklist 17 — Logging, Monitoring & Incident Response

```
[PASS]      LM-001: {reason}
...through LM-068
```

### Checklist 18 — Privacy, Compliance & Change Management

```
[PASS]      PC-001: {reason}
...through PC-060
```

### Checklist 19 — AI Agent Security

```
[PASS]      AI-001: {reason}
...through AI-039
```

### Checklist 20 — Rust Off-Chain Services

```
[PASS]      RS-001: {reason}
...through RS-023
```

### Known Vectors Results (KV-001..KV-145)

```
[PASS]      KV-001: {reason}
[FAIL-9]    KV-013: {reason}
              File: {path:line}
              Impact: {what can go wrong}
              Fix: {what to change}
...through KV-145
```

---

### Audit Metrics

| Metric | Value |
|--------|-------|
| Total items evaluated | <!-- N --> |
| PASS | <!-- N --> (<!-- % -->) |
| FAIL | <!-- N --> (<!-- % -->) |
| PARTIAL | <!-- N --> (<!-- % -->) |
| N/A | <!-- N --> (<!-- % -->) |
| **Pass rate** (excl. N/A) | **<!-- % -->** |
| Highest severity found | <!-- 1-10 --> |
| **Repository Risk Score** | **<!-- 1-10 -->** |

### Known Vector Metrics

| Metric | Value |
|--------|-------|
| Total known vectors | 145 |
| PASS | <!-- N --> |
| FAIL | <!-- N --> |
| PARTIAL | <!-- N --> |
| N/A | <!-- N --> |
| Completion | <!-- % --> |

---

## 6. Instruction Matrix

> For on-chain program audits. One row per instruction.

| Instruction | File | Signers | CPI Calls | PDA Seeds | Checked Math | State Changes | Findings |
|---|---|---|---|---|---|---|---|
| <!-- name --> | <!-- file --> | <!-- who signs --> | <!-- target programs --> | <!-- seeds used --> | <!-- all checked? --> | <!-- what changes --> | <!-- F-XXX --> |

---

## 7. State Model Verification

### Account Types

| Account | Discriminator | Space | Owner | Close Target |
|---|---|---|---|---|
| <!-- name --> | <!-- verified? --> | <!-- bytes --> | <!-- program? --> | <!-- constrained? --> |

### State Machine Transitions

```
<!-- State diagram or transition table for key lifecycles (fund, withdrawal, etc.) -->
```

### Invariants Verified

| Property | Description | Status |
|---|---|---|
| <!-- INV-01 --> | <!-- description --> | ✅ PASS / ❌ FAIL |

---

## 8. Code Maturity Scorecard

> Engineering-quality gate (Phase 4.5), orthogonal to the risk score. 0 absent · 1 ad-hoc · 2 partial · 3 good · 4 strong (weakest-link).

| # | Category | Score (0-4) | Evidence (file:line / artifact) | Gap to next level |
|---|----------|:-----------:|---------------------------------|-------------------|
| 1 | Access Controls | | | |
| 2 | Arithmetic | | | |
| 3 | Account & Type Safety | | | |
| 4 | Input Validation | | | |
| 5 | Testing | | | |
| 6 | Fuzzing & Property Tests | | | |
| 7 | Error Handling & DoS Resilience | | | |
| 8 | Upgradeability & Governance | | | |
| 9 | Monitoring & Incident Response | | | |
| **Weighted Maturity** | | **X.X / 4.0** | | |

Categories scoring ≤ 1 are prioritized in the Remediation Roadmap regardless of individual finding severity.

---

## 9. Remediation Roadmap

### Immediate — Severity 9-10 (Block Deploy)

| Finding | Severity | Fix | Effort | Owner |
|---|---|---|---|---|
| F-XXX | 10 | <!-- description --> | <!-- hours/days --> | <!-- who --> |

### Before Release — Severity 7-8

| Finding | Severity | Fix | Effort | Owner |
|---|---|---|---|---|
| F-XXX | 8 | <!-- description --> | <!-- hours/days --> | <!-- who --> |

### Within 2 Weeks — Severity 5-6

| Finding | Severity | Fix | Effort | Owner |
|---|---|---|---|---|
| F-XXX | 6 | <!-- description --> | <!-- hours/days --> | <!-- who --> |

### Next Sprint — Severity 3-4

| Finding | Severity | Fix | Effort | Owner |
|---|---|---|---|---|
| F-XXX | 4 | <!-- description --> | <!-- hours/days --> | <!-- who --> |

### Backlog — Severity 1-2

| Finding | Severity | Fix | Effort | Owner |
|---|---|---|---|---|
| F-XXX | 2 | <!-- description --> | <!-- hours/days --> | <!-- who --> |

---

## 10. Re-Audit Checklist

- [ ] All Critical findings fixed and verified
- [ ] All High findings fixed and verified
- [ ] Medium findings addressed or accepted with documented risk
- [ ] Regression tests added for each fix
- [ ] Each finding's PoC re-run against the head build is recorded in `RE-AUDIT.md` (`reverts | still succeeds | inconclusive | not run`), and every FIXED without an executed revert is flagged
- [ ] Program re-deployed and verified on-chain
- [ ] Binary hash matches source code

---

## 11. Appendices

### A. Tool Versions

```
solana-cli: 
anchor-cli: 
node: 
npm: 
rustc: 
cargo: 
```

### B. Environment

```
OS: 
Cluster tested: devnet / mainnet-beta
RPC Provider: 
Execution mode: isolated (<how>) / native   (OUTPUT-RULES Rule 11a)
Outside services: <each disclosures.tsv row, then each contact no row holds: tool → service → data sent; each live probe (Q47) → host or bucket → request. A tool adds its row before its first request to that service, so a row says what the tool was set to send, not that it went out. Write that it was sent only where the tool's own output names that service's address as one it reached, and otherwise that it may have been sent. Write that nothing was sent only where a `>> outside services:` line of `deps.sh` says so.> / none   (Rule 11b)
```

### C. Disclaimer

This audit report is provided as-is. It represents a point-in-time review of the codebase at the specified commit. No guarantee is made that all vulnerabilities have been found. The audit does not constitute financial or legal advice.
