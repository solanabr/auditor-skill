# Output & Rigor

How auditor-skill scores a finding, checks it before it counts, and shapes the report it lands in, for anyone reading a report or deciding how far to trust one. [`OUTPUT-RULES.md`](../OUTPUT-RULES.md) is the specification every audit follows; this page summarizes it. Back to the [docs index](README.md).

Contents: [Severity](#severity-a-1-10-scale) · [The Rule 5b validation gate](#the-rule-5b-validation-gate) · [Every item gets a verdict](#every-item-gets-a-verdict) · [Scope-gated loading](#scope-gated-loading) · [Report templates](#report-templates) · [No "safe to deploy"](#the-no-safe-to-deploy-convention) · [Operating safety](#operating-safety-rule-11) · [Report file naming](#report-file-naming)

## Severity: a 1-10 scale

Findings use a numeric severity 1-10, not the C/H/M/L/I letters.

| Score | Label | Meaning |
|-------|-------|---------|
| 10 | CRITICAL | permissionless drain, total fund loss, instant exploit |
| 9 | CRITICAL | fund loss with minimal preconditions; privilege to admin |
| 8 | HIGH | fund loss with specific preconditions; partial drain |
| 7 | HIGH | significant economic damage; privilege escalation; data breach |
| 6 | MEDIUM | state corruption, griefing, DoS, limited economic manipulation |
| 5 | MEDIUM | logic bugs, inconsistent state, moderate info leak |
| 4 | LOW | minor info leak; security-relevant code-quality issue |
| 3 | LOW | missing best practice with theoretical risk |
| 2 | INFO | hardening suggestion |
| 1 | INFO | cosmetic, no security impact |

There is no separate "Suggestion" tier — hardening ideas live at severity 1-2.

### Impact × Likelihood — and principled downgrades

The base number is the impact. A high-impact mechanism with a low-likelihood trigger lands lower, and the finding must state which axis drove it (e.g. "impact 8, but the exploit needs a compromised admin → reported at 6"). Downgrades are never on vibes — you cite a named lever with a worked justification:

- **Self-sacrifice / no incentive** — the attacker burns their own funds, or a cheaper path reaches the same outcome.
- **Economic infeasibility (with numbers)** — show the bound: "the token would need to be worth ~1000× to profit; max gain ≤ 1 lamport at normal state."
- **Recoverable / self-healing** — the harmful state reverses at bounded cost (next epoch clears it).
- **Bounded blast radius** — worst case is a small contained loss, not a drain.
- **Defense-in-depth exceeds norms** — a redundant guard makes the gap non-exploitable in practice.
- **Privilege required** — a role-gated path caps severity; a permissionless variant would score higher.

### Notes & Nitpicks (below severity 1)

Not every observation is a finding. Issues with no security impact — style, naming, redundant code, micro-optimizations, doc gaps — are not scored 1-10. They go in a separate Notes & Nitpicks list: a bulleted `file:line — observation` list, no severity, no remediation-tracking obligation. This keeps the findings table reserved for genuine security issues and prevents nit-inflation from diluting the severity signal. A note graduates to a severity-1 Informational finding only if it carries a concrete (if minor) security implication. `/auditor:triage` performs this split.

### Repository Risk Score (internal only)

After all items are checked, the internal report computes a Repository Risk Score = the max finding severity, banded (any ≥9 → 10 CRITICAL do-not-deploy; ≥7 → HIGH; ≥5 → MEDIUM; ≥3 → LOW; ≤2 → MINIMAL). This is the team's deploy-gate — it stays in the internal template and is never presented to a client as a "safe to deploy" verdict (see [report templates](#report-templates)).

## The Rule 5b validation gate

Over-reporting is the primary failure mode of an AI auditor, so any `[FAIL-N]` with N≥6 is provisional until it carries filled gate blocks. This is what separates a confirmed finding from a guess.

- **N≥6** requires a Reachability block + a Math / State-Bounds block.
- **N≥7** additionally requires an Attacker-Model block.

If the blocks can't be completed with cited evidence (`file:line`), the finding is downgraded — never left as a bare `[FAIL-N]`:

- **`[PARTIAL]`** — a real defense-in-depth gap, but the exploit path is unproven.
- **`[UNCONFIRMED]`** — the gate failed on reachability or bounds (unreachable / unbounded as written). Reported for manual follow-up; not counted as a confirmed FAIL in the metrics.
- **`[UNDETERMINED]`** — distinct: the path is reachable but its full impact couldn't be quantified in scope. Carried at its likely severity band with "extent not determined within this assessment" — a real, flagged finding, not a suppressed one. Reachable-but-unquantified ≠ unreachable.

What the blocks contain:

```
Reachability:  entry point @ file:line · signer/authority required · preconditions (each cited)
               · guard analysis (constraints that could block it, and why they don't) · verdict
Math/Bounds:   vulnerable expression @ file:line · input domain · boundary that breaks
               · worked case (concrete numbers or the state sequence) · quantified net effect
Attacker-Model: capability · capital/setup cost · profit/damage · atomicity · net (profitable/griefing/privilege)
```

A rejected finding looks like: *"input ≥ 16 and header = 8 ⟹ input − header ≥ 8, so the subtraction cannot underflow. Downgraded `[FAIL-7]` → `[UNCONFIRMED]`."*

**Accepted PoC forms.** A runnable exploit is ideal but not the only proof — for access-control/logic findings a structured attacker-narrative (actor → capability → numbered steps → guard bypassed → quantified outcome) is a full PoC. And when the missing check is provable at `file:line` but the full exploit math can't be confirmed in the window, you may still report at severity provided the finding carries explicit uncertainty phrasing — do not mechanically bury a real syntactic gap as `[UNCONFIRMED]`. Executable evidence is tagged with a `[PoC-*]` tier orthogonal to severity ([poc-and-patches.md](poc-and-patches.md)); a PoC run that ends in `run.sh` exit 3 is `[PoC-ATTEMPTED]` with its blocker line and "PoC re-run needed", never a verdict.

## Every item gets a verdict

The proof the auditor actually checked everything: every in-scope checklist item and every phase-triggered known-vector appears in the report with an explicit verdict, in checklist order (never grouped by verdict).

| Verdict | Rule |
|---------|------|
| `[PASS]` | cite the file/code that proves it secure. One line. |
| `[FAIL-N]` | severity 1-10, `file:line`, impact, fix. ≥3 lines; N≥6 carries the Rule 5b gate. |
| `[PARTIAL]` | what's missing, `file:line`, recommended improvement. |
| `[N/A]` | *why* it doesn't apply. Never bare N/A. |

Honesty tags (Rule 10): `[PASS*]` / `[FAIL-N*]` with a confidence note for less-than-certain calls; `[INCOMPLETE — context lost]`, `[PARTIAL — file truncated]`, `[UNKNOWN — unfamiliar pattern]` where applicable. Never mark `[PASS]` without reading the code; never mark `[N/A]` just because context ran out.

**The depth exception (Rule 4).** A Quick or CI run takes a declared subset, the selection of `references/depth-scope.md`, and gives a verdict to every item and vector inside it. The rest is listed, not judged one by one:

- a selected section's items that the code does not reach share one line, `[N/A — no site in scope] <first id>..<last id>`;
- an item that needs a call the depth does not make, such as resolving an action's commit to a tag, gets `[N/A at this depth — needs <call>]`;
- the sections and vector rows the selection leaves out get one line per checklist and per index section in Coverage & Limitations: "outside <depth>'s scope; /auditor:audit gives their verdicts".

## Scope-gated loading

auditor-skill does not read its whole corpus up front. It discovers (enumerate extensions/markers — cheap, always), declares scope (detected languages + `--scope` → the in-scope checklist set), and loads on demand (a checklist when its phase begins; a known-vector only when its phase + language/domain trigger reaches it). Out-of-scope checklists and vectors are never read — a Rust-only repo never loads the Python checklist or the TS/web vectors.

A Quick or CI run declares a smaller scope instead: the selection of `references/depth-scope.md`, which it writes to `audit_<n>/scope.md` before it reads a checklist section or a vector file ([What Quick reads](audit-flows.md#what-quick-reads)).

Completeness is measured output-side: the audit is COMPLETE iff every in-scope item + phase-triggered vector has a verdict. Out-of-scope items render `[N/A — out of scope: <reason>]` from the gate (not from reading the file). Every full report includes a Scope Coverage table: per checklist and vector group, `IN-SCOPE` (items evaluated / total) or `OUT-OF-SCOPE (reason)`. Details on scopes: [getting-started.md](getting-started.md#scopes-at-a-glance).

## Report templates

<a id="two-report-templates"></a>Standard and Full write two different documents, for two audiences — do not conflate them.

| | Internal (`templates/report-template.md`) | Client-facing (`templates/audit-report.md`) |
|--|-------------------------------------------|----------------------------------------------|
| Used by | `/auditor:audit`, `/auditor:audit-report` | `/auditor:audit-cycle`, `/auditor:audit-assist` |
| Risk score | **keeps** the numeric Repository Risk Score (the team's deploy-gate) | **no** risk score presented as a deploy verdict |
| Shape | Executive Summary → Scope Coverage → Scope & Methodology → Findings → Detailed Item Results → Known Vector Results → Instruction Matrix → State Model → Code Maturity Scorecard → Remediation Roadmap → Appendices | Executive Summary → Scope & Engagement (envelope, commits, in/out of scope) → Methodology → System Overview (§4.4 Trust Model, §4.6 Assumptions & Simplifications, §4.7 Systemic Risks) → Severity Classification → Findings → Code Maturity Assessment → Appendices (incl. Disclaimer) |

The client report follows firm convention: a maturity narrative (9-category, 0-4 weakest-link scorecard from Phase 4.5), trust-model caveats, a mandatory Assumptions & Simplifications section (what the review took as given — trusted admins, honest oracles, upgrade-authority custody, out-of-scope programs — so "no finding here" reads against a stated assumption, not a blanket clearance), an engagement envelope (named agents/effort, pinned commit range), an explicit out-of-scope list, and a LOC-vs-budget note.

The other reports have templates of their own:

- **Quick** (`templates/pr-report.md`): `PR-REPORT.md`, `QUICK-SCAN.md` and `DEEP-REVIEW-<unit>.md`, each with a summary block first, the verdict at the `--fail-on` threshold among it ([The Quick reports](audit-flows.md#the-quick-reports)). With `--ci`, the same verdict and findings also go to `audit_<n>/findings.json` (`templates/ci/findings.schema.json`).
- **The fix review** (`templates/re-audit.md`): `RE-AUDIT.md`, a finding-diff that gives each prior finding its status, remediation commit, PoC re-run and verification verb, then the new findings, the sibling sweep and an updated deploy verdict.
- **The incident track** (`templates/incident-report.md`, `templates/response-plan.md`, `templates/hunt-ledger.md`): `INCIDENT_REPORT.md`, one proposed `RESPONSE-INC-<n>.<k>.md` per lead, and the hypothesis ledger `LEDGER.md` ([detection-response.md](detection-response.md)).

## The no-"safe to deploy" convention

Like a real firm, the client-facing report issues no "safe to deploy" guarantee — the deployment decision is the client's. The internal template retains the numeric risk score for the team's own gating, but that number is never surfaced to a client as a green light. This is a first pass, not a substitute for a human audit firm: pair it with human business-logic, economic-model, and legal-compliance review before mainnet ([SKILL.md → When NOT to Use](../SKILL.md#when-not-to-use)).

## Operating safety (Rule 11)

[`OUTPUT-RULES.md` Rule 11](../OUTPUT-RULES.md#rule-11-operating-safety) sets how an audit runs code, reads git and contacts services. Its six parts, in short:

- **Execution mode ([11a](../OUTPUT-RULES.md#11a--execution-mode)).** Target-controlled code (builds, tests, installs, every PoC build) runs through the bundled runners, from a scratch copy outside the tree, in the mode set at intake (`Q46`): native by default, isolated, untrusted source (isolated with strict mode on) or none. The runners take the stricter of the run directory's `exec-mode`, `AUDITOR_EXEC_MODE` and strict mode. Mutation runs, Trail of Bits harnesses that build target code, and the Trident, cargo-fuzz or Surfpool runners `poc-engineer` writes run outside them, in the same mode, and ask before they run. In practice: [Strict mode and isolated runs](permissions-and-isolation.md#strict-mode-and-isolated-runs), [`target.sh`](scripts-runners.md#targetsh) and [how `run.sh` builds a PoC](poc-and-patches.md#how-runsh-builds-and-runs-a-poc).
- **Outside services ([11b](../OUTPUT-RULES.md#11b--outside-service-disclosure)).** No consent gate: the report lists each tool, the service it was set to contact and what it was set to send: every row of the run directories' `disclosures.tsv`, then each contact no row holds, such as the builds' own downloads, MCP servers and WebFetch. Live probes of the project's own hosts and buckets (DEP-072, DEP-073) run only when intake's `Q47` allows them.
- **Untrusted git checkouts ([11c](../OUTPUT-RULES.md#11c--untrusted-git-checkouts)).** In a `.git/` the auditor did not clone, git runs only through `git-ro.sh`, read-only and with every config key known to run a program switched off, or on the bare copy `git-ro.sh copy` makes ([`git-ro.sh`](scripts-core.md#git-rosh)).
- **Output hygiene ([11d](../OUTPUT-RULES.md#11d--output-hygiene)).** Each output directory's first file is a `.gitignore` of `*`; an in-tree `.audit-memory/` store is used only when the auditor made it and git tracks none of it; and CI on a public repository publishes pass or fail only ([Public repositories](ci.md#public-repositories)).
- **Bundled paths ([11e](../OUTPUT-RULES.md#11e--bundled-paths)).** Scripts, the Rust tools, templates, the Trail of Bits plugins and corpus files come from the installation root, never the working directory. Corpus Markdown that command or agent text names by a relative path (`references/`, `templates/*.md`, `OUTPUT-RULES.md`, …) is read from that root as well; if a file is missing there, the auditor says so instead of opening a same-named file in the working directory.
- **Default and strict mode ([11f](../OUTPUT-RULES.md#11f--default-and-strict-mode)).** By default a check that finds something in the repository prints a `note:` line and goes on, and the report lists each note; a few shapes, such as a named pipe in a `.git`, are refused in both modes. Strict mode, for a source you do not trust, refuses what those notes name and makes the execution mode isolated at least ([Default and strict mode](permissions-and-isolation.md#default-and-strict-mode)).

## Report file naming

| Output | File |
|--------|------|
| Audit report (Standard: internal; Full: client) | `audit_<n>/REPORT.md` |
| PR / diff report | `audit_<n>/PR-REPORT.md` |
| Quick scan report | `audit_<n>/QUICK-SCAN.md` |
| Deep review report | `audit_<n>/DEEP-REVIEW-<unit>.md` (the function or instruction name, else the file's name; `-2`, `-3` when taken) |
| CI findings (`--ci`) | `audit_<n>/findings.json` (`templates/ci/findings.schema.json`) |
| Re-audit finding-diff | `audit_<n+1>/RE-AUDIT.md` |
| Intake / threat model | `audit_<n>/intake.md` · `audit_<n>/threat-model.md` |
| Threat-model bootstrap evidence | `audit_<n>/bootstrap/` (`history.md` · `inputs.tsv` · `inputs/` · `diffs/`) |
| Remediation roadmap | `audit_<n>/roadmap.md` |
| Per-instruction worksheets | `audit_<n>/worksheets/{instruction}.md` |
| A reviewer agent's own verdicts, when it keeps them | `audit_<n>/findings/<agent>.md` |
| Incident (hunt/respond) | `incident_<n>/INCIDENTS.json` · `INCIDENT_REPORT.md` · `RESPONSE-INC-<n>.<k>.md` · `LEDGER.md` |
| Incident PoC / patch | `incident_<n>/poc/INC-<n>.<k>/` · `incident_<n>/patches/INC-<n>.<k>.patch` |

For `audit_<n>/` and `incident_<n>/` alike, `"<auditor-skill root>/scripts/rundir.sh" new` makes the directory: `<n>` is the next number whose name the repository tracks nothing under, the directory is created with `mkdir` (not `-p`), stopping if it already exists, and its first file is a `.gitignore` containing `*`. An existing run directory is reused only when git does not track it and it holds no symbolic link that leads out of it or to nothing (in strict mode, none at all), after the human confirms which one; nothing is ever written into a tracked run directory ([Rule 11d](../OUTPUT-RULES.md#11d--output-hygiene)).

Every report carries a Generated line, which `rundir.sh stamp` prints right before the report is written ([scripts-core.md](scripts-core.md#rundirsh)): the version and the UTC time, then the review statement, `AUDITOR_REVIEW_STATEMENT` or, when that is empty, "No person reviewed this report before it was written." No report claims more review by a person than that statement says ([Rule 9](../OUTPUT-RULES.md#rule-9-file-naming)).
