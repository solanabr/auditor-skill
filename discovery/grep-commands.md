# Grep & Terminal Commands Reference

> Consolidated command library for the auditor-skill.  
> Every command uses tools available inside the VS Code agent (grep_search, run_in_terminal).  
> Commands are grouped by **what they detect**.
>
> The `programs/`, `apps/backend/` and `apps/web/` paths below are the defaults of [file-map.md](file-map.md). When the target's code lives elsewhere, use the paths of the Layout table in `audit_<n>/intake.md` §1 (or those discovery found) in their place: a pattern whose directory does not exist finds nothing, which is not a PASS.

---

## Quick Reference — Command Categories

| Category | Detects |
|---|---|
| [Type Safety](#type-safety) | `any`, `@ts-ignore`, wrong imports |
| [Account Safety](#account-safety-rust) | `AccountInfo`, missing CHECK, init_if_needed |
| [Arithmetic Safety](#arithmetic-safety-rust) | Bare operators, truncation, missing checked_* |
| [CPI & PDA](#cpi--pda-rust) | CPI targets, invoke vs invoke_signed, seeds |
| [Access Control](#access-control-rust) | Signer mapping, has_one, key checks |
| [State Machine](#state-machine-rust) | Status transitions, events, account closures |
| [Secrets & Keys](#secrets--keys) | Hardcoded keys, env leaks, committed secrets |
| [Backend Security](#backend-security) | Auth gaps, CORS, MongoDB injection, rate limiting |
| [Frontend Security](#frontend-security) | XSS, exposed secrets, unsafe DOM |
| [Supply Chain](#supply-chain) | Compromised packages, audit, publish dates |
| [GitHub Actions](#github-actions-ci-trigger-trust) | Comment-trigger gating, expression / env-file injection, `pull_request_target` / `workflow_run` checkouts, artifacts, AI agents in CI |
| [Infrastructure](#infrastructure) | Build, deploy, upgrade authority |
| [Formal Verification & Testing](#formal-verification--testing-checklist-16) | Fuzz testing, coverage, static analysis, invariants |
| [Logging & Monitoring](#logging-monitoring--incident-response-checklist-17) | Events, logging, monitoring, emergency, DR |
| [Privacy & Compliance](#privacy-compliance--change-management-checklist-18) | PII, GDPR, AI/ML, change management |

---

## Type Safety

### Ban `any` (entire TS codebase)
```
grep_search: ": any"          includePattern: "**/*.ts"
grep_search: "as any"         includePattern: "**/*.ts"
grep_search: ": any"          includePattern: "**/*.tsx"
grep_search: "as any"         includePattern: "**/*.tsx"
```

### Ban wrong package
```
grep_search: "@coral-xyz/anchor"   includePattern: "**/*.ts"
```

### Find ts-ignore / ts-nocheck
```
grep_search: "@ts-ignore|@ts-nocheck"   isRegexp: true   includePattern: "**/*.ts"
```

### Find eval / Function constructor
```
grep_search: "eval(|new Function("   isRegexp: true   includePattern: "**/*.ts"
```

### Find require() (should be import)
```
grep_search: "require("   includePattern: "**/*.ts"
```

---

## Account Safety (Rust)

### Deprecated AccountInfo
```
grep_search: "AccountInfo<"   includePattern: "programs/**/*.rs"
```

### CHECK comments (must exist for every UncheckedAccount)
```
grep_search: "UncheckedAccount"   includePattern: "programs/**/*.rs"
grep_search: "/// CHECK:"         includePattern: "programs/**/*.rs"
```
> Cross-reference: every UncheckedAccount MUST have a CHECK comment on the preceding line.

### Reinitialization risk
```
grep_search: "init_if_needed"   includePattern: "programs/**/*.rs"
```

### remaining_accounts usage
```
grep_search: "remaining_accounts"   includePattern: "programs/**/*.rs"
```

### Account close targets
```
grep_search: "close ="   includePattern: "programs/**/*.rs"
```

### init with space calculation
```
grep_search: "#[account(init"   includePattern: "programs/**/*.rs"
```

---

## Arithmetic Safety (Rust)

### Bare operators on financial values
```bash
# Terminal: Find bare +, -, *, / in instruction files (manual review needed)
grep -n '[^_]+ [0-9]\|[0-9] +[^_]' programs/*/src/instructions/*.rs
grep -n '\* [0-9]\|[0-9] \*' programs/*/src/instructions/*.rs
grep -n '/ [0-9]\|[0-9] /' programs/*/src/instructions/*.rs
grep -n '- [0-9]\|[0-9] -' programs/*/src/instructions/*.rs
```

### Verify checked_* usage
```
grep_search: "checked_add|checked_sub|checked_mul|checked_div"   isRegexp: true   includePattern: "programs/**/*.rs"
```

### Dangerous saturating on financial paths
```
grep_search: "saturating_"   includePattern: "programs/**/*.rs"
```

### Truncation casts
```
grep_search: "as u64|as u32|as u16|as u8"   isRegexp: true   includePattern: "programs/**/*.rs"
```

### MathOverflow error usage
```
grep_search: "MathOverflow"   includePattern: "programs/**/*.rs"
```

### Division before multiplication
```bash
# Terminal: Find potential div-before-mul patterns (manual review)
grep -n '\.checked_div.*\.checked_mul\|/ .*\*' programs/*/src/instructions/*.rs
```

---

## CPI & PDA (Rust)

### All CPI calls
```
grep_search: "CpiContext::new"   includePattern: "programs/**/*.rs"
```

### invoke vs invoke_signed
```
grep_search: "invoke("           includePattern: "programs/**/*.rs"
grep_search: "invoke_signed("    includePattern: "programs/**/*.rs"
```
> Any `invoke(` from a PDA authority is a bug — should be `invoke_signed`.

### Token operations
```
grep_search: "token::transfer|token::mint_to|token::burn|token::close_account"   isRegexp: true   includePattern: "programs/**/*.rs"
```

### PDA seeds
```
grep_search: "seeds ="   includePattern: "programs/**/*.rs"
```

### Bump storage
```
grep_search: "bump ="   includePattern: "programs/**/*.rs"
grep_search: "bump"     includePattern: "programs/*/src/state/*.rs"
```

---

## Access Control (Rust)

### Signer mapping
```
grep_search: "Signer<'info>"   includePattern: "programs/**/*.rs"
```

### has_one constraints
```
grep_search: "has_one ="   includePattern: "programs/**/*.rs"
```

### Runtime key checks
```
grep_search: "require_keys_eq!"   includePattern: "programs/**/*.rs"
```

### Hardcoded pubkeys (backdoor risk)
```
grep_search: "Pubkey::new_from_array"   includePattern: "programs/**/*.rs"
```

---

## State Machine (Rust)

### Status enums and transitions
```
# Adapt the enum names below to match your program's actual status types
grep_search: "Status::"             includePattern: "programs/**/*.rs"
grep_search: "status ="             includePattern: "programs/**/*.rs"
```

### Events
```
grep_search: "#[event]"   includePattern: "programs/**/*.rs"
grep_search: "emit!"      includePattern: "programs/**/*.rs"
```

### Account closure
```
grep_search: "close ="   includePattern: "programs/**/*.rs"
```

---

## Secrets & Keys

### Hardcoded secrets in code
```
grep_search: "private_key|secret_key|mnemonic|seed_phrase"   isRegexp: true   includePattern: "**/*.ts"
grep_search: "-----BEGIN"   includePattern: "**/*"
```

### API keys in code
```
grep_search: "api_key|apiKey|api-key"   isRegexp: true   includePattern: "**/*.ts"
```

### Env var usage
```
grep_search: "process.env"   includePattern: "**/*.ts"
```

### NEXT_PUBLIC_ exposure
```
grep_search: "NEXT_PUBLIC_"   includePattern: "apps/web/**/*.ts"
grep_search: "NEXT_PUBLIC_"   includePattern: "apps/web/**/*.tsx"
```

### Committed env/key files
```bash
# Terminal (read-only git, OUTPUT-RULES Rule 11c):
"<auditor-skill root>/scripts/git-ro.sh" ls-files | grep -iE "\.env|keypair|delegate\.json|\.pem|\.key"
find . -name "*.env*" -not -path "./node_modules/*" -not -path "./.git/*"
find . -name "*keypair*" -not -path "./node_modules/*" -not -path "./.git/*"
```

### Git history secrets
```bash
# Terminal (read-only git, OUTPUT-RULES Rule 11c, which runs no textconv driver of the repository). -S also
# matches files a committed .gitattributes marks -diff or binary; -G and patch output (-p) skip their content
# unless --text is given:
"<auditor-skill root>/scripts/git-ro.sh" log --all -S "private" --oneline | head -20
"<auditor-skill root>/scripts/git-ro.sh" log --all -S "secret" --oneline | head -20
"<auditor-skill root>/scripts/git-ro.sh" log --all -S "BEGIN RSA" --oneline | head -20
```

---

## Backend Security

### Mutation endpoints without auth
```
grep_search: "router.post|router.put|router.delete|router.patch"   isRegexp: true   includePattern: "apps/backend/src/routes/*.ts"
```
> Cross-reference each with auth middleware.

### Input validation (must have zod)
```
grep_search: "req.body"   includePattern: "apps/backend/src/routes/*.ts"
grep_search: "z.object"   includePattern: "apps/backend/src/routes/*.ts"
```

### MongoDB injection risk
```
grep_search: ".find(|.findOne(|.updateOne(|.deleteOne("   isRegexp: true   includePattern: "apps/backend/**/*.ts"
```

### CORS configuration
```
grep_search: "origin:"   includePattern: "apps/backend/src/index.ts"
grep_search: "cors("     includePattern: "apps/backend/src/index.ts"
```

### Rate limiting
```
grep_search: "rateLimit|rateLimiter|limiter"   isRegexp: true   includePattern: "apps/backend/**/*.ts"
```

### Security headers
```
grep_search: "helmet"   includePattern: "apps/backend/**/*.ts"
```

### Hosted auth & API-key gating (BE-104..BE-117)
```
grep_search: "clerkMiddleware|createRouteMatcher|isPublicRoute|authorizedParties|tokenType"   isRegexp: true   includePattern: "apps/**/*.ts"
grep_search: "x-api-key|key_hash|keyPrefix|key_prefix|scopes"   isRegexp: true   includePattern: "apps/**/*.ts"
```
> Every non-public route must resolve to a credential-type check AND a scope check; list the public-route allowlist verbatim in the report.

### Next.js proxy / server actions (FE-077..FE-082)
```
grep_search: "use server"   includePattern: "apps/**/*.{ts,tsx}"
grep_search: "matcher:"   includePattern: "apps/**/{middleware,proxy}.ts"
grep_search: "remotePatterns|hostname: '\*\*'"   isRegexp: true   includePattern: "**/next.config.*"
```

### External data providers (BE-118..BE-123)
```
grep_search: "coingecko|birdeye|webacy|helius|jup\.ag"   isRegexp: true   includePattern: "apps/**/*.ts"
grep_search: "safeParse|\.parse\(|Schema\.decode"   isRegexp: true   includePattern: "apps/**/lib/**/*.ts"
```
> Pair each provider client with its schema; a client with no schema hit is a BE-118 finding.

### Token registry & risk-signal consumers (KV-132 / KV-133)
```
grep_search: "getTokenBySymbol|bySymbol|tokenlist|token_list|assetId|canonical|primaryVariant|coingeckoId|tokens\.xyz"   isRegexp: true   includePattern: "**/*.{ts,tsx,rs,py}"
grep_search: "riskScore|risk_score|trustTier|liquidityTier|isVerified|rugcheck|webacy|goplus"   isRegexp: true   includePattern: "**/*.{ts,tsx,rs,py}"
```
> Any hit that reaches a swap / send / collateral / listing decision loads `references/methodologies/token-registry-risk.md`.

### Transaction v1 readiness (KV-135 / KV-136, TS-061..064, BE-127..131, RS-018..021)
```
grep_search: "getTransaction|getBlock|blockSubscribe|get_transaction_with_config|get_block_with_config"   isRegexp: true   includePattern: "**/*.{ts,rs,py,go}"
grep_search: "maxSupportedTransactionVersion|max_supported_transaction_version"   isRegexp: true   includePattern: "**/*.{ts,rs,py,go}"
grep_search: "ComputeBudget|SetComputeUnitPrice|computeUnitPrice|micro.?lamports"   isRegexp: true   includePattern: "**/*.{ts,rs,py,go}"
grep_search: "feePayer|fee_payer|sponsor|paymaster|gasless|partialSign"   isRegexp: true   includePattern: "apps/**/*.{ts,rs,py}"
grep_search: "load_instruction_at|get_instruction_relative"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Every read site must carry the opt-in; every ComputeBudget scan must have a v1 `transactionConfig` branch; every fee-payer service must detect version on the raw bytes (`0x81`) before its cap; every program introspection must not gate on ComputeBudget instructions.

### Terraform / IaC hygiene (DEP-080..DEP-086)
```
# Terminal (read-only git, OUTPUT-RULES Rule 11c):
"<auditor-skill root>/scripts/git-ro.sh" ls-files | grep -E "\.tfstate|tfplan|\.terraform/"
grep -rn -E "allUsers|allAuthenticatedUsers|0\.0\.0\.0/0|roles/(editor|owner)|ingress.*all" terraform/
```

---

## Frontend Security

### XSS vectors
```
grep_search: "dangerouslySetInnerHTML"   includePattern: "apps/web/**/*.tsx"
grep_search: "document.write"            includePattern: "apps/web/**/*.ts"
```

### Console logging in production
```
grep_search: "console.log|console.warn|console.error"   isRegexp: true   includePattern: "apps/web/src/**/*.ts"
```

### Sensitive data in localStorage
```
grep_search: "localStorage|sessionStorage"   isRegexp: true   includePattern: "apps/web/**/*.ts"
```

### Missing rel=noopener
```
grep_search: "target=\"_blank\""   includePattern: "apps/web/**/*.tsx"
```

---

## Supply Chain

> Every package-manager or cargo command in this section reads the target's `.npmrc`, `.cargo/config*` and `rust-toolchain*` when started inside its tree. The bundled `deps.sh` runs the audits and registry queries on copies of the manifests and lockfiles in a scratch dir OUTSIDE the target tree, with the toolchain pinned (OUTPUT-RULES Rule 11a; FULL-AUDIT Step 3.2): run it from the working directory by its quoted path. `npm outdated` and `npx` have no bundled runner, so they ask for approval: run them from such a scratch dir, on copies of the manifest + lockfile.

### Check for compromised packages
```bash
# Terminal: known-bad releases in manifests and lockfiles, as in KV-077 Step 2 (which also searches history)
grep -rnE --exclude-dir=node_modules --include='package.json' --include='package-lock.json' --include='npm-shrinkwrap.json' --include='pnpm-lock.yaml' --include='yarn.lock' --include='bun.lock' -e '(^|[^A-Za-z0-9_.-])axios[@/](npm:)?(1\.14\.1|0\.30\.4)([^0-9]|$)|/axios/-/axios-(1\.14\.1|0\.30\.4)\.tgz|"axios"[[:space:]]*:[[:space:]]*"=?(1\.14\.1|0\.30\.4)"' -e 'web3\.js[@/](npm:)?1\.95\.(6|7)([^0-9]|$)|/web3\.js/-/web3\.js-1\.95\.(6|7)\.tgz|"@solana/web3\.js"[[:space:]]*:[[:space:]]*"=?1\.95\.(6|7)"' .
# package-lock.json / npm-shrinkwrap.json without "resolved" fields: the name on the entry's key (or "name")
# line, the version on a line below it
grep -rnE -A2 --exclude-dir=node_modules --include='package-lock.json' --include='npm-shrinkwrap.json' '"(([^"]*/)?node_modules/)?axios": [{]|"name": "axios"' . | grep -E '"version": "(1\.14\.1|0\.30\.4)"'
grep -rnE -A2 --exclude-dir=node_modules --include='package-lock.json' --include='npm-shrinkwrap.json' '"([^"]*/)?@solana/web3\.js": [{]|"name": "@solana/web3\.js"' . | grep -E '"version": "1\.95\.(6|7)"'
# npm audit on copies of package.json and its lockfile, outside the target tree (OUTPUT-RULES Rule 11a)
"<auditor-skill root>/scripts/runner/deps.sh" npm-audit --run audit_<n> --manifest package.json --manifest package-lock.json
```

### Package publish dates (14-day quarantine)
```bash
# Terminal: the publish time of each version of a critical package (the registry's answer is in the file the
# last line names)
"<auditor-skill root>/scripts/runner/deps.sh" npm-time --run audit_<n> @anchor-lang/core
"<auditor-skill root>/scripts/runner/deps.sh" npm-time --run audit_<n> express
"<auditor-skill root>/scripts/runner/deps.sh" npm-time --run audit_<n> next
```

### Outdated packages
```bash
# Terminal: npm outdated has no bundled runner, so it asks for approval; run it from a scratch dir OUTSIDE the
# target tree, on copies of package.json + the lockfile
npm outdated
# cargo outdated on copies of the manifests (exit 3 when cargo-outdated is not installed); add each workspace
# member's Cargo.toml and the Cargo.lock as more --manifest files
"<auditor-skill root>/scripts/runner/deps.sh" cargo-outdated --run audit_<n> --manifest Cargo.toml
```

### License check
```bash
# Terminal: npx downloads and runs a package, so it asks for approval; run it from a scratch dir OUTSIDE the
# target tree, on copies of package.json + the lockfile
npx license-checker --summary
```

---

## GitHub Actions (CI trigger trust)

> Locators for `references/vuln-classes/github-actions.md`, KV-080, KV-116, KV-139, KV-140, DEP-067..071 / DEP-090..096 and AI-021..035. A hit is a place to read, not a finding: open the whole workflow, then trace trigger → actor → payload → sink → privilege. Every recipe is recursive with `--include` and fully single-quoted where it contains `$` or `!`, so it runs unchanged in bash and zsh and never trips on an unmatched glob. Each one reads a line in one pass whatever the line holds, under GNU grep in a UTF-8 locale, BSD grep and the grep Claude Code runs: no pattern holds a negated bracket such as `[^#]`, a class such as `[[:space:]]`, a range such as `A-Z`, a back-reference or `-i` (letters and digits are listed in full, and a bracket that holds a space holds a tab too), and in a grep call where one pattern holds `*` or `+`, every pattern starts at `^` and keeps its `|` inside a group, so Claude Code's grep tries each one once per line. A recipe that skips comment lines first lists the lines that do not start with `#` (blanks aside) and searches them through a pipe, so a `#` later on a line hides nothing; the greps after the pipe take `-a`, so a NUL byte in one file cannot turn the rest of the listing into a binary-file message. Point the same commands at any `action.yml` / `action.yaml` outside `.github/` (composite actions at the repo root). `scripts/tests/test-gha-recipes.sh` runs R1–R9 exactly as written here, plus the KV-116 Step 1, KV-139 Step 1, KV-140 Steps 6 and 7 and KV-080 Steps 3, 4, 6 and 8 locators, against `scripts/tests/fixtures/gha/`, and fails if a known vector's copy of R1–R5, R7 or R9 differs from this file by a byte, if a pattern leaves the one-pass subset above, or if a command needs more than 30 s for a 1 MiB line of near misses.

**First, the tracked files the grep does not read.** Claude Code's `grep` skips every file that a `.gitignore` names (Known limits, below), so a workflow that git tracks and GitHub runs can be missing from every recipe with no sign. Before R1, run `"<auditor-skill root>/scripts/git-ro.sh" ls-files -c -i --exclude-standard -- .github/`, which asks git and not `grep`, and read whole, against R1–R9, each workflow and action it lists. No output and no note means that no ignore rule hides one. It does not name a file that `grep` skips as binary (one that holds a NUL or a byte that is not UTF-8). For those, compare what git tracks, `"<auditor-skill root>/scripts/git-ro.sh" ls-files -- .github/`, with what the session's grep reads, `grep -rl --include='*.yml' --include='*.yaml' -e '' .github/`, and read whole each workflow and action in the first list and not in the second. When `git-ro.sh` refuses, fails or notes that it read nothing, say in Coverage & Limitations that hidden workflows were not checked.

```bash
# R1 — files with a comment / review / issue / discussion trigger and no author_association outside a comment (the first list minus the second)
grep -rlE --include='*.yml' --include='*.yaml' -e '^[ 	]*-?[ 	]*(issue_comment|pull_request_review_comment|pull_request_review|discussion_comment|discussion|issues)[ 	]*(:[ 	]*([{[&*~]|null|(#.*)?.?$)|[],]|(#.*)?.?$)' -e "^.{0,3}[\"']?on[\"']?[ 	]*:.*(issue_comment|pull_request_review|discussion|issues)" -e "^[ 	]*-?[ 	]*[\"'](issue_comment|pull_request_review_comment|pull_request_review|discussion_comment|discussion|issues)[\"']" .github/
echo 'second list: files under .github/ that mention author_association'
grep -rl --include='*.yml' --include='*.yaml' '^[][	 !"$%&'\''()*+,./0123456789:;<=>?@^_`abcdefghijklmnopqrstuvwxyz{|}~ABCDEFGHIJKLMNOPQRSTUVWXYZ-]*author_association' .github/
```
> R1 is every file in the first list and not in the second; the `echo` line marks where the second starts, so the block can run as one command. Both lists come from plain `grep` calls, so a file name with a space or a quote is listed like any other. The two calls take the same `--include` options and root, so a file leaves R1 only through a line that mentions `author_association` after nothing but printable ASCII other than `#` and `\`: a gate that is commented out, or that follows a backslash or a character outside ASCII on its line, does not count, and the file stays in R1. Run `find .github/ -name '*[[:cntrl:]:]*'` with R1 every time: a name that holds a newline prints as two lines, so a decoy such as a directory named `zz.yml`, a newline and `.github` can put the path of an ungated workflow into the second list, or print a line that copies the marker, with no other sign, and any output from `find` means reading every workflow. Works per file: a file that gates one job and leaves another open is not listed, so read every job's `if:` (DEP-090, KV-139). A job id named like an event can show up as noise, and so can a trigger commented out at the start of a line (`# on: issues`), a key that ends in `on` (`json: [issues]`), or a list item that holds an event name and one more character (`- discussions`).

```bash
# R2 — association read from the opener object (correct only on that object's own event branch)
grep -rnE --include='*.yml' --include='*.yaml' 'github\.event\.(issue|pull_request|discussion)\.author_association' .github/
```
> On a comment or review branch these fields describe whoever opened the issue, PR or discussion, not the commenter. A hit is fine only inside the `issues`, `pull_request_target` or `discussion` branch (DEP-090).

```bash
# R3 — unsound gate comparisons: string contains(), deny-lists, untrusted association values, app/<slug> strings, actor gates
grep -rnE --include='*.yml' --include='*.yaml' -e '^.*[Cc][Oo][Nn][Tt][Aa][Ii][Nn][Ss]\([ 	]*'\''.*(OWNER|MEMBER|COLLABORATOR|CONTRIBUTOR|FIRST_TIME|MANNEQUIN|NONE)' -e '^.*author_association[ 	]*!=' -e '^.*!=[ 	]*github\.event\.[abcdefghijklmnopqrstuvwxyz_]+\.author_association' -e '^.*![ 	]*[Cc][Oo][Nn][Tt][Aa][Ii][Nn][Ss]\([ 	]*[Ff][Rr][Oo][Mm][Jj][Ss][Oo][Nn]' -e '^.*![ 	]*\(.*author_association' -e '^.*(author_association.*[!=]=[ 	]*(false|true)|(false|true)[ 	]*[!=]=.*author_association)' -e '^.*github\.(actor|triggering_actor|event\.sender\.login)[ 	]*[!=]=' -e '^.*[!=]=[ 	]*github\.(actor|triggering_actor|event\.sender\.login)' -e '^.*[Cc][Oo][Nn][Tt][Aa][Ii][Nn][Ss]\(.*github\.(actor|triggering_actor|event\.sender\.login)' -e "^.*[\"'](CONTRIBUTOR|FIRST_TIMER|FIRST_TIME_CONTRIBUTOR|MANNEQUIN)[\"']" -e "^.*app/[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]+'" .github/
```
> An actor comparison is a sound allowlist on `issue_comment` (the actor is the commenter) and unsound on PR-family and `workflow_run` events (DEP-091). `github.event.sender.login`, the account that triggered the event, is judged like `github.actor`, and a comparison counts with either operand first (`'x' == github.actor`, `'NONE' != …author_association`). `contains(github.actor, …)` is a substring test and unsound on every event. A deny-list is listed in each spelling R3 knows: `!= 'NONE'`, `!contains(fromJSON(…), …)`, a string `contains('NONE,FIRST_TIMER', …)` (a substring test as well), a negated comparison `!(… == 'NONE')`, and a `contains(…)` compared with `false` or `true`; each lets `CONTRIBUTOR` and `FIRST_TIME_CONTRIBUTOR` through. Function names are case-insensitive, and R3 matches `contains` and `fromJSON` in any letter case. A string `contains('…'` is listed whatever its string holds before an association name, a backslash or a letter outside ASCII included, so a line where the name only follows the string shows up too.

```bash
# R4 — workflow_run consumers: head fields and artifact downloads
grep -rnE --include='*.yml' --include='*.yaml' 'workflow_run\.(head_branch|head_sha|head_commit|head_repository|display_title|pull_requests)|download-artifact|downloadArtifact|listWorkflowRunArtifacts|gh run download|run-id:' .github/
```
> DEP-094, KV-140.

```bash
# R5 — env-file and PATH writes, including tee -a and the github-script core helpers
grep -rnE --include='*.yml' --include='*.yaml' '^.*((>>|tee[ 	]+(-a|--append))[ 	]*"?\$\{?GITHUB_(ENV|PATH|OUTPUT)|core\.(exportVariable|addPath))' .github/
```
> DEP-095. For each hit, find where the written value comes from.

```bash
# R6 — attacker-controlled expressions (confirm the sink: run:, script:, an agent prompt field, an env file)
grep -rnE --include='*.yml' --include='*.yaml' '^.*\$\{\{.*(github\.event\.[abcdefghijklmnopqrstuvwxyz_.]*(body|default_branch|email|head_ref|label|message|name|page_name|ref|title|head_branch|display_title)|github\.head_ref|github(\.event[abcdefghijklmnopqrstuvwxyz_.]*)?\[|[Tt][Oo][Jj][Ss][Oo][Nn]\(github(\)|\.event[).]))' .github/
```
> Matches inside `env:` are the safe shell pattern but still taint agent prompts and env files (DEP-069, AI-023/024). Whole-context dumps count: `toJSON(github)` and `toJson(github.event…)` carry every attacker-controlled field. R6 matches `toJSON` in any letter case. An expression that indexes `github` or `github.event` (`github.event['comment']['body']`, `github.event.commits[0].message`) can name any field, so R6 lists it too.

```bash
# R7 — checkouts and fetches of PR or run heads, and the checkout-guard opt-out
grep -rnE --include='*.yml' --include='*.yaml' '^(["'\'']?ref["'\'']?[ 	]*:[ 	]*.?\$\{\{.*((env|needs|steps|inputs|matrix)\.|\[)|["'\'']?(ref|repository)["'\'']?[ 	]*:[ 	]*([|>&!*]|(#.*)?.?$)|.*([ 	{,]["'\'']?ref["'\'']?[ 	]*:[ 	]*.?\$\{\{.*((env|needs|steps|inputs|matrix)\.|\[)|[ 	{,]["'\'']?(ref|repository)["'\'']?[ 	]*:[ 	]*([|>&!*]|(#.*)?.?$)|ref["'\'']?[ 	]*:[ 	]*.?\$\{\{.*(github\.event\.(pull_request\.(head\.(sha|ref)|merge_commit_sha)|workflow_run\.head_(sha|branch))|github\.head_ref|steps\.[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]+\.outputs\.head_(sha|ref)|from(JSON|Json|json)\(steps\.[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]+\.outputs\.[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_]+\)\.head\.(sha|ref))|repository["'\'']?[ 	]*:[ 	]*.?\$\{\{.*(github\.event\.pull_request\.head\.repo\.full_name|\[)|refs/pull/|gh pr checkout|git (fetch|pull|checkout).*(pull/|[Hh][Ee][Aa][Dd][._]([Ss][Hh][Aa]|[Rr][Ee][Ff]))|allow-unsafe-pr-checkout))' .github/
```
> DEP-092 (the commit that was approved) and DEP-093 (privileged triggers). Quoted expressions match too, under a `ref` or `repository` key quoted or not and with or without blanks before its colon, in a `{ … }` mapping and in a workflow written as JSON as well, and so does `fromJSON(steps.<id>.outputs.result).head.sha`, also spelled `fromJson` or `fromjson`. A `ref:` that reads `env.`, a step output (`steps.<id>.outputs.*`), a job output (`needs.<job>.outputs.*`), an input (`inputs.*`, in a reusable workflow or a composite action) or a matrix value (`matrix.*`), or one whose expression uses index syntax (`inputs['sha']`, `github.event['pull_request']['head']['sha']`, which read what the dotted forms read), is listed whatever it holds: find where the value is set (an `env:` block, a `$GITHUB_ENV` write that R5 lists, the step, the job's `outputs:`, the caller's `with:` or the `matrix:`). So is a `ref:` or `repository:` with nothing, one character or only a comment after its colon, or whose value is a block scalar (`ref: >-`, `ref: |`), an alias (`ref: *h`), or starts with an anchor (`ref: &h …`) or a tag (`ref: !!str …`): read the lines below it, or the node the alias names. That also lists an input or an output that is itself named `ref` or `repository`, where it is declared. A `repository:` whose expression names the PR head's repository anywhere, or uses index syntax, is listed too. So is a `git fetch`, `pull` or `checkout` of a variable named for the head, such as `$HEAD_SHA` or `$GITHUB_HEAD_REF`, even when only a comment on that line names it.

```bash
# R8 — AI agents in CI, their gates, and pre-v1 claude-code-action input names
grep -rnE --include='*.yml' --include='*.yaml' '^.*(anthropics/claude-code-(base-)?action|run-gemini-cli|gemini-cli-action|openai/codex-action|actions/ai-inference|claude (([][	 !"$%'\''()*+,./0123456789:<=>?@^_`abcdefghijklmnopqrstuvwxyz{}~ABCDEFGHIJKLMNOPQRSTUVWXYZ-]|\\)* )?(-p|--print|\\[ 	]*.?$)|@anthropic-ai/claude-code|codex exec|gemini (([][	 !"$%'\''()*+,./0123456789:<=>?@^_`abcdefghijklmnopqrstuvwxyz{}~ABCDEFGHIJKLMNOPQRSTUVWXYZ-]|\\)* )?(-p|--prompt|\\[ 	]*.?$)|allowed_non_write_users|allowed_bots|allow-users|allow-bots|include_comments_by_actor|direct_prompt|override_prompt|custom_instructions|allowed_tools|disallowed_tools|allowedTools|show_full_output|additional_permissions)' .github/
```
> AI-023..031, AI-034..035, KV-116. `claude --model x -p` and `gemini -m x -p` count: options may come before `-p`, claude's `--print` or gemini's `--prompt`, as long as everything between them is printable ASCII other than `|`, `;`, `&` and `#` (an escaped quote such as `--model "x\"y"` counts), or the line ends in a `\` that continues the command. An option value with a character outside ASCII before `-p` hides the call, so also read each line `grep -rnE --include='*.yml' --include='*.yaml' '(claude|gemini) ' .github/` lists. Pre-v1 names (`direct_prompt`, `override_prompt`, `custom_instructions`, `allowed_tools`, `disallowed_tools`) can remain after a workflow's `uses:` line moves to `@v1` or a SHA, so judge each step by the keys it sets.

```bash
# R9 — actions and reusable workflows pinned to a full commit SHA, with their version comments
grep -rnv --include='*.yml' --include='*.yaml' '^[ 	]*#' .github/ | grep -aE '^[][	 !"#$%&'\''()*+,./0123456789;<=>?@^_`abcdefghijklmnopqrstuvwxyz{|}~ABCDEFGHIJKLMNOPQRSTUVWXYZ-]*:[0123456789]+:[ 	]*(-[ 	]*)?(\{[ 	]*)?["'\'']?uses["'\'']?[ 	]*:[ 	]*.?[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]+/[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]+(/[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)?@[0123456789abcdef]{40}([] 	"'\'',}]|$)'
```
> DEP-067, KV-080 Step 4. GitHub serves a commit that exists only in a fork through the parent's `owner/repo`, so a pin is only as good as the commit behind it: check each repository R9 names once, with the `git ls-remote` command and the grading in KV-080 Step 4. R9 lists pins quoted or not, with or without a version comment, and the job-level `uses:` of reusable workflows. It reads the value of the `uses` key that starts the line (after blanks, a `-` or a `{`; the key quoted or not, with or without blanks before its colon), so a pin that only a trailing comment names is not listed, and it takes 40 hex digits for a pin only when whitespace, a quote, `,`, `}`, `]` or the end of the line follows them. The first command of that step lists every other `uses:` line, but a local action that nothing but blanks, closing brackets, a comma or a comment follows: tags, branches, short SHAs and `docker://` images, and a pin R9 cannot read, such as one in a `{ … }` mapping after another key, one whose path holds a character other than a letter, a digit, `.`, `_`, `-` or `/`, or, under GNU or BSD grep, one that ends a line of a file saved with CRLF line ends (a CR follows the SHA there). A file or directory name that holds a `:` prints a `path:line:` prefix of its own, which R9 and KV-080 Steps 4, 6 and 8 take for grep's, so a line under such a name can land in the wrong list or drop out: run `find .github/ -name '*[[:cntrl:]:]*'` with them every time, and read whole every file under a name it prints.

**Known limits.**
- Claude Code's Bash tool runs `grep` as its embedded ugrep with `--ignore-files` and `-I`, so it skips every file that a `.gitignore` names, one under `.github/` included, and every file it reads as binary, such as one holding bytes that are not UTF-8. Git still tracks such a workflow and GitHub still runs it, but no recipe here sees it. The two steps before R1 name both kinds: `"<auditor-skill root>/scripts/git-ro.sh" ls-files -c -i --exclude-standard -- .github/` those an ignore rule hides, and the comparison of `"<auditor-skill root>/scripts/git-ro.sh" ls-files -- .github/` with `grep -rl --include='*.yml' --include='*.yaml' -e '' .github/` those read as binary too. KV-140 Step 7 and the second command of KV-080 Step 8 search the whole tree, so an ignore rule anywhere (a root `.gitignore` that names `infra/`, say), or a byte that is not UTF-8, hides an infrastructure file from them the same way: compare `"<auditor-skill root>/scripts/git-ro.sh" ls-files -- '*.tf' '*.hcl' '*.json' '*.yml' '*.yaml' '*.sh' ':(exclude,glob)**/node_modules/**' ':(exclude,glob)**/.terraform/**'` with `grep -rl --exclude-dir=node_modules --exclude-dir=.terraform --include='*.tf' --include='*.hcl' --include='*.json' --include='*.yml' --include='*.yaml' --include='*.sh' -e '' .` (both leave out every `node_modules/` and `.terraform/` directory, as those commands do), and read whole every file in the first list and not in the second (`"<auditor-skill root>/scripts/git-ro.sh" ls-files -c -i --exclude-standard` names those an ignore rule hides).
- GNU grep, the `grep` of most Linux systems outside Claude Code, does the same to lines in a UTF-8 locale: it prints no line that holds a byte that is not valid UTF-8, only a note on standard error that a binary file matches, so a recipe loses that line, while `grep -rl` still lists its file and the comparison above shows no difference. Read whole every file such a note names, or run the recipe on it again with `-a` added to its first grep.
- A lone CR ends a YAML line, and so do U+0085, U+2028 and U+2029 for a YAML 1.1 parser, but none of them ends a grep line, so a comment before one hides what follows it on that grep line from R9 and its copy in KV-080 Step 4, both commands of KV-080 Step 8 and both of KV-140 Step 7, which skip a comment however it ends, and a trigger after one, comment or not, from R1's first list, its copy in KV-080 Step 7 and KV-139 Step 1, which read a trigger at the start of a line: read whole each workflow, action and infrastructure file that ``grep -rcvE --exclude-dir=node_modules --exclude-dir=.terraform --include='*.yml' --include='*.yaml' '^([][	 !"#$%&'\''()*+,./0123456789:;<=>?@^_`abcdefghijklmnopqrstuvwxyz{|}~ABCDEFGHIJKLMNOPQRSTUVWXYZ-]|\\)*$' . | grep -v ':0$'`` names, since each line it counts holds a character outside printable ASCII (under GNU or BSD grep, the CR of a CRLF line end counts too).

**Tool cross-check (optional, static).** `"<auditor-skill root>/tools/auditor-tools/target/release/audit-scan" --contract=1 . --workflows .github/workflows --out audit_<n>/prescan-workflows.json` (the optional pre-pass of FULL-AUDIT.md 0.3, run on `.` into a file of its own, so the `prescan.json` Phase 0 reads stays as that pass wrote it; skip it when that pass already ran with `--workflows`) parses the workflows into trigger → job → step facts first, and lists under `skipped`/`unknown` what it did not read (only a workflow with an empty `unknown` was read whole). `zizmor --offline --no-config --no-ignores --collect=all --persona=auditor .github/workflows/` (`--no-config` so the audited repo's own `zizmor.yml` cannot turn audits off, `--no-ignores` so its `# zizmor: ignore[...]` comments cannot hide a finding, `--collect=all` so its `.gitignore` cannot keep a workflow out of the scan; install it pinned by version and hash, as the zizmor section of `docs/power-tools.md` shows) and CodeQL's `actions` language cover template injection, env-file writes, dangerous triggers and bot conditions. Neither replaces R1–R3, R7 or R8: on fixtures 01–17 in `scripts/tests/fixtures/gha/`, zizmor 1.30.1 did not flag a mention-only gate, the cross-object OR, a deny-list, event text in an agent prompt input, `allowed_non_write_users: "*"` or `allow-unsafe-pr-checkout: true` (details in `references/vuln-classes/github-actions.md` §9). CodeQL's queries were not run on those fixtures, so what they miss there is not measured.

---

## Host kernel & network attack surface

> Locators for `references/vuln-classes/kernel-attack-surface.md`, KV-141 and DEP-097..102. These run over the repository (infra-as-code, runbooks, unit files, Dockerfiles), never against a host. A hit is a place to read: open the file and map it onto the §6 worksheet of the playbook. The read-only host inventory at the end runs only by the operator, or with the operator's explicit go-ahead, and writes nothing (playbook §0).

```bash
# K1 — which hosts, which distribution and kernel line, which images
grep -rniE --include='*.yml' --include='*.yaml' --include='*.tf' --include='*.hcl' --include='*.json' --include='*.md' --include='Dockerfile*' --include='*.pkr.*' 'ubuntu|debian|rhel|rocky|amazon.?linux|ami-[0-9a-f]+|linux-image|source_image|image_id|kernel' . 2>/dev/null
```
> DEP-097: the distribution named here is the one whose advisory feed and patch SLA the runbooks must name.

```bash
# K2 — inbound exposure: open-to-the-world rules, management ports, exporters on every address
grep -rnE --include='*.tf' --include='*.hcl' --include='*.yml' --include='*.yaml' --include='*.conf' --include='*.nft' --include='*.rules' '0\.0\.0\.0/0|::/0|from_port|to_port|ingress|ufw allow|nft |iptables|tcp dport|ListenAddress|listen-address|:9100|:22\b|port 22' . 2>/dev/null
```
> DEP-101: anything but the role's service ports open to `0.0.0.0/0` is management plane on the public interface.

```bash
# K3 — kernel feature switches: sysctl.d, modprobe.d, module autoload, and the strong form (kernel config)
grep -rnE --include='*.conf' --include='*.yml' --include='*.yaml' --include='*.tf' --include='*.sh' --include='*.nix' 'net\.mptcp\.enabled|tcp_migrate_req|accept_source_route|accept_redirects|unprivileged_bpf_disabled|install (dccp|sctp|rds|tipc) /bin/(false|true)|blacklist (dccp|sctp|rds|tipc)|modules-load\.d|CONFIG_(MPTCP|IP_SCTP|IP_DCCP|RDS|TIPC)=' . 2>/dev/null
```
> DEP-098 / DEP-099: no hit on an Internet-facing host's provisioning means the kernel runs the distribution's defaults.

```bash
# K4 — CVE-named compensating controls and hand-typed mitigations
grep -rniE --include='*.conf' --include='*.nft' --include='*.yml' --include='*.yaml' --include='*.sh' --include='*.md' 'cve[_-][0-9]{4}[_-][0-9]+|ip hdrlength > 5|hdrlength|sysctl -w|nft (add|delete) table' . 2>/dev/null
```
> DEP-100: a CVE-named table in configuration management with a removal condition passes; `sysctl -w` in a runbook or a chat export is the hand-applied form that is gone at the next reboot.

```bash
# K5 — runtimes that open kernel features by themselves, and the VPN that should carry the management plane
grep -rnE --include='*.service' --include='*.yml' --include='*.yaml' --include='Dockerfile*' --include='*.env' --include='*.tf' 'GODEBUG|multipathtcp|tailscale|wireguard|wg0|AllowUsers|PasswordAuthentication|PermitRootLogin' . 2>/dev/null
```
> DEP-102 (Go 1.24+ listens with MPTCP unless `GODEBUG=multipathtcp=0`) and DEP-101 (VPN interface for SSH, metrics and admin).

**Read-only host inventory (operator-run, or with the operator's go-ahead; writes nothing).** `uname -r`; `dpkg -l 'linux-image*' | grep ^ii` or `rpm -q kernel`; `grep -E '^CONFIG_(MPTCP|IP_SCTP|IP_DCCP|RDS|TIPC|USER_NS|BPF_UNPRIV_DEFAULT_OFF)=' /boot/config-"$(uname -r)"`; `lsmod`; `sysctl net.mptcp.enabled net.ipv4.tcp_migrate_req net.ipv4.conf.all.accept_source_route kernel.unprivileged_bpf_disabled`; `ss -lntup`; `nft list ruleset`. Capture into the infrastructure repository as the DEP-098 inventory; the reading guide is playbook §3.

---

## Infrastructure

### Program upgrade authority
```bash
# Terminal: read-only, through the bundled RPC reader (--cluster devnet for a devnet program)
"<auditor-skill root>/scripts/rpc-read.sh" program-show <PROGRAM_ID> --run audit_<n> --cluster mainnet-beta
```

### Anchor build verification
```bash
# Terminal — builds the target (build.rs, proc-macros) through the bundled target.sh, in the OUTPUT-RULES
# Rule 11a mode recorded at intake (exit 3 with none recorded); its last line names the log
"<auditor-skill root>/scripts/runner/target.sh" anchor-build --run audit_<n> --src .
```

### Test suite
```bash
# Terminal — runs the target's tests and Anchor.toml [scripts] through the bundled target.sh, in the OUTPUT-RULES
# Rule 11a mode recorded at intake, against no validator: tests that need one fail, and nothing is deployed
"<auditor-skill root>/scripts/runner/target.sh" anchor-test --run audit_<n> --src .
```

### Binary hash verification
```bash
# Terminal — rebuilds the target from source: only in the OUTPUT-RULES Rule 11a mode recorded at intake. No
# bundled runner wraps it (it builds in docker and reads the deployed program), so it asks for approval
anchor verify <PROGRAM_ID> --provider-url mainnet-beta
```

---

## Using These Commands

### From SKILL.md / Agent Invocation
The auditor agent should use `grep_search` tool calls with these patterns.  
For terminal commands, use `run_in_terminal`.

### Manual Execution
Copy-paste terminal commands into a system terminal.

### Batch Execution
When running a FULL audit (see FULL-AUDIT.md), execute commands per phase:
- Phase 1 (On-chain): Account Safety + Arithmetic + CPI/PDA + Access Control + State Machine
- Phase 2 (Off-chain): Type Safety + Backend Security + Frontend Security
- Phase 3 (DevOps): Secrets + Supply Chain + Infrastructure
- Phase 4 (Verification/Monitoring/Compliance): Formal Verification + Logging + Privacy

---

## Formal Verification & Testing (Checklist 16)

### Property-based / Fuzz testing
```
grep_search: "proptest|quickcheck|fast-check|hypothesis|fuzzing|fuzz_target"   isRegexp: true   includePattern: "**/*"
```

### Static analysis config
```
grep_search: "clippy|eslint|semgrep|slither|mythril"   isRegexp: true   includePattern: "**/*"
```

### Coverage tooling
```
grep_search: "coverage|lcov|tarpaulin|istanbul|c8|nyc"   isRegexp: true   includePattern: "**/*"
```

### Test quality indicators
```
grep_search: "describe\(|it\(|test\(|#\[test\]|#\[tokio::test\]"   isRegexp: true   includePattern: "**/*test*"
```

### Panic-prone code (Rust)
```
grep_search: ".unwrap()"   includePattern: "programs/**/*.rs"
grep_search: ".expect("    includePattern: "programs/**/*.rs"
```

### Suppressed type checking
```
grep_search: "@ts-ignore|@ts-nocheck|#\\[allow\\(clippy"   isRegexp: true   includePattern: "**/*"
```

### Swallowed errors
```
grep_search: "catch {}|catch(e) {}|catch (_) {}"   isRegexp: true   includePattern: "**/*.ts"
```

### Documented invariants
```
grep_search: "INVARIANT|invariant|conservation|SAFETY:"   isRegexp: true   includePattern: "**/*"
```

---

## Logging, Monitoring & Incident Response (Checklist 17)

### On-chain event emission
```
grep_search: "emit!|emit_cpi|#\\[event\\]"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "msg!"   includePattern: "programs/**/*.rs"
```

### Backend logging
```
grep_search: "logger\.|winston|pino|console.log|console.error"   isRegexp: true   includePattern: "apps/backend/**/*.ts"
```

### Monitoring services
```
grep_search: "sentry|datadog|grafana|prometheus|newrelic"   isRegexp: true   includePattern: "**/*"
```

### Secrets in logs (vulnerability)
```
grep_search: "log.*password|log.*secret|log.*private|log.*mnemonic"   isRegexp: true   includePattern: "**/*.ts"
```

### Emergency mechanisms
```
grep_search: "pause|freeze|emergency|circuit.?breaker"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "pause|freeze|emergency|circuit.?breaker"   isRegexp: true   includePattern: "apps/backend/**/*.ts"
```

### Backup & disaster recovery
```
grep_search: "backup|snapshot|restore|recovery"   isRegexp: true   includePattern: "**/*"
```

### Health check endpoints
```
grep_search: "health|readiness|liveness"   isRegexp: true   includePattern: "apps/backend/**/*.ts"
```

---

## Privacy, Compliance & Change Management (Checklist 18)

### PII fields
```
grep_search: "email|phone|ssn|dob|passport|kyc|firstName|lastName|address"   isRegexp: true   includePattern: "apps/**/*.ts"
```

### Encryption of data at rest
```
grep_search: "encrypt|decrypt|cipher|bcrypt|argon|scrypt"   isRegexp: true   includePattern: "apps/**/*.ts"
```

### Privacy / GDPR implementation
```
grep_search: "gdpr|privacy|consent|retention|deletion|anonymize"   isRegexp: true   includePattern: "**/*"
```

### AI/ML integration
```
grep_search: "openai|anthropic|llm|gpt|completion|embedding|prompt"   isRegexp: true   includePattern: "**/*.ts"
```

### Change management controls
```bash
# Terminal: Check branch protection (read-only git, OUTPUT-RULES Rule 11c)
"<auditor-skill root>/scripts/git-ro.sh" remote -v
# Terminal: Check for PR templates
find .github/ -name "*pull_request*" -o -name "CODEOWNERS" 2>/dev/null
```

### Deployment approval gates
```
grep_search: "approval|deploy.*gate|manual.*trigger"   isRegexp: true   includePattern: ".github/workflows/*.{yml,yaml}"
```

---

## Token, Sysvar & Modern On-Chain (KV-101..109)

### SPL Token & Token-2022 extensions (KV-105, KV-107, KV-108)
```
grep_search: "token_2022|spl_token_2022|token_interface|TokenInterface|InterfaceAccount"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "permanent_delegate|default_account_state|transfer_fee|confidential|interest_bearing|close_authority|get_extension"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "transfer_checked|mint_to_checked|burn_checked"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Flag plain `token::transfer` where `transfer_checked` should bind decimals/mint. Flag arbitrary-mint acceptance without extension inspection.

### Associated Token Account assumptions (KV-107)
```
grep_search: "associated_token|get_associated_token_address|getAssociatedTokenAddress"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "getOrCreateAssociatedTokenAccount|createAssociatedTokenAccount"   isRegexp: true   includePattern: "apps/**/*.ts"
```
> Verify `associated_token::mint`/`authority`/`token_program` constraints — not a bare `Account<TokenAccount>` where the canonical ATA is assumed.

### Token decimals / cross-mint amount confusion (KV-108)
```
grep_search: "decimals|10u64\\.pow|10\\.pow|1_000_000|1e6|1e9"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Flag hardcoded decimals constants and raw cross-mint amount math.

### Sysvar spoofing (KV-101)
```
grep_search: "Clock::get|Rent::get"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "UncheckedAccount.*[Cc]lock|AccountInfo.*[Cc]lock|Sysvar<'info,"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Time/rent must come from syscalls or `Sysvar<'info, T>` — never an unchecked passed account.

### Precompile signature introspection (KV-102)
```
grep_search: "load_instruction_at|get_instruction_relative|instructions_sysvar|ed25519_program|secp256k1_program|load_current_index"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Verify program-ID check + message/pubkey/offset binding + replay protection.

### Address Lookup Table & positional trust (KV-103)
```
grep_search: "remaining_accounts|accounts\\[[0-9]+\\]"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "lookupTable|AddressLookupTable|compileToV0Message"   isRegexp: true   includePattern: "apps/**/*.ts"
```

### PDA bump canonicalization (KV-104)
```
grep_search: "create_program_address|find_program_address"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Any user-supplied bump fed to `create_program_address` is a finding. Bumps must be canonical, stored, and reused.

### Account revival after close (KV-106)
```
grep_search: "close = |CLOSED_ACCOUNT_DISCRIMINATOR|try_borrow_mut_lamports|\\*\\*lamports|init_if_needed"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> Manual closes must zero the discriminator AND drain all lamports; guard `init_if_needed` against revival with stale state.

### Native / Pinocchio / p-token (KV-109)
```
grep_search: "pinocchio|p-token|p_token|no_std"   isRegexp: true   includePattern: "**/Cargo.toml"
grep_search: "entrypoint!|program_entrypoint!|fn process_instruction"   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "is_signer|is_writable|\\.owner\\(\\)|owner =="   isRegexp: true   includePattern: "programs/**/*.rs"
grep_search: "unsafe|get_unchecked|from_raw_parts|\\.add\\(|unsafe-account-resize"   isRegexp: true   includePattern: "programs/**/*.rs"
```
> No Anchor safety net: every owner/signer/mut/length/discriminator check is manual. Bounds-check zero-copy reads; validate `unsafe-account-resize` size; for p-token, diff against canonical `spl-token` edge cases.

---

## Solana × AI + Off-Chain Rust (KV-110..117, checklists 19-20)

### MCP server configuration (KV-114)
```
grep_search: "mcpServers|command|args|transport|stdio|sse"   isRegexp: true   includePattern: "**/.mcp.json"
grep_search: "mcpServers|@modelcontextprotocol|StdioServerTransport|SSEServerTransport"   isRegexp: true   includePattern: "**/*.{json,ts,js,py}"
```
> Every MCP server grants tool access to the agent. Verify each server is trusted, pinned, and scoped — an untrusted server = arbitrary tool execution + prompt-injection surface. Flag secrets embedded in `.mcp.json` (keys belong in `.env`).

### Agent signer allowlists & spend caps (KV-110, KV-113)
```
grep_search: "allowlist|allowList|whitelist|allowedPrograms|allowedTargets|allowedMints"   isRegexp: true   includePattern: "**/*.{ts,js,py,rs}"
grep_search: "spend.?cap|spendLimit|maxSpend|maxLamports|daily.?limit|per.?tx.?limit|budget"   isRegexp: true   includePattern: "**/*.{ts,js,py,rs}"
```
> Autonomous agents that sign transactions MUST enforce a program/target allowlist AND a spend cap. Missing either = an LLM-controlled key with unbounded on-chain authority.

### Secret zeroization on key material (KV-112)
```
grep_search: "zeroize|Zeroizing|ZeroizeOnDrop|secrecy::Secret|SecretString"   isRegexp: true   includePattern: "**/*.rs"
grep_search: "Keypair|private_key|secret_key|seed|mnemonic|signing_key"   isRegexp: true   includePattern: "**/*.rs"
```
> Secret-bearing types (keypairs, seeds, mnemonics) held in long-running off-chain services must be wrapped in `Zeroizing`/`zeroize` so they are scrubbed on drop — not left in freed heap for memory-dump exfiltration.

### Off-chain Rust services outside programs/ (checklist 20, KV-112)
```bash
# Terminal: locate off-chain Rust (geyser plugins, indexers, keeper/liquidator bots, signer services)
find . -name "*.rs" -not -path "./programs/*" -not -path "./target/*" -not -path "*/node_modules/*"
grep -rnE "geyser|GeyserPlugin|yellowstone|carbon|substreams|indexer|keeper|liquidator|crank|bot" --include="*.rs" -l . | grep -v "/programs/"
```
> Any `.rs` outside `programs/` is off-chain infra with a different threat model (network input, RPC trust, long-lived keys). Route it through checklist 20, not the on-chain checklists.

### Panic on network / untrusted input (RS-001..RS-005)
```
grep_search: "\\.unwrap\\(\\)|\\.expect\\("   isRegexp: true   includePattern: "**/*.rs"
```
> In off-chain services, `unwrap()`/`expect()` on RPC responses, websocket frames, or deserialized network payloads is a remote DoS — a malformed message crashes the indexer/keeper. Cross-reference hits against `.rs` files outside `programs/`.

### Blind bulk transaction signing (KV-113, AI-009)
```
grep_search: "signAllTransactions|signAll|sign_all|partialSign|signMessage"   isRegexp: true   includePattern: "**/*.{ts,js}"
grep_search: "signTransaction|sign_transaction|sign\\("   isRegexp: true   includePattern: "**/*.{ts,js,py,rs}"
```
> Verify each transaction is inspected (program IDs, instructions, amounts) BEFORE `signAllTransactions`. An agent or backend that blind-signs a batch handed to it by an untrusted caller can be drained via a smuggled instruction.
