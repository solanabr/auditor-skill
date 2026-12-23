---
id: 145
title: "Collateral LST Valued at a Stored Exchange Rate — Two Rates for One Asset, and a Rate the Same Transaction Can Move"
severity: 9
category: crypto
---

### 145 — Collateral LST Valued at a Stored Exchange Rate — Two Rates for One Asset, and a Rate the Same Transaction Can Move

**Severity: 9** | **Real: Hylo, 2026-12-11. Hylo's hyUSD stability pool (the Earn Pool) lost 9,863,670 hyUSD in 11 flash-loan transactions from one wallet over 12 seconds, and the caller left with about $5.19M by Hylo's estimate (Hylo's incident report and root cause, 2026-12-12; The Block, 2026-12-12). The protocol valued hyloSOL at two rates: a live one read from the stake pool, and a stored one written once per epoch. Accretion's July 2026 audit (A26HYL1, ACC-I1, "Same-Epoch Stale LST Prices Can Misprice LST Swaps and Leak Vault Value") had reported the stored rate on another instruction, the LST-to-LST swap; it was rated Informational and acknowledged "due to low intra-epoch value differentials". First transaction, on chain: `2WqFMpXzFYpkFyEaimmNz9ZCEhwP5swWQWt63Zs3ftkbvud6BM8XQehZ3a6yVjTrXCD3Vhi4ipgR39QcQQmjtXsk`.**

A liquid staking token has no price of its own on chain. It has an exchange rate, `total_lamports / pool_token_supply` of its stake pool, which a consuming protocol multiplies by a SOL price. A protocol that takes the token as collateral reads that rate in several instructions (mint, redeem, swap, rebalance, liquidate, harvest), and each read is a decision about where the rate comes from and how old it may be. Three mistakes combine into a drain:

- **Two rates for one asset.** One instruction pays out at the live rate and books the trade, or lets the user back in, at the stored one. Whoever can open a gap between the two buys at one and sells at the other in the same transaction.
- **An epoch stamp taken for freshness.** The stored rate is accepted because it carries the current epoch, and a refresh later in the same epoch keeps the old value (`Ordering::Equal => Ok(*self)` in the audited code). The value can be two days old and still pass.
- **A live rate the caller can move.** Lamports sent straight to the pool's reserve stake raise `total_lamports` at the pool's next balance update, and in SPL stake-pool that update (`UpdateStakePoolBalance`) is permissionless. No pool tokens are minted for them, so the rate jumps. A flash loan pays for the size of the trade, and the donation is the only cost.

In the first Hylo transaction the caller borrowed 322,231 SOL, donated 25,000 SOL to the hyloSOL reserve, called `UpdateStakePoolBalance`, and then sold 131,106 hyloSOL through `SwapLstToUsdc` for 9,163,650 USDC, at a live rate about 13% above the stored one. The program booked the difference as a loss and burned 1,045,920 hyUSD from the Earn Pool through an `AbsorbLoss` CPI. The same rate gap was then traded back through the mint and redeem paths of the leveraged token, which used the stored rate.

"The rate barely moves within an epoch" describes honest accrual. It is no bound on what a caller can do to the rate, so it never justifies a stored or unchecked rate.

> Cross-ref: checklist 06 §6.18 (ECON-095..100) and §6.9 (ECON-057..062); KV-005 (oracle manipulation); KV-007 (flash loans); KV-123 (lamport donation); `references/methodologies/stablecoin.md` §12 (two-token, LST-backed designs); `references/methodologies/liquid-staking.md` §1 and §11 (the issuer's side of the rate); `references/methodologies/oracles.md` §9 and §12 (composed and inherited prices).

#### Verification Procedure

**Step 1: List every read of an LST exchange rate and where it comes from**
```
grep -rn --include="*.rs" -iE "stake_pool|total_lamports|pool_token_supply|exchange_rate|lst_.*price|price_sol|sol_value|calculator" programs/
```
- Record one row per instruction that values the token: instruction, source (stake pool account, stored field, market feed), when the value was written, who can write it
- ✅ PASS: every instruction that values the same token reads it through one function, from one source
- ❌ FAIL: two instructions, or the payout and the bookkeeping of one instruction, value the same token at rates from different sources or of different ages
- If the program takes no LST, vault share or other rate-bearing token as collateral or payment, this vector is N/A (record this explicitly)

**Step 2: A stored rate is refreshed where it is used, and age is not measured in epochs**
```
grep -rn --include="*.rs" -iE -A12 "fn (update|refresh|set)_.*(price|rate)|Ordering::Equal|\.epoch *(==|>=|!=)|last_update_epoch" programs/
```
- ✅ PASS: the instruction recomputes the rate from the stake pool before it uses it, or requires a refresh in the same slot; a refresh always replaces the stored value
- ❌ FAIL: the freshness check compares epochs only; or a second refresh in the same epoch returns without writing

**Step 3: The caller cannot move the rate and trade on it in one transaction**
```
grep -rn --include="*.rs" -iE "deviation|max_.*(change|jump|delta)|rate_band|prev_price|last_.*rate|total_lamports|last_epoch_total_lamports" programs/
```
- Trace the donation path for each accepted token: can anyone add lamports to the reserve or a vault it counts, and can anyone call the pool's balance update? For SPL stake-pool forks both answers are yes
- ✅ PASS: the live rate is checked against the last accepted one, and a change beyond what staking rewards can explain since then (a few basis points per epoch) stops the instruction
- ❌ FAIL: the live rate is used as read, at any size of change; or the only bound compares it with a value refreshed from the same moved pool in the same transaction

**Step 4: The payout and the bookkeeping agree, and nobody else pays for a gap**
```
grep -rn --include="*.rs" -iE "absorb_loss|realized_loss|settle|pnl|stability_pool|earn_pool|insurance|total_.*cache|burn" programs/
```
- For each swap, rebalance or redemption compute both sides at the rates the code uses: value paid out, and value booked for what came in
- ✅ PASS: both sides use one rate, so a trade books no loss beyond its stated fee; a loss that reaches a stability or insurance pool is capped per operation and per epoch
- ❌ FAIL: the difference between two rates is charged to depositors who are not party to the trade, with no cap

**Step 5: A jump halts the protocol before the second transaction**
- ✅ PASS: mint, redeem and swap of the token stop on chain when its rate leaves the band, or when realized losses in a window pass a limit, with no operator needed
- ❌ FAIL: the only stop is a manual pause (Hylo's came 13 minutes after the first of 11 transactions that took 12 seconds)

**Step 6: Earlier findings on the same rate are re-rated, not inherited**
- Read the prior audit reports in scope for stale, cached or epoch-stamped prices that were acknowledged and not fixed
- ✅ PASS: each one is fixed, or its acceptance rests on a bound the code enforces against a caller with a flash loan and a donation
- ❌ FAIL: the acceptance rests on how much the rate normally moves

**Overall verdict:**
- ✅: One rate per token, read or refreshed in the instruction that uses it, held inside a band the caller cannot widen; payouts and bookkeeping agree; losses are capped and a jump stops the program by itself
- ⚠️: One live rate everywhere but no band, or a band with no automatic stop, or an acknowledged stale-rate finding whose bound is not enforced in code
- ❌: Two rates for one token across instructions; or a stored rate accepted by its epoch; or a live rate the caller can move in the same transaction and trade on
- N/A: No LST, vault share or other rate-bearing token is accepted as collateral or payment
