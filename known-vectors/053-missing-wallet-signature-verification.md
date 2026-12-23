---
id: 53
title: "Missing Wallet Signature Verification"
severity: 9
category: backend
---

### 53 — Missing Wallet Signature Verification
**Severity: 9** | **Real: Solana DApp exploits, wallet impersonation**

Backend trusts `walletAddress` from request body without verifying cryptographic signature — anyone can claim to be any wallet.

#### Verification Procedure

**Step 1: Find all endpoints that use wallet address**
```
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="*.ts" -iE "walletAddress|wallet.*address|publicKey" .
```
- Record: Every endpoint using wallet identity

**Step 2: Check for signature verification middleware/function**
```
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="*.ts" -iE "verifySignature|nacl.sign|ed25519|tweetnacl|bs58.*verify" .
```
- ✅ PASS: Signature verification function exists and is used by wallet-dependent endpoints
- ❌ FAIL: No signature verification anywhere

**Step 3: Verify EVERY mutation endpoint requires signature**
```
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="*.ts" -iE "\b(post|put|patch|delete)\(" . | wc -l
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="*.ts" "verifySignature\|verifyWallet\|authenticateWallet" . | wc -l
```
- Compare counts — every mutation should have wallet verification
- ✅ PASS: Every mutation endpoint verifies wallet signature
- ❌ FAIL: Any mutation endpoint trusts wallet address from body without signature

**Step 4: Check that verified wallet is used (not body wallet)**
```
# After signature verification: does the route use the verified wallet address?
# NOT req.body.walletAddress, but the address extracted from the verified signature
```
- ✅ PASS: Routes use wallet address from verified signature, not from body
- ❌ FAIL: Signature verified but then req.body.walletAddress used for queries (TOCTOU)

**Step 5: Check signature replay protection**
```
grep -rn --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=target --include="*.ts" -iE "nonce|timestamp|expir" . | grep -i "sign\|auth"
```
- ✅ PASS: Signatures include nonce or timestamp to prevent replay
- ❌ FAIL: Same signature can be replayed indefinitely

**Overall verdict:**
- ✅: Every mutation verified, wallet from signature used, replay protection
- ⚠️: Verification present but some endpoints missing or no replay protection
- ❌: Mutation endpoints trusting wallet from request body
