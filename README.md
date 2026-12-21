# Consent Receipt Agent

**Problem:** AI agents usually run on a standing API key. The owner cannot see
what the agent was allowed to do, what it actually did, or cut it off cleanly.

**This agent:** every action needs a scoped, capped, expiring, revocable grant
bound to Terminal 3 DIDs (`did:t3n:...`). Every decision — allow *and* deny —
produces a tamper-evident consent receipt (SHA-256) that hashes the payload
instead of storing it, so the audit log itself leaks no private data.

Built for the **Terminal 3 Build+Scale Agent Micro Grant** (DoraHacks).
Identity/auth uses the official Terminal 3 ADK SDK (`@terminal3/t3n-sdk`):
handshake → SIWE-style authenticate → tenant DID. The policy engine is
zero-dependency Node so anyone can run and verify it in seconds.

## Run the demo (no key needed)
```bash
npm run demo   # allow / deny / cap / revoke scenarios with receipts
npm test       # 4 unit tests
```

## Connect to Terminal 3 testnet (real DID + credits)
1. Open https://www.terminal3.io/claim-page, sign in with email.
   You get an API key (shown once) and test credits instantly.
2. `npm install`
3. `T3N_API_KEY=<your-key> npm run t3:check`
   → prints your real `did:t3n:...` tenant DID.
4. Use that DID as `ownerDid` (and your agent DID) in `createGrant()`.

Never commit the key. It stays in your shell environment only.

## How it works
- `createGrant({ownerDid, agentDid, scopes, hosts, maxCredits, expiresAt})`
- `evaluateRequest(grant, {scope, host, credits, payload})` → receipt
  `{decision, reasons, payloadHash, spentCreditsAfter, receiptHash}`
- `revokeGrant(grant, byDid)` — owner DID only; agent cannot un-revoke itself
- `verifyReceipt(receipt)` — recomputes the hash; any edit breaks it

## Honest traction status
See TRACTION.md. At first submission: **0 external users, 0 T3 credits used**
until the claim-page key is connected. We do not fake adoption numbers;
traction is logged there as real users/credits arrive.

## Roadmap
- Member-delegation grants via SDK (`updateMemberDelegation`) so scopes are
  enforced by Terminal 3, not just this process
- TEE contract (Rust/WASM) holding the receipt log
- Org-owned agent via `createAgent` + `fundAgent` with the same credit cap
