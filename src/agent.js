import { createHash, randomUUID } from "node:crypto";

const canonical = (v) => JSON.stringify(v, Object.keys(v).sort());
export const sha256 = (v) => createHash("sha256").update(typeof v === "string" ? v : canonical(v)).digest("hex");

/** A grant is the only permission an agent has: scoped, capped, expiring, revocable. */
export function createGrant({ ownerDid, agentDid, scopes, hosts = [], maxCredits = 100, expiresAt }) {
  if (!ownerDid || !agentDid) throw new Error("ownerDid and agentDid are required");
  if (!Array.isArray(scopes) || scopes.length === 0) throw new Error("at least one scope is required");
  if (!(maxCredits > 0)) throw new Error("maxCredits must be positive");
  const exp = expiresAt ? new Date(expiresAt) : new Date(Date.now() + 24 * 3600e3);
  if (Number.isNaN(exp.getTime())) throw new Error("invalid expiresAt");
  const grant = { id: randomUUID(), ownerDid, agentDid, scopes, hosts, maxCredits,
    expiresAt: exp.toISOString(), revokedAt: null, spentCredits: 0, createdAt: new Date().toISOString() };
  grant.grantHash = sha256({ ownerDid, agentDid, scopes, hosts, maxCredits, expiresAt: grant.expiresAt });
  return grant;
}

export function revokeGrant(grant, byDid) {
  if (byDid !== grant.ownerDid) return { ok: false, reason: "only the owner DID can revoke" };
  grant.revokedAt = new Date().toISOString();
  return { ok: true, revokedAt: grant.revokedAt };
}

/**
 * Evaluate one agent action against its grant. Every decision (allow AND deny)
 * returns a tamper-evident receipt the owner can audit later.
 * Sensitive payloads are hashed, never stored in the receipt.
 */
export function evaluateRequest(grant, { scope, host = null, credits = 1, payload = null, now = new Date() }) {
  const reasons = [];
  if (grant.revokedAt) reasons.push("grant revoked");
  if (new Date(grant.expiresAt) <= now) reasons.push("grant expired");
  if (!grant.scopes.includes(scope)) reasons.push(`scope not granted: ${scope}`);
  if (grant.hosts.length && !grant.hosts.includes(host)) reasons.push(`host not allowed: ${host}`);
  if (!(credits > 0)) reasons.push("credits must be positive");
  if (grant.spentCredits + credits > grant.maxCredits) reasons.push("credit cap exceeded");
  const allowed = reasons.length === 0;
  if (allowed) grant.spentCredits += credits;
  const receipt = {
    receiptId: randomUUID(), grantId: grant.id, grantHash: grant.grantHash,
    ownerDid: grant.ownerDid, agentDid: grant.agentDid, scope, host, credits,
    payloadHash: payload == null ? null : sha256(JSON.stringify(payload)),
    decision: allowed ? "allow" : "deny", reasons,
    spentCreditsAfter: grant.spentCredits, maxCredits: grant.maxCredits,
    at: now.toISOString(),
  };
  receipt.receiptHash = sha256(receipt);
  return receipt;
}

export function verifyReceipt(receipt) {
  const { receiptHash, ...rest } = receipt;
  return sha256(rest) === receiptHash;
}
