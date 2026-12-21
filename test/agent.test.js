import test from "node:test"; import assert from "node:assert/strict";
import { createGrant, evaluateRequest, revokeGrant, verifyReceipt } from "../src/agent.js";
const mk = () => createGrant({ ownerDid: "did:t3n:o", agentDid: "did:t3n:a",
  scopes: ["read:x"], hosts: ["h.example"], maxCredits: 5, expiresAt: new Date(Date.now()+3600e3).toISOString() });
test("allows in-scope request and spends credits", () => {
  const g = mk(); const r = evaluateRequest(g, { scope: "read:x", host: "h.example", credits: 2 });
  assert.equal(r.decision, "allow"); assert.equal(g.spentCredits, 2); assert.ok(verifyReceipt(r));
});
test("denies out-of-scope, wrong host, and over-cap", () => {
  const g = mk();
  assert.equal(evaluateRequest(g, { scope: "write:y", host: "h.example", credits: 1 }).decision, "deny");
  assert.equal(evaluateRequest(g, { scope: "read:x", host: "evil", credits: 1 }).decision, "deny");
  assert.equal(evaluateRequest(g, { scope: "read:x", host: "h.example", credits: 99 }).decision, "deny");
  assert.equal(g.spentCredits, 0);
});
test("only owner can revoke; revoked grant denies everything", () => {
  const g = mk(); assert.equal(revokeGrant(g, "did:t3n:a").ok, false);
  assert.equal(revokeGrant(g, "did:t3n:o").ok, true);
  assert.equal(evaluateRequest(g, { scope: "read:x", host: "h.example", credits: 1 }).decision, "deny");
});
test("expired grant denies; payload is hashed not stored", () => {
  const g = createGrant({ ownerDid: "did:t3n:o", agentDid: "did:t3n:a", scopes: ["read:x"],
    maxCredits: 5, expiresAt: new Date(Date.now()-1000).toISOString() });
  const r = evaluateRequest(g, { scope: "read:x", credits: 1, payload: { secret: "do-not-store" } });
  assert.equal(r.decision, "deny"); assert.ok(!JSON.stringify(r).includes("do-not-store")); assert.ok(r.payloadHash);
});
