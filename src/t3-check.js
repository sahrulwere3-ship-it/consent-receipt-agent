// Live Terminal 3 check: authenticates on T3N testnet with the official SDK
// and prints the tenant DID. Needs T3N_API_KEY from the claim page.
// Without a key it explains exactly what is missing instead of faking a DID.
const key = process.env.T3N_API_KEY;
if (!key) {
  console.log("T3N_API_KEY is not set.");
  console.log("1) Open https://www.terminal3.io/claim-page and sign in (email).");
  console.log("2) Copy the API key (shown once) + test credits are granted instantly.");
  console.log("3) Run: T3N_API_KEY=<key> npm run t3:check");
  process.exit(2);
}
const sdk = await import("@terminal3/t3n-sdk").catch((e) => {
  console.error("SDK not installed. Run: npm install"); console.error(String(e)); process.exit(3);
});
const { T3nClient, setEnvironment, loadWasmComponent, resolveTrustAnchor, eth_get_address, metamask_sign, createEthAuthInput } = sdk;
const env = process.env.T3N_ENV || "testnet";
setEnvironment(env);
const address = eth_get_address(key);
const t3n = new T3nClient({
  trustAnchor: await resolveTrustAnchor(env),
  wasmComponent: await loadWasmComponent(),
  handlers: { EthSign: metamask_sign(address, undefined, key) },
});
await t3n.handshake();
const did = await t3n.authenticate(createEthAuthInput(address));
console.log("Authenticated on Terminal 3", env);
console.log("tenantDid:", did.value);
console.log("Use this DID as ownerDid/agentDid in createGrant(). Credits used: check claim page / tenant balance.");
