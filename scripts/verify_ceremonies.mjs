// Run the recorded ceremonies through the Node package and compare the outcomes.
//
//   node scripts/verify_ceremonies.mjs <checkout of fancy-passkeys-js, built> [recorded.json]
//
// Exits 1 when any outcome differs. The checkout is only read.
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [checkout, file = new URL("../tests/fixtures/ceremonies/recorded.json", import.meta.url)] =
  process.argv.slice(2);
const kit = await import(pathToFileURL(resolve(checkout, "dist/index.js")).href);
const { cases } = JSON.parse(readFileSync(file, "utf8"));
const now = 1_800_000_000_000;

let different = 0;
for (const item of cases) {
  const challenges = new kit.InMemoryChallengeStore();
  const credentials = new kit.InMemoryCredentialStore();
  if (item.stored) await credentials.save({ name: null, lastUsedAt: null, clonedAt: null, ...item.stored });
  const { challenge, ceremony: type, userHandle } = item;
  await challenges.put("state", { challenge, type, userHandle, expiresAt: now + 60_000 });
  const server = new kit.PasskeyServer({
    relyingParty: new kit.RelyingParty({ id: "example.com", name: "Example App", origins: ["https://example.com"] }),
    policy: item.policy,
    challenges,
    credentials,
    now: () => now,
  });
  let outcome;
  try {
    const input = { state: "state", response: item.response };
    await (type === "registration" ? server.finishRegistration(input) : server.finishAuthentication(input));
    outcome = { accepted: true };
  } catch (error) {
    if (!(error instanceof kit.PasskeyError)) throw error;
    const { code } = error.toJSON().error;
    outcome = { accepted: false, error: code, status: error.httpStatus };
  }
  const after = await credentials.findById(item.response.id);
  outcome.stored = after ? Object.fromEntries(FIELDS().map((key) => [key, after[key]])) : null;
  if (!isDeepStrictEqual(outcome, item.expected)) {
    different += 1;
    console.log(`DIFFERENT  ${item.name}\n  expected ${JSON.stringify(item.expected)}\n  got      ${JSON.stringify(outcome)}`);
  }
}
console.log(`${cases.length - different} of ${cases.length} ceremonies end the same in Node`);
process.exitCode = different || !cases.length ? 1 : 0;

function FIELDS() {
  return [
    "id", "publicKey", "userHandle", "signCount", "transports", "aaguid", "backedUp", "backupEligible",
    "uvInitialized", "attestationFormat", "createdAt", "lastUsedAt", "clonedAt",
  ];
}
