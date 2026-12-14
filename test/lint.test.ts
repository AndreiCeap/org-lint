import { test } from "node:test";
import assert from "node:assert/strict";

process.env.ONECLAW_API_KEY = "test-human-key";
process.env.ONECLAW_BASE_URL = "http://mock.local";

const calls: string[] = [];
const bad = { id: "p1", vault_id: "v1", secret_path_pattern: "**", principal_type: "agent", principal_id: "a1", permissions: ["write"] };
const routes: Record<string, unknown> = {
  "GET /v1/vaults": { vaults: [{ id: "v1", name: "prod" }] },
  "GET /v1/agents": { agents: [{ id: "a1", name: "bot", is_active: true, token_ttl_seconds: 300, vault_ids: ["v1"] }] },
  "GET /v1/vaults/v1/policies": { policies: [bad] },
};
globalThis.fetch = (async (url: string | URL, init?: RequestInit) => {
  const key = `${init?.method ?? "GET"} ${new URL(String(url)).pathname}`;
  calls.push(key);
  const body = key.includes("/v1/auth/") ? { access_token: "jwt", expires_in: 3600 } : routes[key] ?? { detail: `unmocked ${key}` };
  return new Response(JSON.stringify(body), { status: key in routes || key.includes("/v1/auth/") ? 200 : 500, headers: { "content-type": "application/json" } });
}) as typeof fetch;

const { run } = await import("../src/lint.ts");

test("--ci exits 1 on a critical, prints a grouped table, and only GETs", async () => {
  const out: string[] = [];
  assert.equal(await run(["--ci"], (s) => out.push(s)), 1);
  assert.match(out.join("\n"), /CRITICAL \(1\)[\s\S]*1 critical, 0 warn, 0 info/);
  assert.ok(calls.filter((c) => !c.includes("/v1/auth/")).every((c) => c.startsWith("GET ")));
});

test("--json prints findings and without --ci exits 0", async () => {
  const out: string[] = [];
  assert.equal(await run(["--json"], (s) => out.push(s)), 0);
  assert.equal(JSON.parse(out[0])[0].rule, "wildcard-write");
});
