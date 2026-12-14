import { test } from "node:test";
import assert from "node:assert/strict";
import { RULES, lint, type Agent, type Org, type Policy } from "../src/rules.ts";

const V = "v-default", P = "v-prod";
const agent = (o: Partial<Agent> = {}): Agent => ({ id: "a1", name: "bot", is_active: true, token_ttl_seconds: 300, vault_ids: [P], ...o });
const policy = (o: Partial<Policy> = {}): Policy => ({
  id: "p1", vault_id: P, secret_path_pattern: "llm/**", principal_type: "agent", principal_id: "a1", permissions: ["read"], ...o,
});
const org = (agents: Agent[], policies: Policy[]): Org => ({ vaults: [{ id: V, name: "default" }, { id: P, name: "prod" }], agents, policies });
const hits = (rule: string, o: Org) => RULES.find((r) => r.id === rule)!.check(o);

test("a clean org has no findings", () => assert.deepEqual(lint(org([agent()], [policy()])), []));

test("wildcard-write: ** with write or delete is critical, ** read-only is not, deny is ignored", () => {
  assert.equal(hits("wildcard-write", org([agent()], [policy({ secret_path_pattern: "**", permissions: ["read", "write"] })]))[0].severity, "critical");
  assert.equal(hits("wildcard-write", org([agent()], [policy({ secret_path_pattern: "**", permissions: ["delete"] })])).length, 1);
  assert.equal(hits("wildcard-write", org([agent()], [policy({ secret_path_pattern: "**", permissions: ["read"] })])).length, 0);
  assert.equal(hits("wildcard-write", org([agent()], [policy({ secret_path_pattern: "**", permissions: ["write"], effect: "deny" })])).length, 0);
  assert.equal(hits("wildcard-write", org([agent()], [policy({ secret_path_pattern: "**", permissions: ["write"], principal_type: "user" })])).length, 0);
});

test("agent-ttl: missing or over 1 h warns; 1 h exactly and inactive agents do not", () => {
  assert.equal(hits("agent-ttl", org([agent({ token_ttl_seconds: null })], [])).length, 1);
  assert.equal(hits("agent-ttl", org([agent({ token_ttl_seconds: 3601 })], [])).length, 1);
  assert.equal(hits("agent-ttl", org([agent({ token_ttl_seconds: 3600 })], [])).length, 0);
  assert.equal(hits("agent-ttl", org([agent({ token_ttl_seconds: null, is_active: false })], [])).length, 0);
});

test("agent-unpinned: active with no vault_ids warns", () => {
  assert.equal(hits("agent-unpinned", org([agent({ vault_ids: [] })], [])).length, 1);
  assert.equal(hits("agent-unpinned", org([agent({ vault_ids: undefined })], [])).length, 1);
  assert.equal(hits("agent-unpinned", org([agent()], [])).length, 0);
  assert.equal(hits("agent-unpinned", org([agent({ vault_ids: [], is_active: false })], [])).length, 0);
});

test("default-examples: examples/** read+write on the default vault warns, elsewhere does not", () => {
  const ex = { secret_path_pattern: "examples/**", permissions: ["read", "write"] };
  assert.equal(hits("default-examples", org([agent()], [policy({ ...ex, vault_id: V })])).length, 1);
  assert.equal(hits("default-examples", org([agent()], [policy({ ...ex, vault_id: P })])).length, 0);
  assert.equal(hits("default-examples", org([agent()], [policy({ ...ex, vault_id: V, permissions: ["read"] })])).length, 0);
});

test("stale-policy: inactive or deleted agent, or an expired policy row, is info", () => {
  assert.match(hits("stale-policy", org([agent({ is_active: false })], [policy()]))[0].message, /inactive/);
  assert.match(hits("stale-policy", org([], [policy()]))[0].message, /deleted/);
  assert.equal(hits("stale-policy", org([agent()], [policy()])).length, 0);
  const past = hits("stale-policy", org([agent()], [policy({ expires_at: "2020-01-01T00:00:00Z" })]));
  assert.match(past[0].message, /expired 2020-01-01/);
  assert.equal(hits("stale-policy", org([agent()], [policy({ expires_at: "2099-01-01T00:00:00Z" })])).length, 0);
});

test("prod-no-expiry: prod-like path without expires_at is info; with expiry or non-prod is not", () => {
  assert.equal(hits("prod-no-expiry", org([agent()], [policy({ secret_path_pattern: "prod/**" })]))[0].severity, "info");
  assert.equal(hits("prod-no-expiry", org([agent()], [policy({ secret_path_pattern: "app/production/db" })])).length, 1);
  assert.equal(hits("prod-no-expiry", org([agent()], [policy({ secret_path_pattern: "prod/**", expires_at: "2027-01-01T00:00:00Z" })])).length, 0);
  assert.equal(hits("prod-no-expiry", org([agent()], [policy({ secret_path_pattern: "product/x" })])).length, 0);
});
