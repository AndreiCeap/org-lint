// The one live test (ONECLAW_SMOKE=1, real key in .env). Read-only: about 2 + one call per vault.
import { test } from "node:test";
import assert from "node:assert/strict";
import { run } from "../src/lint.ts";

test("live: lints the real org without changing anything", { skip: process.env.ONECLAW_SMOKE !== "1" }, async () => {
  const lines: string[] = [];
  assert.equal(await run(["--json"], (s) => lines.push(s)), 0);
  const findings = JSON.parse(lines[0]);
  assert.ok(Array.isArray(findings));
  console.log(`live findings: ${findings.length}`);
});
