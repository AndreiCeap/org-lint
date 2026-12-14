// org-lint: read-only linter for a 1Claw org's access setup. Changes nothing, reads no secret values.
//   npm run lint [-- --json] [-- --ci]      (needs ONECLAW_API_KEY, a human 1ck_ key)
import { client, env, main, must } from "./lib.ts";
import { lint, type Finding, type Org, type Policy, type Severity } from "./rules.ts";

const ORDER: Severity[] = ["critical", "warn", "info"];

export async function load(): Promise<Org> {
  const c = client();
  // One list per resource type: vaults, agents, then one policy list per vault.
  const { vaults } = must(await c.vault.list(), "list vaults");
  const { agents } = must(await c.agents.list(), "list agents");
  const policies: Policy[] = [];
  for (const v of vaults) policies.push(...(must(await c.access.listGrants(v.id), `list policies of ${v.name}`).policies as Policy[]));
  return { vaults, agents, policies };
}

export function format(findings: Finding[]): string {
  const out: string[] = [];
  const rw = Math.max(...findings.map((f) => f.rule.length)), sw = Math.max(...findings.map((f) => f.subject.length));
  for (const sev of ORDER) {
    const group = findings.filter((f) => f.severity === sev);
    if (!group.length) continue;
    out.push(`${sev.toUpperCase()} (${group.length})`);
    for (const f of group) out.push(`  ${f.rule.padEnd(rw)}  ${f.subject.padEnd(sw)}  ${f.message}`);
    out.push("");
  }
  const n = (s: Severity) => findings.filter((f) => f.severity === s).length;
  out.push(`${n("critical")} critical, ${n("warn")} warn, ${n("info")} info`);
  return out.join("\n");
}

export async function run(args: string[], log: (s: string) => void = console.log): Promise<number> {
  const findings = lint(await load());
  log(args.includes("--json") ? JSON.stringify(findings, null, 2) : format(findings));
  return args.includes("--ci") && findings.some((f) => f.severity === "critical") ? 1 : 0;
}

main(import.meta.url, run);
