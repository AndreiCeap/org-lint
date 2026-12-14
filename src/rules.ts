// The rules. Pure functions over a snapshot of the org; no I/O, so each one is unit-tested.
// Field names are the live API's (checked against one real list call), not invented.
export type Severity = "critical" | "warn" | "info";
export type Vault = { id: string; name: string };
export type Agent = { id: string; name: string; is_active: boolean; token_ttl_seconds?: number | null; vault_ids?: string[] | null };
export type Policy = {
  id: string; vault_id: string; secret_path_pattern: string; principal_type: string; principal_id: string;
  permissions: string[]; effect?: string; expires_at?: string | null;
};
export type Org = { vaults: Vault[]; agents: Agent[]; policies: Policy[]; now?: number };
export type Finding = { rule: string; severity: Severity; subject: string; message: string };
export type Rule = { id: string; severity: Severity; check: (org: Org) => Finding[] };

export const MAX_TTL_SECONDS = 3600;

const isAllow = (p: Policy) => p.effect !== "deny"; // only allows widen access
const agentPolicies = (org: Org) => org.policies.filter((p) => p.principal_type === "agent" && isAllow(p));
const agentName = (org: Org, id: string) => org.agents.find((a) => a.id === id)?.name ?? id.slice(0, 8);
const vaultName = (org: Org, id: string) => org.vaults.find((v) => v.id === id)?.name ?? id.slice(0, 8);
const where = (org: Org, p: Policy) => `${vaultName(org, p.vault_id)}:${p.secret_path_pattern}`;
const finding = (rule: string, severity: Severity, subject: string, message: string): Finding => ({ rule, severity, subject, message });

export const RULES: Rule[] = [
  {
    id: "wildcard-write", severity: "critical",
    check: (org) => agentPolicies(org)
      .filter((p) => p.secret_path_pattern === "**" && p.permissions.some((x) => x === "write" || x === "delete"))
      .map((p) => finding("wildcard-write", "critical", agentName(org, p.principal_id),
        `${where(org, p)} grants ${p.permissions.join("+")}: one stolen key can overwrite or delete every secret in the vault`)),
  },
  {
    id: "agent-ttl", severity: "warn",
    check: (org) => org.agents.filter((a) => a.is_active).flatMap((a) => {
      const t = a.token_ttl_seconds;
      if (t == null) return [finding("agent-ttl", "warn", a.name, "no token_ttl_seconds: a stolen token lives for the default lifetime")];
      return t > MAX_TTL_SECONDS ? [finding("agent-ttl", "warn", a.name, `token_ttl_seconds ${t} is over ${MAX_TTL_SECONDS}`)] : [];
    }),
  },
  {
    id: "agent-unpinned", severity: "warn",
    check: (org) => org.agents.filter((a) => a.is_active && !a.vault_ids?.length)
      .map((a) => finding("agent-unpinned", "warn", a.name, "active and not pinned to vault_ids: its token can reach any vault a policy names")),
  },
  {
    id: "default-examples", severity: "warn",
    check: (org) => agentPolicies(org)
      .filter((p) => vaultName(org, p.vault_id) === "default" && p.secret_path_pattern === "examples/**" && p.permissions.includes("read") && p.permissions.includes("write"))
      .map((p) => finding("default-examples", "warn", agentName(org, p.principal_id),
        "still has the examples/** read+write policy that 1Claw adds on the default vault at create time")),
  },
  {
    id: "stale-policy", severity: "info",
    check: (org) => agentPolicies(org).flatMap((p) => {
      const a = org.agents.find((x) => x.id === p.principal_id);
      const subject = agentName(org, p.principal_id);
      if (p.expires_at && Date.parse(p.expires_at) < (org.now ?? Date.now()))
        return [finding("stale-policy", "info", subject, `${where(org, p)} expired ${p.expires_at.slice(0, 10)}`)];
      if (!a?.is_active) return [finding("stale-policy", "info", subject, `${where(org, p)} still allows ${a ? "an inactive" : "a deleted"} agent`)];
      return [];
    }),
  },
  {
    id: "prod-no-expiry", severity: "info",
    check: (org) => agentPolicies(org)
      .filter((p) => !p.expires_at && /(^|\/)(prod|production)(\/|$)/.test(p.secret_path_pattern))
      .map((p) => finding("prod-no-expiry", "info", agentName(org, p.principal_id),
        `${where(org, p)} never expires: grant prod access with expires_at`)),
  },
];

export const lint = (org: Org): Finding[] => RULES.flatMap((r) => r.check(org));
