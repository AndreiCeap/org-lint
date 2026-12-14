# org-lint

> **Threat:** an attacker who steals ANY agent key gets whatever that agent's policies allow. **Result:** org-lint finds the over-broad policies, long-lived tokens and stale grants first, read-only, and fails CI on a critical one.

**eslint for your 1Claw permissions.** It reads your [1Claw](https://1claw.co) vaults, each vault's policies and your agents with a human key, then prints findings grouped by severity. It never changes anything and never reads a secret value, only policy and agent metadata.

![org-lint demo: a read-only lint of a live 1Claw org](docs/demo.gif)

```
$ npm run lint
INFO (5)
  stale-policy  ask-first-agent  ask-first-demo:prod/db-password expired 2026-12-14
  stale-policy  ask-first-agent  ask-first-demo:prod/db-password expired 2026-11-30
  ...

0 critical, 0 warn, 5 info
```

(Real output from the live API: the author's own org, which is clean apart from expired policy rows.)

## How 1Claw is used

| What | File | 1Claw endpoint |
|---|---|---|
| List vaults | `src/lint.ts` `load()` | `GET /v1/vaults` |
| List agents (TTL, vault pin, active flag) | `src/lint.ts` `load()` | `GET /v1/agents` |
| List each vault's policies | `src/lint.ts` `load()` | `GET /v1/vaults/:id/policies` |
| Judge them | `src/rules.ts` | none, pure functions |

One list per resource type per run (2 + one per vault). Every call is a `GET`; a test asserts it.

## Rules

| Rule | Severity | Fires when |
|---|---|---|
| `wildcard-write` | critical | an agent policy matches `**` with `write` or `delete` |
| `agent-ttl` | warn | an active agent has no `token_ttl_seconds`, or one over 3600 |
| `agent-unpinned` | warn | an active agent has no `vault_ids` pin |
| `default-examples` | warn | the `examples/**` read+write policy 1Claw adds on the `default` vault at agent create is still there |
| `stale-policy` | info | a policy is expired, or its agent is inactive or deleted |
| `prod-no-expiry` | info | a `prod` or `production` path policy has no `expires_at` |

Deny policies and human principals are ignored: only agent allows widen what a stolen agent key can do.

## Run it

```bash
npm install
cp .env.example .env        # ONECLAW_API_KEY: a human 1ck_ key (not an agent key)
npm run lint                # table + summary line
npm run lint -- --json      # findings as JSON
npm run lint -- --ci        # exit 1 on any critical
```

CI example: run `npm run lint -- --ci` in a job with `ONECLAW_API_KEY` as a repository secret.

## Tests

```bash
npm test                    # one test per rule, plus a mocked end-to-end run. No network.
npm run build               # tsc --noEmit
npm run smoke               # one live read-only run (ONECLAW_SMOKE=1)
```

Needs Node 22.18+. MIT.
