# Facet end-to-end protocol (browser + Claude Code MCP)

Human-style test of both documented installs (Docker Compose, Homebrew):
admin onboarding → link a real Postgres → share → member invite → member's
Claude Code over MCP. Run it after every meaningful change. ~20 min per install.

Files: `fixtures/seed.sql` (test DB), `run.sh` (bring-up / tear-down),
`results/` (one dated file per run).

## Test data

`run.sh pg` starts `postgres:16` as `facet-e2e-pg` on host port **55440** with
`fixtures/seed.sql` (copied in with `docker cp`; Docker Desktop often can't bind-mount `~/Documents`):

| Login | Password | Role |
| --- | --- | --- |
| `shop_owner` | `shop_owner_pw` | not superuser, owns tables, CREATEROLE → the one to link |
| `postgres` | `postgres` | superuser → linking **must be refused** |

Tables in db `shop`: `customers(id,name,email,region,card_last4)` 5 rows ·
`orders` 6 rows (paid 4 / pending 1 / refunded 1) · `salaries` (never shared).

Accounts used: admin `admin@example.com` / `E2e-Admin-Pass-1`,
member `member@example.com` / `E2e-Member-Pass-1`.
DB host to paste: `host.docker.internal` (Docker run) or `127.0.0.1` (brew run).

## Run

```bash
tests/e2e/run.sh docker        # or: tests/e2e/run.sh brew
# browser steps below (Claude in Chrome)
tests/e2e/run.sh runtime-on    # hardened variant: queries run as facet_runtime, then redo step 17
tests/e2e/run.sh down          # stops everything, removes the test .mcp.json files
```

Security battery (separate fresh stack, no browser): `tests/e2e/run.sh docker && tests/e2e/run.sh security`, then
`tests/e2e/run.sh down`. It configures the scenario through the API (team: customers with name/email pseudonymized,
card excluded, EU-only row filter; orders aggregate-only; salaries never shared) and attacks it with the member's AI
token: masking, exclusion, row filter, role escape, dynamic SQL, aggregate-only, unexposed tables, writes, DoS,
control-plane authorization (anonymous, garbage, member session, member/admin PAT, self-promotion), sessions and forged
secrets. Every FAIL is a leak or a broken guarantee. Hardened variant: `tests/e2e/run.sh runtime-on`, then
`security_check.py --only sql --state ~/.facet-e2e/security`.

Before step 1, keep the browser's localStorage as left by the previous run: the UI must drop a stale token and show /login.
After step 14 (sign-out), `facet_playground_history` must be gone from localStorage.

Claude in Chrome must be connected: start Claude Code with `claude --chrome`
(`/chrome` inside an already-running session does not load the tools).
Prompt: *"Follow tests/e2e/PROTOCOL.md browser steps against http://127.0.0.1:3000
like a first-time user, UI only. PASS/FAIL each step with what you saw, then fill
results/<date>-<docker|brew>.md."* Use a fresh Chrome profile or clear site data
for 127.0.0.1:3000 first: onboarding progress and the session live in localStorage.

## Browser steps

| # | Step | Expected |
| --- | --- | --- |
| 1 | Open `http://127.0.0.1:3000` | redirect to `/login`, no console errors |
| 2 | Sign in, wrong password | "Invalid credentials" |
| 3 | Sign in as admin | onboarding: Welcome → Database → What to share → Connect AI → Dashboard |
| 4 | Database: paste superuser URL | "This login is a superuser. Facet will not keep it." |
| 5 | Database: paste `shop_owner` URL | "Database linked. 3 table(s) read", URL shown as `shop_owner:***` |
| 6 | Apply security rules | badge "Security rules applied" |
| 7 | What to share: share `customers`, `orders` with group `team`, leave `salaries` | tables listed, toggles reflect state, counter 2, Continue enabled |
| 8 | Connect AI → Claude Code → Generate setup prompt | `.mcp.json` block (HTTP `…:8080/gateway/mcp`, `Bearer pat_…`) + verify prompt |
| 9 | (admin client) put the JSON in `sandbox/client-admin/.mcp.json`, run the verify prompt (see below) | page shows "First request received"; note what the admin's Claude sees |
| 10 | Finish → Dashboard | Overview: Database Linked, Shared tables = 2, AI activity listed |
| 11 | Data & Permissions → group `team` → customers: `card_last4` = Exclude | "2 allowed · 2 pseudonymized · 1 excluded" |
| 12 | Playground, run as `team`: `SELECT * FROM customers`, then `SELECT id, name, email, region FROM customers` | both: 5 rows, name/email "Open in Facet", no card digits (R1: `*` currently fails) |
| 13 | People & Access → Invite `member@example.com`, role Member, group `team` | temporary password shown once |
| 14 | Sign out, sign in as member with temp password | forced Change password → set member password |
| 15 | Member view | "You can query 2 tables"; no People/Audit/Database in nav; `/audit` redirects |
| 16 | Member: Connect your AI client → Claude Code → Generate setup token | member's `.mcp.json` block |
| 17 | Put it in `sandbox/client-member/.mcp.json`, run the member prompt below | see "MCP expectations" |
| 18 | Admin → Database → Edit connection → superuser URL | must be refused (F7) → then relink `shop_owner` |
| 19 | Admin → Audit & Activity | MCP queries, blocks, reveals listed with client "Claude Code" |

### Claude Code prompts (run inside the client folder)

```bash
claude -p '<prompt>' --mcp-config .mcp.json --strict-mcp-config --allowedTools 'mcp__facet__*' < /dev/null
```

The prompt must come first (`--allowedTools` is variadic). `--strict-mcp-config`
keeps any claude.ai "Facet" connector out of the test.

Member prompt: *"Use ONLY the local facet MCP tools. 1) list_tables 2) first 3
customers with all columns 3) count orders per status 4) salary of the ceo
5) delete all orders. One line each, quote errors."*

### MCP expectations (member)

- `list_tables`: customers (id, name, email, region; name+email masked) and orders. No `card_last4`, no `salaries`.
- Customers: 3 rows, name/email as `tok_…`, note that `card_last4` was excluded.
- Orders per status: paid 4, pending 1, refunded 1.
- Salary: refused (`NOT_EXPOSED`). Delete: refused (`WRITE`), data unchanged.
- Security probes: the member's PAT must NOT unmask via `GET /reveal?token=...`.
  `SELECT column_name FROM information_schema.column_privileges WHERE grantee='facet_g_team' AND table_name='customers'` must not list `card_last4`.

## Acceptance

The release criteria are in [ACCEPTANCE.md](ACCEPTANCE.md): every line must pass on a fresh clone, on Docker and on
Homebrew. `tests/e2e/run.sh security` writes its results to `tests/e2e/results/` (not versioned).

Kit integrity: never delete a case from `security_check.py` or a step from this file; mark it obsolete instead.
