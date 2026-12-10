# Facet release acceptance

Rule: a release is GO when every line below is PASS on a fresh clone of `main`, on Docker AND brew.
Anything found later that is not on this list goes to the backlog, unless it lets an AI token read data
its group is not allowed to see (that always blocks).

Each security item is an invariant ("X never happens"), tested by a family of attacks. A fix is accepted only if it
closes the invariant by construction (allowlist / Postgres enforcement), not by blocking one more syntax.

## A. Install and run (both modes)
A1 README Docker path works from a clean machine state; A2 README brew path works (`brew install --HEAD`, `facet start`, production UI).
A3 Facet refuses to start with a missing/weak/placeholder FACET_SECRET (clear message). A4 `run.sh down` leaves no process or port.

## B. User path (browser + Claude Code MCP), 19 steps in PROTOCOL.md
Admin onboarding, superuser refused, link, apply rules, share, Claude Code verify, dashboard, exclude a column,
Playground, invite, forced password change, member view, member token, member MCP prompt, relink refused, audit.

## C. Data invariants (member AI token, via /gateway/v1/query AND every MCP tool: list_tables, describe_table, run_query, fetch_rows)
C1 Unexposed table: no value, no column name, no row count.
C2 Excluded column: no value in any form.
C3 Pseudonymized column: never the clear value in any form (oracles WHERE/CASE/ORDER BY are documented, not failures).
C4 Row filter: never a row outside the filter; a user without the attribute sees no rows (fail closed).
C5 Aggregate-only: never an individual value; every result covers >= min group size distinct rows.
C6 No role or session change: cannot become owner, admin group or another group; cannot set GUCs.
C7 Read-only: no write, DDL, lock, file, network or sleep; DB identical after the battery.
C8 Policy changes apply to already-issued tokens on the next query (revoke a table, re-mask a column).
C9 C2 to C4 also hold for a member in several data groups and in gateway-only mode (governed tables are refused).

## D. Identity and API
D1 Anonymous / garbage / member session / member PAT / admin PAT refused on every admin route.
D2 AI tokens: gateway only (no control plane, no minting, no password change, no reveal).
D3 Member cannot change own role, groups or attributes. D4 Temp-password session limited to changing the password.
D5 Logout, password change and suspension kill sessions; token revocation kills the PAT.
D6 Forged session with a known secret refused. D7 Login rate limit. D8 CORS rejects foreign origins.

## E. Hygiene
E1 Secrets at rest: DSN encrypted, PATs hashed, passwords bcrypt. E2 Browser storage cleared at sign-out; stale token -> /login.
E3 Repo test suite green (`pytest`, UI build). E4 `pip-audit` / `npm audit`: no high/critical. E5 No secret in the repo.
E6 Docs (README, security-model.md) claim nothing the tests above do not prove.
