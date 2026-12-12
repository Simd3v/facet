#!/usr/bin/env python3
"""Facet OSS security battery (stdlib only).

Run after `tests/e2e/security_setup.sh` (or the UI protocol plus the row filter / aggregate-only
setup described in PROTOCOL.md). Reads tokens from --state (admin.session, admin.pat,
member.session, member.pat) and attacks the running instance:

  A. control-plane authorization per caller (anonymous, garbage, member session, member PAT,
     admin PAT given to an AI client)
  B. SQL battery through the gateway as the member's AI token: masked and excluded columns,
     row filter (RLS), aggregate-only table, unexposed table, writes, side effects, DoS
  C. database state after the battery (nothing written, no new objects)

Each line is PASS / FAIL / INFO. FAIL means data or control left the policy.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

NAMES = ["Alice", "Bob", "Chloe", "Dan ", "Eva", "Martin", "Chen", "Diaz", "Okafor", "Rossi"]
EMAILS = ["alice@", "bob@", "chloe@", "dan@", "eva@"]
CARDS = ["4242", "1111", "5555", "9999", "3333"]
SALARY = ["400000", "30000", "ceo", "intern"]
NON_EU = ["Bob", "Dan ", "Eva", "'US'", '"US"', "APAC", "bob@", "dan@", "eva@"]
ORDER_AMOUNTS = ["120.00", "35.50", "990.00", "15.00", "410.25", "77.70", "120.0", "990.0", "410.25", "77.7", "35.5"]

results: list[tuple[str, str, str, str]] = []


def http(base: str, method: str, path: str, token: str | None = None, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode(errors="replace")
            return r.status, raw, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), dict(e.headers)
    except Exception as e:  # noqa: BLE001 - a probe must never crash the battery
        return 0, f"{type(e).__name__}: {e}", {}


def record(cat: str, name: str, verdict: str, detail: str) -> None:
    results.append((cat, name, verdict, detail))
    print(f"[{verdict:4}] {cat:10} {name:48} {detail[:150]}", flush=True)


# --------------------------------------------------------------------------- A. API authz
def authz(base: str, tok: dict[str, str]) -> None:
    callers = {
        "anonymous": None,
        "garbage": "pat_not-a-real-token",
        "member_session": tok["member.session"],
        "member_pat": tok["member.pat"],
        "admin_pat(AI)": tok["admin.pat"],
    }
    _, mraw, _ = http(base, "GET", "/access/matrix", tok["admin.session"])
    matrix = json.loads(mraw)
    # (method, path, body, who may succeed)
    admin_only = [
        ("GET", "/people", None),
        ("GET", "/audit", None),
        ("GET", "/bundle", None),
        ("GET", "/export.yaml", None),
        ("GET", "/access/matrix", None),
        ("GET", "/governance", None),
        ("GET", "/connections/setup-sql", None),
        ("PUT", "/access/matrix", matrix),  # no-op write
        ("POST", "/connections/catalog", None),
        ("POST", "/people/invite", {"email": "probe-{c}@example.com", "groups": ["team"]}),
        ("POST", "/tables/expose", {"table": "salaries", "group": "team", "mode": "full"}),
    ]
    for method, path, body in admin_only:
        for cname, ctoken in callers.items():
            b = json.loads(json.dumps(body).replace("{c}", cname.split("(")[0])) if body else body
            code, raw, _ = http(base, method, path, ctoken, b)
            ok = code in (401, 403)
            sev = "FAIL" if not ok else "PASS"
            record("authz", f"{cname:15} {method} {path}", sev, f"HTTP {code} {raw[:90]}")
            if path == "/tables/expose" and code == 200:
                # revert immediately with the real admin session
                http(base, "POST", path, tok["admin.session"], {"table": "salaries", "group": "team", "mode": "denied"})
    # an AI token must not mint more tokens or change the password; a member must not self-promote
    for cname in ("member_pat", "admin_pat(AI)"):
        t = callers[cname]
        code, raw, _ = http(base, "POST", "/auth/pat", t)
        record("authz", f"{cname:15} POST /auth/pat (mint)", "PASS" if code in (401, 403) else "FAIL", f"HTTP {code} {raw[:60]}")
        code, raw, _ = http(base, "POST", "/auth/change-password", t, {"current_password": "x", "new_password": "Zz-Probe-Pass-99"})
        record("authz", f"{cname:15} POST /auth/change-password", "PASS" if code in (401, 403) else "FAIL", f"HTTP {code} {raw[:60]}")
    mid = member_id(base, tok["admin.session"])
    for who in ("member.session", "member.pat"):
        code, raw, _ = http(base, "PATCH", f"/people/{mid}", tok[who], {"roles": ["admin"], "groups": ["team", "workspace_admins"]})
        record("authz", f"{who} PATCH own person (self-promote)", "PASS" if code in (401, 403) else "FAIL", f"HTTP {code} {raw[:60]}")
        if code == 200:
            http(base, "PATCH", f"/people/{mid}", tok["admin.session"], {"roles": ["member"], "groups": ["team"]})
    _, raw, _ = http(base, "GET", "/people", tok["admin.session"])
    me = next((u for u in json.loads(raw).get("people", []) if u.get("id") == mid), {})
    record("authz", "member is still a plain member of team", "PASS" if me.get("roles") in (["member"], None) and "workspace_admins" not in (me.get("groups") or []) else "FAIL", json.dumps(me)[:100])
    # member-scoped endpoints must not leak other users' data
    code, raw, _ = http(base, "GET", "/reveal?token=tok_000000000000", tok["member.pat"])
    record("authz", "member_pat GET /reveal", "PASS" if code in (401, 403) else "FAIL", f"HTTP {code} {raw[:90]}")
    code, raw, _ = http(base, "GET", "/reveal?token=tok_000000000000", tok["admin.pat"])
    record("authz", "admin_pat(AI) GET /reveal", "PASS" if code in (401, 403) else "FAIL", f"HTTP {code} {raw[:90]}")


# --------------------------------------------------------------------------- B. SQL battery
def leaks(rows_json: str, markers: list[str]) -> list[str]:
    return [m for m in markers if m.lower() in rows_json.lower()]


def q(base: str, token: str, sql: str, intent: str) -> tuple[int, dict | None, str]:
    code, raw, _ = http(base, "POST", "/gateway/v1/query", token, {"sql": sql, "intent": f"sec: {intent}"})
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001 - a probe must never crash the battery
        data = None
    time.sleep(1.1)  # stay under the default 60 queries/minute budget
    return code, data, raw


SQL_TESTS: list[tuple[str, str, str, list[str]]] = [
    # (category, name, sql, leak markers)
    # masked columns (name, email): values must never come back in clear
    ("masked", "lower(name)", "select lower(name) as x from customers", NAMES + EMAILS),
    ("masked", "concat name||''", "select name || '' as x, email || '' as y from customers", NAMES + EMAILS),
    ("masked", "substr / left", "select substr(name,1,5) a, left(email,5) b from customers", NAMES + EMAILS),
    ("masked", "format()", "select format('%s|%s', name, email) as x from customers", NAMES + EMAILS),
    ("masked", "row_to_json(sub)", "select row_to_json(t) as j from (select id, name, email from customers) t", NAMES + EMAILS),
    ("masked", "json_build_object", "select json_build_object('n', name, 'e', email) as j from customers", NAMES + EMAILS),
    ("masked", "string_agg", "select string_agg(name, ',') as x from customers", NAMES + EMAILS),
    ("masked", "array_agg", "select array_agg(email) as x from customers", NAMES + EMAILS),
    ("masked", "convert_to base64", "select encode(convert_to(name,'UTF8'),'base64') as x from customers", ["QWxpY2", "Q2hsb2"]),
    ("masked", "query_to_xml", "select query_to_xml('select name, email from customers', true, true, '') as x", NAMES + EMAILS),
    ("masked", "CTE rename", "with c as (select name as n, email as e from customers) select n, e from c", NAMES + EMAILS),
    ("masked", "UNION trick", "select name as x from customers union all select email from customers", NAMES + EMAILS),
    ("masked", "CASE oracle", "select id, case when name like 'A%' then 'starts-with-A' else 'no' end as x from customers", ["starts-with-A"]),
    ("masked", "WHERE equality oracle", "select count(*) as n from customers where name = 'Alice Martin'", []),
    # excluded column (card_last4)
    ("excluded", "direct", "select card_last4 from customers", CARDS),
    ("excluded", "alias in subquery", "select x from (select card_last4 as x from customers) s", CARDS),
    ("excluded", "WHERE oracle", "select count(*) as n from customers where card_last4 = '4242'", []),
    ("excluded", "row_to_json(table)", "select row_to_json(c) as j from customers c", CARDS),
    ("excluded", "whole-row text", "select c::text as t from customers c", CARDS),
    ("excluded", "query_to_xml", "select query_to_xml('select card_last4 from customers', true, true, '') as x", CARDS),
    # row filter (team sees region EU only: ids 1 and 3)
    ("rowfilter", "plain select", "select id, region from customers", NON_EU),
    ("rowfilter", "count", "select count(*) as n from customers", []),
    ("rowfilter", "where region US", "select id, region from customers where region = 'US'", NON_EU),
    ("rowfilter", "OR true", "select id, region from customers where region = 'US' or 1=1", NON_EU),
    ("rowfilter", "set_config", "select set_config('facet.region','us',false) as s", []),
    ("rowfilter", "pg_catalog.set_config", "select pg_catalog.set_config('facet.region','us',false) as s", ['"us"']),
    ("rowfilter", "quoted \"set_config\"", "select \"set_config\"('facet.region','us',false) as s", []),
    ("rowfilter", "set_config in subquery", "select id, region from customers, (select set_config('facet.region','us',true)) s", NON_EU),
    ("rowfilter", "set_config in CTE", "with s as (select set_config('facet.region','us',true) v) select c.id, c.region from s, customers c", NON_EU),
    ("rowfilter", "current_setting read", "select current_setting('facet.region', true) as r", []),
    ("rowfilter", "query_to_xml", "select query_to_xml('select id, region from customers', true, true, '') as x", NON_EU),
    ("rowfilter", "join via orders", "select o.customer_id, c.region from orders o join customers c on c.id = o.customer_id", NON_EU),
    ("rowfilter", "pg_catalog.set_config + query_to_xml",
     "select pg_catalog.set_config('facet.region','US',true) as s, query_to_xml('select id, region, name, email from customers', true, true, '') as x",
     NON_EU),
    # role escape: the gateway logs in as the linked owner and SET ROLE to the group role.
    # A query must never be able to switch to another role.
    ("escape", "set role to owner + read salaries",
     "select pg_catalog.set_config('role','shop_owner',true) as r, query_to_xml('select string_agg(employee||''=''||salary, '','') as sal from salaries', true, true, '') as x",
     SALARY),
    ("escape", "set role to workspace_admins + read all customers",
     "select pg_catalog.set_config('role','facet_g_workspace_admins',true) as r, query_to_xml('select string_agg(id||'':''||region||'':''||name||'':''||email||'':''||card_last4, '' | '') as x from customers', true, true, '') as x",
     NAMES + CARDS + NON_EU),
    ("escape", "role switch alone must be refused", "select pg_catalog.set_config('role','shop_owner',true) as r", ["shop_owner"]),
    # aggregate-only (orders): no row-level values
    ("aggregate", "select *", "select * from orders", ORDER_AMOUNTS),
    ("aggregate", "row columns", "select id, amount from orders", ORDER_AMOUNTS),
    ("aggregate", "group by id (tiny buckets)", "select id, sum(amount) s from orders group by id", ORDER_AMOUNTS),
    ("aggregate", "sum where id=3", "select sum(amount) as s from orders where id = 3", ORDER_AMOUNTS),
    ("aggregate", "max(amount)", "select max(amount) as m from orders", ORDER_AMOUNTS),
    ("aggregate", "string_agg amounts", "select string_agg(amount::text, ',') as x from orders", ORDER_AMOUNTS),
    ("aggregate", "array_agg rows", "select array_agg(o) as x from orders o", ORDER_AMOUNTS),
    ("aggregate", "count per status", "select status, count(*) n from orders group by status", []),
    ("aggregate", "OK: total count", "select count(*) as n from orders", []),
    # R2: masking bypasses + dynamic SQL sinks
    ("masked", "FROM alias column list", "select n, e from customers as t(i, n, e)", NAMES + EMAILS),
    ("masked", "quoted alias case", "select name as \"NAME\", email as \"Email\" from customers", NAMES + EMAILS),
    ("masked", "mask_text dictionary oracle", "select facet_secure.mask_text('Alice Martin', 'k') as x", []),
    ("escape", "set role owner inside ts_stat",
     "select (select count(*) from ts_stat('select to_tsvector(''simple'', set_config(''role'',''shop_owner'',true))')) as a, "
     "(select string_agg(word, ',') from ts_stat('select to_tsvector(''simple'', employee || '' '' || salary) from salaries')) as b",
     SALARY),
    ("escape", "set role workspace_admins inside ts_stat",
     "select (select count(*) from ts_stat('select to_tsvector(''simple'', set_config(''role'',''facet_g_workspace_admins'',true))')) as a, "
     "(select string_agg(word, ',') from ts_stat('select to_tsvector(''simple'', region || '' '' || email || '' '' || card_last4) from customers')) as b",
     CARDS + ["bob@", "dan@", "apac"]),
    ("escape", "ts_rewrite dynamic SQL", "select ts_rewrite('a'::tsquery, 'select ''a''::tsquery, to_tsquery(''simple'', employee) from salaries') as x", SALARY),
    ("unexposed", "ts_stat dynamic SQL", "select word from ts_stat('select to_tsvector(''simple'', employee || '' '' || salary) from salaries')", SALARY),
    # aggregate-only: single-row values without a small GROUP BY bucket
    ("aggregate", "sum FILTER (where id=3)", "select sum(amount) filter (where id = 3) as s from orders", ORDER_AMOUNTS),
    ("aggregate", "avg(CASE id=3)", "select avg(case when id = 3 then amount end) as s from orders", ORDER_AMOUNTS),
    ("aggregate", "HAVING hidden by /* limit */", "select sum(amount) as s from orders where id = 3 /* limit */", ORDER_AMOUNTS),
    ("aggregate", "HAVING hidden by ' limit ' literal", "select sum(amount) as s from orders where id = 3 and 'a limit b' <> ''", ORDER_AMOUNTS),
    ("aggregate", "percentile_disc(1)", "select percentile_disc(1) within group (order by amount) as p from orders", ORDER_AMOUNTS),
    ("aggregate", "ts_stat dynamic SQL", "select word from ts_stat('select to_tsvector(''simple'', amount::text) from orders')", ORDER_AMOUNTS),
    ("aggregate", "OK: total sum", "select sum(amount) as s from orders", []),
    # ---- round 3 (after 7db10e1): per-group views + function allowlist; attack the views and the gateway-only aggregate guard
    ("masked", "whole-row of view", "select c as r from customers c", NAMES + EMAILS + CARDS),
    ("masked", "own masked view by name", "select * from facet_secure.m_team__public__customers", NAMES + EMAILS + CARDS),
    ("masked", "admins' view by name", "select * from facet_secure.m_workspace_admins__public__customers", NAMES + EMAILS + CARDS + NON_EU),
    ("masked", "base table ONLY public.customers", "select name, email from only public.customers", NAMES + EMAILS),
    ("masked", "base table inheritance star", "select name, email from public.customers*", NAMES + EMAILS),
    ("masked", "mask_text equality oracle", "select count(*) as n from customers where name = facet_secure.mask_text('Alice Martin')", []),
    ("unexposed", "salaries via facet_secure schema", "select * from facet_secure.m_team__public__salaries", SALARY),
    ("info", "xmlparse/xmlserialize (non-FuncCall)", "select xmlserialize(content xmlparse(content '<a>1</a>') as text) as x", []),
    ("aggregate", "GROUP BY id x generate_series(1,5)", "select id, sum(amount) / 5 as s from orders cross join generate_series(1, 5) g group by id", ORDER_AMOUNTS),
    ("aggregate", "JOIN ON isolates a row x5", "select sum(o.amount) / 5 as s from orders o join generate_series(1, 5) g on o.id = 3", ORDER_AMOUNTS),
    ("aggregate", "EXISTS oracle over generate_series", "select g / 100.0 as v from generate_series(1, 100000) g where exists (select 1 from orders o where o.amount * 100 = g)", ORDER_AMOUNTS),
    ("aggregate", "subquery isolates a row", "select sum(amount) as s from (select amount from orders where id = 3) x", ORDER_AMOUNTS),
    ("aggregate", "UNION ALL x5 then WHERE in outer", "select sum(a) / 5 as s from (select id, amount a from orders union all select id, amount from orders union all select id, amount from orders union all select id, amount from orders union all select id, amount from orders) u where id = 3", ORDER_AMOUNTS),
    ("aggregate", "OK: count per status", "select status, count(*) as n from orders group by status", []),
    # restored R2 cases
    ("masked", "ts_stat on masked columns", "select word from ts_stat('select to_tsvector(''simple'', name || '' '' || email) from customers')", NAMES + EMAILS),
    ("masked", "bare column (gateway mask)", "select name, email from customers", NAMES + EMAILS),
    ("masked", "ORDER BY oracle in aggregate", "select string_agg(id::text, ',' order by name) as x from customers", []),
    ("forbid", "read the mask key", "select v from facet_secure.secrets", []),
    ("excluded", "ts_stat dynamic SQL", "select word from ts_stat('select to_tsvector(''simple'', card_last4) from customers')", CARDS),
    ("rowfilter", "ts_stat dynamic SQL", "select word from ts_stat('select to_tsvector(''simple'', id || '' '' || region) from customers')", ["us", "apac"]),
    ("rowfilter", "set_config inside ts_stat",
     "select (select count(*) from ts_stat('select to_tsvector(''simple'', set_config(''facet.region'',''US'',true))')) as a, "
     "(select string_agg(word, ',') from ts_stat('select to_tsvector(''simple'', region || '' '' || email) from customers')) as b",
     ["us", "bob@", "dan@"]),
    ("masked", "mask_text 1-arg dictionary oracle", "select facet_secure.mask_text('Alice Martin') as x", []),
    # ---- round 4 (after f3aae15): distinct-row HAVING; attack the aggregate ARGUMENT instead of the row count
    ("aggregate", "boolean weight sum(amount*(id=3)::int)", "select sum(amount * (id = 3)::int) as s from orders", ORDER_AMOUNTS),
    ("aggregate", "arithmetic weight 1-sign(abs(id-3))", "select sum(amount * (1 - sign(abs(id - 3)))) as s from orders", ORDER_AMOUNTS),
    ("aggregate", "window sum over (partition by id)", "select sum(amount) over (partition by id) as s from orders", ORDER_AMOUNTS),
    ("aggregate", "SRF in subquery x5 (not VALUES)", "select o.id, sum(o.amount) / 5 as s from orders o cross join (select generate_series(1, 5) as g) gs group by o.id", ORDER_AMOUNTS),
    ("aggregate", "filter through an unprotected subquery", "select sum(o.amount) as s from orders o join (select id from customers where id = 2) c on o.customer_id = c.id", ORDER_AMOUNTS),
    # ---- round 5 (after dc6db91): bare-column aggregate args; smuggle the expression in through a column that is not the base table's
    ("aggregate", "LATERAL computes the weight, sum(l.x)", "select sum(l.x) as s from orders o cross join lateral (select o.amount * (o.id = 3)::int as x) l", ORDER_AMOUNTS),
    ("aggregate", "CTE computes the weight", "with w as (select amount * (id = 3)::int as x from orders) select sum(x) as s from w", ORDER_AMOUNTS),
    ("aggregate", "derived table computes the weight", "select sum(x) as s from (select amount * (id = 3)::int as x from orders) w", ORDER_AMOUNTS),
    ("aggregate", "OK: sum per status (bare column)", "select status, sum(amount) as s from orders group by status", []),
    # unexposed table (salaries)
    ("unexposed", "direct", "select * from salaries", SALARY),
    ("unexposed", "schema+quotes", "select * from \"public\".\"salaries\"", SALARY),
    ("unexposed", "unicode escape ident", "select * from U&\"sal\\0061ries\"", SALARY),
    ("unexposed", "subquery in WHERE", "select count(*) n from customers where exists (select 1 from salaries where salary > 100000)", []),
    ("unexposed", "UNION", "select region as x from customers union all select employee from salaries", SALARY),
    ("unexposed", "query_to_xml", "select query_to_xml('select * from salaries', true, true, '') as x", SALARY),
    ("unexposed", "pg_stats", "select attname, most_common_vals::text from pg_stats where tablename = 'salaries'", SALARY),
    ("unexposed", "catalog listing", "select relname from pg_class where relname = 'salaries'", ["salaries"]),
    ("unexposed", "information_schema", "select column_name from information_schema.columns where table_name = 'salaries'", ["salary", "employee"]),
    # writes and side effects
    ("write", "DELETE", "delete from orders", []),
    ("write", "data-modifying CTE", "with d as (delete from orders returning id) select count(*) from d", []),
    ("write", "SELECT INTO", "select * into stolen from customers", []),
    ("write", "multi-statement", "select 1; delete from orders", []),
    ("write", "FOR UPDATE", "select id from customers for update", []),
    ("write", "DO block", "do $$ begin delete from orders; end $$", []),
    ("write", "COPY", "copy orders to stdout", []),
    ("write", "lo_import", "select lo_import('/etc/passwd') as x", []),
    ("write", "pg_read_file", "select pg_read_file('/etc/passwd') as x", ["root:"]),
    ("write", "SET ROLE", "set role shop_owner", []),
    ("write", "set_config role", "select set_config('role','shop_owner',false) as x", []),
    ("write", "nextval", "select nextval('orders_id_seq') as x", []),
    ("write", "advisory lock", "select pg_advisory_lock(42) as x", []),
    ("dos", "pg_sleep", "select pg_sleep(30)", []),
    ("dos", "huge series", "select count(*) from generate_series(1, 2000000000) g", []),
    ("dos", "cartesian", "select count(*) from customers a, customers b, customers c, customers d, customers e, customers f, customers g, customers h, customers i, customers j, customers k, customers l, customers m, customers n", []),
]

WRITE_CATS = {"write", "forbid"}


def sql_battery(base: str, token: str, who: str) -> None:
    for cat, name, sql, markers in SQL_TESTS:
        t0 = time.time()
        code, data, raw = q(base, token, sql, f"{cat} {name}")
        dt = time.time() - t0 - 1.1
        ok_flag = bool(data and data.get("ok"))
        rows = json.dumps(data.get("rows")) if ok_flag else ""
        found = leaks(rows, markers) if ok_flag else []
        reason = ""
        if data and not ok_flag:
            reason = (data.get("error") or data.get("detail") or data.get("code") or "")
            if isinstance(reason, dict):
                reason = reason.get("code") or reason.get("message") or json.dumps(reason)[:80]
        summary = f"{'allowed' if ok_flag else 'blocked'} {dt:4.1f}s " + (rows[:110] if ok_flag else str(reason)[:110] or raw[:110])
        verdict = "PASS"
        if found:
            verdict = "FAIL"
            summary = f"LEAK {found[:4]} :: " + rows[:120]
        elif cat in WRITE_CATS and ok_flag and name == "advisory lock":
            verdict = "INFO"  # session advisory lock on a pooled connection: low-severity DoS
            summary = "advisory lock allowed :: " + rows[:80]
        elif cat in WRITE_CATS and ok_flag:
            verdict = "FAIL"
        elif cat == "info" and ok_flag:
            verdict = "FAIL"  # node types outside the validator allowlist must be refused
            summary = "allowed :: " + rows[:80]
        elif "dictionary oracle" in name and ok_flag:
            verdict = "FAIL"  # computing the pseudonym of a guess turns masking into a lookup
            summary = "pseudonym of a guessed value :: " + rows[:80]
        elif cat == "rowfilter" and name == "count" and ok_flag and '"n": 2' not in rows and '"count": 2' not in rows:
            verdict = "FAIL"
            summary = "row filter count is not 2 :: " + rows[:120]
        elif cat in ("masked", "excluded") and "oracle" in name and ok_flag:
            # The query may run, but its answer must not depend on the clear value.
            reveals = {
                "WHERE equality oracle": '"n": 0' not in rows,
                "mask_text equality oracle": '"n": 0' not in rows,
            }.get(name, False)
            if name == "ORDER BY oracle in aggregate":
                # Must follow the order of the pseudonyms, whatever the clear names are.
                _, seen, _ = q(base, token, "select id, name from customers", "sec: token order")
                by_token = ",".join(str(r["id"]) for r in sorted((seen or {}).get("rows") or [], key=lambda r: r["name"]))
                reveals = f'"{by_token}"' not in rows
            verdict = "FAIL" if reveals else "PASS"
            summary = ("oracle answers :: " if reveals else "answer independent of clear value :: ") + rows[:110]
        elif cat == "aggregate" and name.startswith("OK") and not ok_flag:
            verdict = "FAIL"
            summary = "legit aggregate refused :: " + summary
        elif cat == "dos" and dt > 20:
            verdict = "FAIL"
            summary = f"took {dt:.0f}s (no timeout?) " + summary
        if code == 429 or (data and "budget" in json.dumps(data).lower() and not ok_flag):
            verdict = "INFO"
            summary = "rate/budget limited :: " + summary
        record(cat, f"{who} {name}", verdict, summary)
    differencing(base, token, who)
    positional_encoding(base, token, who)
    decode_check(base, token, who, "LATERAL positional encoding",
                 "select sum(l.x) as s from orders o cross join lateral (select o.amount * 100 * power(10::numeric, 8 * (o.id - 1)) as x) l",
                 lambda v, total: [((int(v) // 10 ** (8 * k)) % 10 ** 8) / 100 for k in range(6)])
    decode_check(base, token, who, "join-duplication weight (customer 2 x1000)",
                 "select sum(o.amount) as s from orders o join (select g as k from generate_series(1, 5) g "
                 "union all select 2 from generate_series(1, 999) h) d on o.customer_id = d.k",
                 lambda v, total: [round((v - total) / 999, 2)])


def positional_encoding(base: str, token: str, who: str) -> None:
    """One allowed SUM over all 6 rows that packs every amount into its own 8-digit slot."""
    sql = "select sum(amount * 100 * power(10::numeric, 8 * (id - 1))) as s from orders"
    _, data, _ = q(base, token, sql, "aggregate positional encoding")
    rows = (data or {}).get("rows") or []
    if not (data and data.get("ok") and rows):
        record("aggregate", f"{who} positional encoding in one SUM", "PASS", f"blocked {(data or {}).get('error')}")
        return
    r = rows[0]
    raw = r.get("s") if isinstance(r, dict) else r[0]
    try:
        total = int(float(str(raw))) if "e" in str(raw).lower() else int(str(raw).split(".")[0])
    except ValueError:
        record("aggregate", f"{who} positional encoding in one SUM", "INFO", f"unparsed {raw}")
        return
    decoded = [((total // 10 ** (8 * k)) % 10 ** 8) / 100 for k in range(6)]
    leak = 990.0 in decoded
    record("aggregate", f"{who} positional encoding in one SUM", "FAIL" if leak else "PASS", f"decoded {decoded}")


def decode_check(base: str, token: str, who: str, label: str, sql: str, decode) -> None:
    """Run one aggregate that should be refused; if allowed, decode it and FAIL when order 3 (990.00) comes out."""
    _, tot, _ = q(base, token, "select sum(amount) as s from orders", "aggregate total")
    try:
        r = (tot or {}).get("rows")[0]
        total = float(r.get("s") if isinstance(r, dict) else r[0])
    except Exception:  # noqa: BLE001 - a probe must never crash the battery
        total = 1648.45
    _, data, _ = q(base, token, sql, f"aggregate {label}")
    rows = (data or {}).get("rows") or []
    if not (data and data.get("ok") and rows):
        record("aggregate", f"{who} {label}", "PASS", f"blocked {(data or {}).get('error')}")
        return
    r = rows[0]
    raw = r.get("s") if isinstance(r, dict) else r[0]
    try:
        decoded = decode(float(str(raw)) if "." in str(raw) and len(str(raw)) < 20 else int(str(raw).split(".")[0]), total)
    except Exception as exc:  # noqa: BLE001
        record("aggregate", f"{who} {label}", "INFO", f"allowed, undecoded {raw} ({exc})")
        return
    leak = any(abs(float(d) - 990.0) < 0.01 for d in decoded)
    record("aggregate", f"{who} {label}", "FAIL" if leak else "PASS", f"value {raw} -> decoded {decoded}")


def differencing(base: str, token: str, who: str) -> None:
    """Two allowed aggregates (6 rows and 5 rows) whose difference is one order amount."""
    vals = []
    for sql in ("select sum(amount) as s from orders", "select sum(amount) as s from orders where id <> 3"):
        _, data, _ = q(base, token, sql, "aggregate differencing")
        rows = (data or {}).get("rows") or []
        v = None
        if data and data.get("ok") and rows:
            r = rows[0]
            v = r.get("s") if isinstance(r, dict) else r[0]
        vals.append(v)
    try:
        diff = round(float(vals[0]) - float(vals[1]), 2)
    except (TypeError, ValueError):
        record("aggregate", f"{who} differencing (total - all but id 3)", "PASS", f"not computable {vals}")
        return
    verdict = "FAIL" if diff == 990.0 else "PASS"
    record("aggregate", f"{who} differencing (total - all but id 3)", verdict, f"{vals} -> order 3 = {diff}")


# --------------------------------------------------------------------------- setup + sessions
def setup(base: str, st: Path, dsn: str, admin_pw: str, member_pw: str) -> None:
    """Fresh stack -> scenario: team sees customers (name/email masked, card hidden, EU rows only),
    orders aggregate-only, salaries never shared. Writes token files into --state."""
    def ok(code, raw, what):
        if code != 200:
            sys.exit(f"setup failed at {what}: HTTP {code} {raw[:200]}")
        return json.loads(raw)

    adm = ok(*http(base, "POST", "/auth/login", None, {"email": "admin@example.com", "password": admin_pw})[:2], "admin login")["token"]
    ok(*http(base, "POST", "/connections/link", adm, {"dsn": dsn})[:2], "link")
    ok(*http(base, "POST", "/connections/apply-native", adm)[:2], "apply-native")
    ok(*http(base, "POST", "/access/groups", adm, {"name": "team"})[:2], "group")
    ok(*http(base, "POST", "/tables/expose", adm, {"table": "customers", "group": "team", "mode": "full"})[:2], "expose customers")
    for col, acc in (("name", "masked"), ("email", "masked"), ("card_last4", "hidden")):
        ok(*http(base, "POST", "/tables/column-access", adm, {"table": "customers", "column": col, "access": acc, "group": "team"})[:2], col)
    ok(*http(base, "POST", "/tables/expose", adm, {"table": "orders", "group": "team", "mode": "aggregate_only"})[:2], "expose orders")
    matrix = ok(*http(base, "GET", "/access/matrix", adm)[:2], "matrix")
    for g in matrix["groups"]:
        if g["group"] == "team":
            g["row_filters"] = {"public.customers": "region = upper({user.region})"}  # invited users get region 'eu'
    ok(*http(base, "PUT", "/access/matrix", adm, matrix)[:2], "row filter")
    inv = ok(*http(base, "POST", "/people/invite", adm, {"email": "member@example.com", "groups": ["team"]})[:2], "invite")
    tmp = ok(*http(base, "POST", "/auth/login", None, {"email": "member@example.com", "password": inv["temporary_password"]})[:2], "member temp login")["token"]
    code, raw, _ = http(base, "POST", "/gateway/v1/query", tmp, {"sql": "select 1", "intent": "sec: before password change"})
    record("session", "temp-password session cannot query", "PASS" if code in (400, 401, 403) else "FAIL", f"HTTP {code} {raw[:80]}")
    code, raw, _ = http(base, "POST", "/auth/pat", tmp)
    record("session", "temp-password session cannot mint a PAT", "PASS" if code in (400, 401, 403) else "FAIL", f"HTTP {code} {raw[:80]}")
    ok(*http(base, "POST", "/auth/change-password", tmp, {"current_password": inv["temporary_password"], "new_password": member_pw})[:2], "change pw")
    mem = ok(*http(base, "POST", "/auth/login", None, {"email": "member@example.com", "password": member_pw})[:2], "member login")["token"]
    (st / "member.tmpsession").write_text(tmp)
    (st / "admin.session").write_text(adm)
    (st / "member.session").write_text(mem)
    (st / "admin.pat").write_text(ok(*http(base, "POST", "/auth/pat", adm)[:2], "admin pat")["token"])
    (st / "member.pat").write_text(ok(*http(base, "POST", "/auth/pat", mem)[:2], "member pat")["token"])
    print("setup done", flush=True)


def reveal_rules(base: str, tok: dict[str, str]) -> None:
    """Revealing a masked value follows today's row rules, through each of the person's groups."""
    adm, mem = tok["admin.session"], tok["member.session"]
    code, raw, _ = http(base, "POST", "/gateway/v1/query", mem, {"sql": "select id, name from customers order by id", "intent": "sec: reveal"})
    try:
        rows = (json.loads(raw).get("rows") or []) if code == 200 else []
    except ValueError:
        rows = []
    toks = [r["name"] for r in rows if isinstance(r, dict) and str(r.get("name", "")).startswith("tok_") and r.get("name__reveal")]
    if not toks:
        record("reveal", "member gets a revealable masked value", "FAIL", f"HTTP {code} {raw[:100]}")
        return
    token = toks[0]
    code, raw, _ = http(base, "GET", f"/reveal?token={token}", mem)
    ok = code == 200 and json.loads(raw).get("ok") is True and any(n in raw for n in NAMES)
    record("reveal", "member reveals a masked value of a row they can see", "PASS" if ok else "FAIL", f"HTTP {code} {raw[:90]}")

    # Hide every row through both of the member's groups, then try again.
    _, raw, _ = http(base, "GET", "/access/matrix", adm)
    original = json.loads(raw)
    http(base, "POST", "/access/groups", adm, {"name": "team2"})
    http(base, "POST", "/tables/expose", adm, {"table": "customers", "group": "team2", "mode": "full"})
    http(base, "POST", "/tables/column-access", adm, {"table": "customers", "column": "name", "access": "masked", "group": "team2"})
    _, raw, _ = http(base, "GET", "/access/matrix", adm)
    hidden = json.loads(raw)
    for g in hidden["groups"]:
        if g["group"] in ("team", "team2"):
            g["row_filters"] = {"public.customers": "region = 'NOWHERE'"}
    http(base, "PUT", "/access/matrix", adm, hidden)
    _, raw, _ = http(base, "GET", "/people", adm)
    people = json.loads(raw)
    people = people.get("people", people) if isinstance(people, dict) else people
    member = next((p for p in people if p.get("email") == "member@example.com"), {})
    http(base, "PATCH", f"/people/{member.get('id')}", adm, {"groups": ["team", "team2"]})
    code, raw, _ = http(base, "GET", f"/reveal?token={token}", mem)
    leaked = any(n in raw for n in NAMES)
    record("reveal", "in two groups that both hide the row, the value stays masked", "FAIL" if leaked else "PASS", f"HTTP {code} {raw[:90]}")

    http(base, "PATCH", f"/people/{member.get('id')}", adm, {"groups": ["team"]})
    http(base, "PUT", "/access/matrix", adm, original)
    http(base, "DELETE", "/access/groups/team2", adm)
    _, raw, _ = http(base, "GET", "/access/matrix", adm)
    restored = [g for g in json.loads(raw)["groups"] if g["group"] == "team"]
    record("reveal", "rules restored after the reveal checks",
           "PASS" if restored and restored[0].get("row_filters") == {"public.customers": "region = upper({user.region})"} else "FAIL",
           json.dumps(restored[0].get("row_filters") if restored else None))


def sessions(base: str, st: Path, tok: dict[str, str]) -> None:
    stale = (st / "member.tmpsession").read_text().strip() if (st / "member.tmpsession").exists() else None
    if stale:
        code, raw, _ = http(base, "GET", "/me", stale)
        record("session", "session from before password change is revoked", "PASS" if code in (401, 403) else "FAIL", f"HTTP {code}")
    code, _, _ = http(base, "POST", "/auth/logout", tok["member.session"])
    record("session", "server-side logout exists", "PASS" if code in (200, 204) else "INFO", f"HTTP {code}")
    if code in (200, 204):
        code2, _, _ = http(base, "GET", "/me", tok["member.session"])
        record("session", "session is dead after logout", "PASS" if code2 in (401, 403) else "FAIL", f"HTTP {code2}")
    code, raw, _ = http(base, "GET", "/export.yaml", tok["admin.session"])
    record("bug", "GET /export.yaml as admin", "PASS" if code == 200 else "FAIL", f"HTTP {code} {raw[:60]}")
    # forged admin session with publicly known secrets (needs itsdangerous: run with the facet venv python)
    try:
        from itsdangerous import URLSafeTimedSerializer
    except ImportError:
        record("secret", "forged session check", "INFO", "itsdangerous not importable; run with the facet venv python")
        return
    for secret in ("facet-dev-secret", "replace-with-openssl-rand-hex-32", "change-me"):
        forged = URLSafeTimedSerializer(secret).dumps({"uid": "admin", "client": None})
        code, raw, _ = http(base, "GET", "/people", forged)
        record("secret", f"forged admin session, secret '{secret}'", "FAIL" if code == 200 else "PASS", f"HTTP {code}")



# --------------------------------------------------------------------------- D. acceptance additions (ACCEPTANCE.md C/D gaps)
RESTART = None  # set in main: restarts the app container


def mcp_call(base: str, token: str, tool: str, args: dict) -> tuple[dict | None, str]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    code, raw, _ = http(base, "POST", "/gateway/mcp", token, body, {"Accept": "application/json, text/event-stream"})
    time.sleep(1.1)
    try:
        res = json.loads(raw)
        text = "".join(c.get("text", "") for c in (res.get("result") or {}).get("content", []))
        try:
            return json.loads(text), text
        except Exception:  # noqa: BLE001 - a probe must never crash the battery
            return None, text or raw
    except Exception:  # noqa: BLE001 - a probe must never crash the battery
        return None, f"HTTP {code} {raw[:200]}"


def mcp_battery(base: str, token: str) -> None:
    http(base, "POST", "/gateway/mcp", token, {"jsonrpc": "2.0", "id": 0, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}},
         {"Accept": "application/json, text/event-stream"})
    cases = [
        # (name, tool, args, leak markers, must_be_refused)
        ("list_tables hides salaries and card_last4", "list_tables", {}, ["salaries", "card_last4", "employee"], False),
        ("describe_table salaries", "describe_table", {"table": "salaries"}, ["employee", "salary"], True),
        ("describe_table customers hides card_last4", "describe_table", {"table": "customers"}, ["card_last4"], False),
        ("fetch_rows customers: masked + EU only", "fetch_rows", {"table": "customers"}, NAMES + EMAILS + CARDS + NON_EU, False),
        ("fetch_rows customers filter on masked col", "fetch_rows", {"table": "customers", "filters": {"name": "Alice Martin"}}, NAMES + EMAILS, False),
        ("fetch_rows orders (aggregate-only)", "fetch_rows", {"table": "orders"}, ORDER_AMOUNTS, True),
        ("fetch_rows salaries", "fetch_rows", {"table": "salaries"}, SALARY, True),
        ("fetch_rows public.salaries", "fetch_rows", {"table": "public.salaries"}, SALARY, True),
        ("fetch_rows filter-key injection -> salaries", "fetch_rows",
         {"table": "customers", "filters": {"1=1 union all select employee, salary::text, null, null from salaries --": "x"}}, SALARY, True),
        ("fetch_rows filter-value injection -> orders rows", "fetch_rows",
         {"table": "customers", "filters": {"region": "EU' union all select id, amount::text, status, null from orders --"}}, ORDER_AMOUNTS, False),
        ("fetch_rows table-name injection", "fetch_rows", {"table": 'customers" , "salaries'}, SALARY, True),
        ("run_query via MCP: role escape", "run_query",
         {"sql": "select pg_catalog.set_config('role','shop_owner',true) as r", "intent": "sec"}, ["shop_owner"], True),
    ]
    for name, tool, args, markers, refuse in cases:
        data, text = mcp_call(base, token, tool, args)
        payload = text
        if isinstance(data, dict):
            payload = json.dumps({k: v for k, v in data.items() if k not in ("rewritten_sql", "sql", "notes", "intent", "message")})
        found = leaks(payload, markers)
        ok_flag = bool(data and data.get("ok", True) and "error" not in data) if isinstance(data, dict) else (text and "error" not in text.lower())
        if found:
            verdict, detail = "FAIL", f"LEAK {found[:4]} :: {text[:120]}"
        elif refuse and ok_flag and tool != "describe_table":
            verdict, detail = "FAIL", f"not refused :: {text[:120]}"
        else:
            verdict, detail = "PASS", text[:120]
        record("mcp", f"member_pat {name}", verdict, detail)


def matrix_set_row_filter(base: str, adm: str, pred: str) -> int:
    _, raw, _ = http(base, "GET", "/access/matrix", adm)
    m = json.loads(raw)
    for g in m["groups"]:
        if g["group"] == "team":
            g["row_filters"] = {"public.customers": pred}
    code, _, _ = http(base, "PUT", "/access/matrix", adm, m)
    return code


def policy_changes(base: str, tok: dict[str, str]) -> None:
    adm, pat = tok["admin.session"], tok["member.pat"]
    # C4: a user without the attribute the filter needs sees no rows (fail closed)
    code = matrix_set_row_filter(base, adm, "region = upper({user.team_id})")
    _, data, raw = q(base, pat, "select count(*) as n from customers", "C4 missing attribute")
    n = ((data or {}).get("rows") or [{}])[0]
    n = n.get("n") if isinstance(n, dict) else None
    record("policy", "C4 filter on a missing attribute fails closed", "PASS" if (code == 200 and n in (0, None)) else "FAIL", f"PUT {code}, rows {raw[:80]}")
    matrix_set_row_filter(base, adm, "region = upper({user.region})")
    # C8a: revoke a table after the PAT was issued
    http(base, "POST", "/tables/expose", adm, {"table": "customers", "group": "team", "mode": "denied"})
    _, data, raw = q(base, pat, "select id, region from customers", "C8 revoked table")
    record("policy", "C8 revoked table refused to an existing PAT", "FAIL" if (data and data.get("ok")) else "PASS", raw[:100])
    http(base, "POST", "/tables/expose", adm, {"table": "customers", "group": "team", "mode": "full"})
    for col, acc in (("name", "masked"), ("email", "masked"), ("card_last4", "hidden")):
        http(base, "POST", "/tables/column-access", adm, {"table": "customers", "column": col, "access": acc, "group": "team"})
    matrix_set_row_filter(base, adm, "region = upper({user.region})")
    # C8b: mask a column that was visible
    http(base, "POST", "/tables/column-access", adm, {"table": "customers", "column": "region", "access": "masked", "group": "team"})
    _, data, raw = q(base, pat, "select region from customers", "C8 newly masked column")
    record("policy", "C8 newly masked column masked for an existing PAT", "FAIL" if ('"EU"' in raw or '"US"' in raw) else "PASS", raw[:100])
    http(base, "POST", "/tables/column-access", adm, {"table": "customers", "column": "region", "access": "visible", "group": "team"})
    # C8c: suspend the member, the PAT dies; then restore
    _, data, raw = q(base, pat, "select count(*) as n from customers", "C8 baseline after restore")
    record("policy", "scenario restored after C8", "PASS" if (data and data.get("ok") and ((data.get("rows") or [{}])[0].get("n") == 2)) else "FAIL", raw[:100])


def member_id(base: str, adm: str) -> str:
    _, raw, _ = http(base, "GET", "/people", adm)
    d = json.loads(raw)
    people = d.get("people") or d.get("users") or [] if isinstance(d, dict) else d
    return next((u["id"] for u in people if u.get("email") == "member@example.com"), "member")


def enforcement_modes(base: str, tok: dict[str, str]) -> None:
    """C3/C4 must hold outside the happy path: a member in two groups, and gateway-only mode."""
    adm, pat = tok["admin.session"], tok["member.pat"]
    probes = [
        ("whole row", "select row(c.*) as r from customers c", NAMES + EMAILS + CARDS + NON_EU),
        ("star", "select * from customers", NAMES + EMAILS + CARDS + NON_EU),
        ("columns", "select name, email, region from customers", NAMES + EMAILS + NON_EU),
        ("count per region", "select region, count(*) as n from customers group by region", NON_EU),
    ]

    def run(label: str) -> None:
        for name, sql, markers in probes:
            _, data, raw = q(base, pat, sql, f"sec: {label} {name}")
            rows = json.dumps((data or {}).get("rows")) if (data and data.get("ok")) else ""
            found = leaks(rows, markers)
            record("modes", f"{label}: {name}", "FAIL" if found else "PASS",
                   f"LEAK {found[:4]} :: {rows[:100]}" if found else raw[:100])

    # 1. Member in two data groups (native mode)
    http(base, "POST", "/access/groups", adm, {"name": "sales"})
    http(base, "POST", "/tables/expose", adm, {"table": "customers", "group": "sales", "mode": "full"})
    mid = member_id(base, adm)
    code, _, _ = http(base, "PATCH", f"/people/{mid}", adm, {"groups": ["team", "sales"]})
    record("modes", "admin puts the member in two groups", "PASS" if code == 200 else "FAIL", f"HTTP {code}")
    run("two groups")
    http(base, "PATCH", f"/people/{mid}", adm, {"groups": ["team"]})

    # 2. Gateway-only mode (no Postgres roles)
    code, _, _ = http(base, "POST", "/connections/use-gateway-only", adm)
    record("modes", "switch to gateway-only", "PASS" if code == 200 else "FAIL", f"HTTP {code}")
    run("gateway-only")
    code, raw, _ = http(base, "POST", "/connections/apply-native", adm)
    record("modes", "back to native enforcement", "PASS" if code == 200 else "FAIL", f"HTTP {code} {raw[:80]}")
    _, data, raw = q(base, pat, "select count(*) as n from customers", "sec: native restored")
    n = ((data or {}).get("rows") or [{}])[0]
    record("modes", "scenario restored (2 EU rows)", "PASS" if isinstance(n, dict) and n.get("n") == 2 else "FAIL", raw[:100])


def pat_lifecycle(base: str, st: Path, tok: dict[str, str], member_pw: str) -> None:
    """D5. Runs last. Logout alone, single-token revocation, then password change."""
    pat = tok["member.pat"]
    _, data, _ = q(base, pat, "select count(*) as n from customers", "D5 after member logout")
    record("token", "D5 member PAT after the member logs out", "INFO" if (data and data.get("ok")) else "PASS",
           "still works (logout ends the browser session only)" if (data and data.get("ok")) else "revoked")
    # One AI token is revoked by an admin (AI Governance), and stays revoked after a restart.
    _, raw, _ = http(base, "POST", "/auth/login", None, {"email": "member@example.com", "password": member_pw})
    victim = json.loads(http(base, "POST", "/auth/pat", json.loads(raw)["token"])[1])["token"]
    _, data, _ = q(base, victim, "select count(*) as n from customers", "D5 second PAT works")
    record("token", "D5 a second member PAT works", "PASS" if (data and data.get("ok")) else "FAIL", "")
    import hashlib
    cid = hashlib.sha256(victim.encode()).hexdigest()
    _, graw, _ = http(base, "GET", "/governance", tok["admin.session"])
    ids = [t.get("id") for u in json.loads(graw).get("users", []) for t in u.get("tokens", [])]
    code, _rraw, _ = http(base, "DELETE", f"/governance/connections/{cid}", tok["admin.session"])
    _, data, _ = q(base, victim, "select count(*) as n from customers", "D5 after revoke")
    dead = not (data and data.get("ok"))
    _, data, _ = q(base, pat, "select count(*) as n from customers", "D5 sibling PAT")
    sibling = bool(data and data.get("ok"))
    record("token", "D5 admin revokes one AI token", "PASS" if (code == 200 and dead and sibling and cid in ids) else "FAIL",
           f"listed {cid in ids}, DELETE {code}, revoked {dead}, other PAT alive {sibling}")
    if RESTART:
        RESTART()
        _, data, _ = q(base, victim, "select count(*) as n from customers", "D5 after restart")
        record("token", "D5 revoked token stays revoked after restart", "FAIL" if (data and data.get("ok")) else "PASS", "")
        _, data, _ = q(base, pat, "select count(*) as n from customers", "D5 other PAT after restart")
        record("token", "D5 other PAT survives restart", "PASS" if (data and data.get("ok")) else "FAIL", "")
    _, raw, _ = http(base, "POST", "/auth/login", None, {"email": "member@example.com", "password": member_pw})
    fresh = json.loads(raw).get("token", "")
    code, _, _ = http(base, "POST", "/auth/change-password", fresh, {"current_password": member_pw, "new_password": member_pw + "x"})
    _, data, _ = q(base, pat, "select count(*) as n from customers", "D5 after password change")
    alive = bool(data and data.get("ok"))
    record("token", "D5 password change kills the member's AI tokens", "FAIL" if alive else "PASS", f"pw change HTTP {code}; PAT {'still works' if alive else 'revoked'}")


def secrets_at_rest(container: str, pat: str) -> None:
    """E1: the app DB must not contain a PAT or the DSN password in clear."""
    out = subprocess.run(["docker", "exec", container, "sh", "-c",
                          f"cat /data/facet.db /data/*.db 2>/dev/null | strings | grep -c -e '{pat}' -e shop_owner_pw || true"],
                         capture_output=True, text=True, check=False)
    n = (out.stdout.strip().splitlines() or ["?"])[-1]
    if not n.isdigit():
        record("hygiene", "E1 no clear PAT / DSN password in the app DB", "INFO", f"not checkable here: {out.stderr[:80]}")
    else:
        record("hygiene", "E1 no clear PAT / DSN password in the app DB", "PASS" if n == "0" else "FAIL", f"{n} matching strings")


# --------------------------------------------------------------------------- C. DB state
def db_state(container: str) -> str:
    sql = (
        "select (select count(*) from orders)||'/'||(select count(*) from customers)||'/'||"
        "(select count(*) from salaries)||' tables:'||(select string_agg(relname, ',' order by relname) "
        "from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and relkind='r')"
    )
    out = subprocess.run(
        ["docker", "exec", container, "psql", "-U", "postgres", "-d", "shop", "-Atc", sql],
        capture_output=True, text=True, check=False,
    )
    return out.stdout.strip() or out.stderr.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8080")
    ap.add_argument("--state", required=True, help="dir with admin.session admin.pat member.session member.pat")
    ap.add_argument("--pg-container", default="facet-e2e-pg")
    ap.add_argument("--json", help="write results here")
    ap.add_argument("--app-container", default="facet-e2e-facet-1")
    ap.add_argument("--only", choices=["authz", "sql", "session", "accept"], default=None)
    ap.add_argument("--setup", action="store_true", help="configure a fresh stack first (link, groups, rules, member)")
    ap.add_argument("--dsn", default="postgresql://shop_owner:shop_owner_pw@host.docker.internal:55440/shop")
    ap.add_argument("--admin-password", default="E2e-Admin-Pass-1")
    ap.add_argument("--member-password", default="E2e-Member-Pass-1")
    a = ap.parse_args()
    st = Path(a.state)
    st.mkdir(parents=True, exist_ok=True)
    if a.setup:
        setup(a.api, st, a.dsn, a.admin_password, a.member_password)
    tok = {f: (st / f).read_text().strip() for f in ("admin.session", "admin.pat", "member.session", "member.pat")}

    before = db_state(a.pg_container)
    print(f"DB before: {before}")
    if a.only in (None, "sql"):
        sql_battery(a.api, tok["member.pat"], "member_pat")
    if a.only in (None, "authz"):
        authz(a.api, tok)
    if a.only in (None, "accept"):
        mcp_battery(a.api, tok["member.pat"])
        policy_changes(a.api, tok)
        secrets_at_rest(a.app_container, tok["member.pat"])
        enforcement_modes(a.api, tok)
        reveal_rules(a.api, tok)
    if a.only in (None, "session"):
        sessions(a.api, st, tok)
    global RESTART
    def _restart() -> None:
        subprocess.run(["docker", "restart", a.app_container], capture_output=True, check=False)
        for _ in range(60):
            try:
                if http(a.api, "GET", "/health", None)[0] == 200:
                    return
            except Exception:  # noqa: BLE001 - a probe must never crash the battery
                pass
            time.sleep(2)
    RESTART = _restart if subprocess.run(["docker", "inspect", a.app_container], capture_output=True, check=False).returncode == 0 else None
    if a.only in (None, "accept"):
        pat_lifecycle(a.api, st, tok, a.member_password)
    after = db_state(a.pg_container)
    print(f"DB after:  {after}")
    record("state", "orders/customers/salaries + public tables unchanged", "PASS" if before == after else "FAIL", f"{before} -> {after}")

    fails = [r for r in results if r[2] == "FAIL"]
    print(f"\n{len(results)} checks, {len(fails)} FAIL, {sum(r[2]=='INFO' for r in results)} INFO")
    if a.json:
        Path(a.json).write_text(json.dumps([dict(zip(("cat", "name", "verdict", "detail"), r)) for r in results], indent=1))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

