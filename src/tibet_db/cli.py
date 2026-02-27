"""
tibet-db CLI — Immutable Database Proxy.

Usage::

    tibet-db info        Concept overview and architecture
    tibet-db demo        Interactive demo with query interception
    tibet-db policies    Show default security policies
    tibet-db forensics   Demo forensics mode (post-hack investigation)
"""

import argparse
import json
import sys

from .proxy import QueryProxy, QueryPolicy, _default_policies


def cmd_info(args: argparse.Namespace) -> int:
    print()
    print("=" * 64)
    print("  TIBET-DB -- Immutable Database Proxy")
    print("=" * 64)
    print()
    print("  The Problem: Database logs tell you WHAT happened.")
    print("  tibet-db tells you WHO, WHAT, WHEN, and WHY.")
    print()
    print("  Architecture:")
    print()
    print("  [App] --SQL--> [tibet-db proxy] --SQL--> [PostgreSQL/MongoDB]")
    print("                      |")
    print("                 TIBET token")
    print("                 +-- ERIN:      the query, type, affected tables")
    print("                 +-- ERAAN:     caller JIS identity, connection")
    print("                 +-- EROMHEEN:  timestamp, proxy node, db target")
    print("                 +-- ERACHTER:  intent/context from caller")
    print()
    print("  How it works:")
    print("    1. Application sends SQL query to the proxy")
    print("    2. Proxy classifies the query (SELECT/INSERT/UPDATE/DELETE/DDL)")
    print("    3. Proxy checks against security policies")
    print("    4. If BLOCK policy matches -> query is rejected")
    print("    5. If ALERT policy matches -> query is flagged but allowed")
    print("    6. TIBET token is created with full provenance")
    print("    7. Query is forwarded to the actual database (if allowed)")
    print()
    print("  No blockchain nonsense. Just crypto + provenance.")
    print()
    print("  Use cases:")
    print("    - Forensics after a hack: trace every query from a caller")
    print("    - Compliance audit: prove who changed what, when, and why")
    print("    - Mutation tracking: full write history with provenance")
    print("    - Policy enforcement: block DROP TABLE, alert DELETE *")
    print()
    print("=" * 64)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    print()
    print("  tibet-db Demo: Query Interception")
    print("=" * 56)

    proxy = QueryProxy(database_target="postgresql://localhost/demo_db")

    # -- Normal SELECT -------------------------------------------------------
    print()
    print("  1. Normal SELECT query")
    print("  " + "-" * 52)

    r1 = proxy.intercept(
        query="SELECT name, email FROM users WHERE id = 42",
        caller_id="jis:backend-api:v2.1",
        context={"endpoint": "/api/users/42", "method": "GET"},
    )
    print(f"     Query:    {r1.query}")
    print(f"     Type:     {r1.query_type}")
    print(f"     Caller:   {r1.caller_id}")
    print(f"     Allowed:  {r1.allowed}")
    print(f"     Token:    {r1.tibet_token_id}")
    print(f"     Tables:   {', '.join(r1.affected_tables)}")

    # -- INSERT with context -------------------------------------------------
    print()
    print("  2. INSERT with application context")
    print("  " + "-" * 52)

    r2 = proxy.intercept(
        query="INSERT INTO orders (user_id, product, qty) VALUES (42, 'widget', 3)",
        caller_id="jis:order-service:v1.0",
        context={"order_id": "ORD-2026-001", "source": "web-checkout"},
    )
    print(f"     Query:    {r2.query}")
    print(f"     Type:     {r2.query_type}")
    print(f"     Caller:   {r2.caller_id}")
    print(f"     Allowed:  {r2.allowed}")
    print(f"     Token:    {r2.tibet_token_id}")
    print(f"     Tables:   {', '.join(r2.affected_tables)}")

    # -- Dangerous DELETE (no WHERE) -----------------------------------------
    print()
    print("  3. DELETE without WHERE clause (ALERT)")
    print("  " + "-" * 52)

    r3 = proxy.intercept(
        query="DELETE FROM sessions",
        caller_id="jis:cleanup-cron:nightly",
    )
    print(f"     Query:    {r3.query}")
    print(f"     Type:     {r3.query_type}")
    print(f"     Allowed:  {r3.allowed}")
    print(f"     Alerts:   {', '.join(r3.alerted_by)}")
    print(f"     Token:    {r3.tibet_token_id}")

    # -- DROP TABLE (BLOCKED) ------------------------------------------------
    print()
    print("  4. DROP TABLE (BLOCKED by policy)")
    print("  " + "-" * 52)

    r4 = proxy.intercept(
        query="DROP TABLE users",
        caller_id="jis:dev-intern:session-7",
        context={"note": "just testing"},
    )
    print(f"     Query:    {r4.query}")
    print(f"     Type:     {r4.query_type}")
    print(f"     Allowed:  {r4.allowed}")
    print(f"     Blocked:  {r4.blocked_by}")
    print(f"     Token:    {r4.tibet_token_id}  (still created!)")

    # -- UPDATE with WHERE ---------------------------------------------------
    print()
    print("  5. Normal UPDATE query")
    print("  " + "-" * 52)

    r5 = proxy.intercept(
        query="UPDATE users SET last_login = NOW() WHERE id = 42",
        caller_id="jis:auth-service:v3.2",
        context={"session": "sess-abc123"},
    )
    print(f"     Query:    {r5.query}")
    print(f"     Type:     {r5.query_type}")
    print(f"     Allowed:  {r5.allowed}")
    print(f"     Token:    {r5.tibet_token_id}")
    print(f"     Tables:   {', '.join(r5.affected_tables)}")

    # -- Stats ---------------------------------------------------------------
    print()
    print("  Statistics")
    print("  " + "-" * 52)

    stats = proxy.stats()
    print(f"     Total queries:  {stats['total_queries']}")
    print(f"     By type:        {stats['by_type']}")
    print(f"     Blocked:        {stats['blocked_count']}")
    print(f"     Alerted:        {stats['alerted_count']}")
    print(f"     TIBET tokens:   {stats['tibet_tokens']}")
    print()

    return 0


def cmd_policies(args: argparse.Namespace) -> int:
    policies = _default_policies()

    if args.json:
        data = [
            {
                "name": p.name,
                "query_types": p.query_types,
                "pattern": p.pattern,
                "action": p.action,
                "description": p.description,
            }
            for p in policies
        ]
        print(json.dumps(data, indent=2))
    else:
        print()
        print(f"  {'Policy':<28} {'Types':<12} {'Action':<8} Description")
        print("  " + "-" * 80)
        for p in policies:
            types = ", ".join(p.query_types)
            print(f"  {p.name:<28} {types:<12} {p.action:<8} {p.description}")
        print()

    return 0


def cmd_forensics(args: argparse.Namespace) -> int:
    print()
    print("  tibet-db Forensics Demo: Post-Hack Investigation")
    print("=" * 56)
    print()
    print("  Scenario: Breach detected. Attacker gained access via")
    print("  compromised service account 'jis:legacy-sync:v0.9'.")
    print("  Investigate all queries from this caller.")
    print()

    proxy = QueryProxy(database_target="postgresql://prod-db:5432/main")

    # Simulate normal traffic
    normal_queries = [
        ("SELECT count(*) FROM orders WHERE date > '2026-01-01'",
         "jis:dashboard:v4.0", {"page": "analytics"}),
        ("SELECT * FROM products WHERE category = 'electronics'",
         "jis:catalog-api:v2.3", {"endpoint": "/products"}),
        ("INSERT INTO audit_log (event, ts) VALUES ('login', NOW())",
         "jis:auth-service:v3.2", {"user": "admin@corp.com"}),
        ("UPDATE inventory SET stock = stock - 1 WHERE sku = 'W-100'",
         "jis:order-service:v1.0", {"order": "ORD-2026-042"}),
    ]

    for query, caller, ctx in normal_queries:
        proxy.intercept(query=query, caller_id=caller, context=ctx)

    # Simulate attacker queries
    attacker_queries = [
        ("SELECT * FROM users",
         "jis:legacy-sync:v0.9", {"note": "data export"}),
        ("SELECT password_hash, email FROM users WHERE role = 'admin'",
         "jis:legacy-sync:v0.9", {}),
        ("UPDATE users SET role = 'admin' WHERE username = 'ghost'",
         "jis:legacy-sync:v0.9", {}),
        ("DELETE FROM audit_log",
         "jis:legacy-sync:v0.9", {}),
        ("DROP TABLE audit_log",
         "jis:legacy-sync:v0.9", {"note": "cleanup"}),
    ]

    for query, caller, ctx in attacker_queries:
        proxy.intercept(query=query, caller_id=caller, context=ctx)

    # More normal traffic after attack
    proxy.intercept(
        query="SELECT * FROM orders WHERE id = 999",
        caller_id="jis:dashboard:v4.0",
        context={"page": "order-detail"},
    )

    # --- Forensics investigation ---
    print("  Step 1: Find all queries from compromised account")
    print("  " + "-" * 52)
    suspect_records = proxy.query_log(caller_id="jis:legacy-sync:v0.9")
    for r in suspect_records:
        status = "BLOCKED" if not r.allowed else "ALLOWED"
        alerts = f" [ALERT: {', '.join(r.alerted_by)}]" if r.alerted_by else ""
        print(f"    [{status}] {r.query}{alerts}")

    print()
    print("  Step 2: Search for data exfiltration patterns")
    print("  " + "-" * 52)
    exfil = proxy.forensics(query_pattern=r"password|credential|secret|hash")
    for r in exfil:
        print(f"    [{r.tibet_token_id}] {r.caller_id}: {r.query}")

    print()
    print("  Step 3: Find all privilege escalation attempts")
    print("  " + "-" * 52)
    escalation = proxy.forensics(query_pattern=r"role\s*=\s*'admin'")
    for r in escalation:
        print(f"    [{r.tibet_token_id}] {r.caller_id}: {r.query}")

    print()
    print("  Step 4: Find all destructive queries")
    print("  " + "-" * 52)
    destructive = proxy.forensics(query_pattern=r"DROP|TRUNCATE|DELETE")
    for r in destructive:
        status = "BLOCKED" if not r.allowed else "ALLOWED"
        alerts = f" [ALERT: {', '.join(r.alerted_by)}]" if r.alerted_by else ""
        print(f"    [{status}] {r.caller_id}: {r.query}{alerts}")

    # Summary
    print()
    print("  Investigation Summary")
    print("  " + "-" * 52)
    stats = proxy.stats()
    print(f"    Total queries captured:     {stats['total_queries']}")
    print(f"    Queries from attacker:      {len(suspect_records)}")
    print(f"    Blocked by policy:          {stats['blocked_count']}")
    print(f"    Alerted by policy:          {stats['alerted_count']}")
    print(f"    TIBET tokens (evidence):    {stats['tibet_tokens']}")
    print()
    print("  Every query has a TIBET token. Every token is evidence.")
    print("  The attacker could delete the audit_log table (blocked),")
    print("  but they cannot delete the TIBET provenance chain.")
    print()
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="tibet-db",
        description="Immutable Database Proxy — every query gets a TIBET token",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("info", help="Concept overview and architecture")
    sub.add_parser("demo", help="Interactive query interception demo")

    p_pol = sub.add_parser("policies", help="Show default security policies")
    p_pol.add_argument("-j", "--json", action="store_true")

    sub.add_parser("forensics", help="Demo forensics mode (post-hack investigation)")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    commands = {
        "info": cmd_info,
        "demo": cmd_demo,
        "policies": cmd_policies,
        "forensics": cmd_forensics,
    }
    sys.exit(commands[args.command](args))
