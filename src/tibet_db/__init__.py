"""
tibet-db — Immutable Database Proxy
====================================

Proxy that sits between application and database. Every SQL/NoSQL
query is intercepted and gets a TIBET provenance token. Turns any
legacy database into a cryptographically verifiable ledger.

No blockchain nonsense, just crypto + provenance.

Usage::

    from tibet_db import QueryProxy, QueryPolicy

    proxy = QueryProxy(database_target="postgresql://localhost/mydb")

    record = proxy.intercept(
        query="SELECT * FROM users WHERE id = 42",
        caller_id="jis:backend-api:v2.1",
        context={"endpoint": "/api/users/42"},
    )
    if not record.allowed:
        print(f"BLOCKED: policy={record.blocked_by}")

Authors: J. van de Meent & R. AI (Root AI)
License: MIT — Humotica AI Lab 2025-2026
"""

from .proxy import QueryProxy, QueryRecord, QueryPolicy
from .provenance import DbProvenance

__version__ = "0.1.0"

__all__ = [
    "QueryProxy",
    "QueryRecord",
    "QueryPolicy",
    "DbProvenance",
]
