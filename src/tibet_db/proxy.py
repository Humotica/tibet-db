"""
Query Proxy — the core interception engine.

Every query passes through here. Every query gets a token.
Dangerous queries get blocked. Everything is logged.
"""

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .provenance import DbProvenance


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class QueryPolicy:
    """
    A policy that governs what queries are allowed.

    Policies match on query_types and/or regex patterns.
    Action determines the outcome: ALLOW, BLOCK, or ALERT.
    """
    name: str
    query_types: list[str]  # SELECT, INSERT, UPDATE, DELETE, DDL, OTHER
    pattern: str  # Regex pattern to match against the query
    action: str  # ALLOW, BLOCK, ALERT
    description: str = ""

    def matches(self, query: str, query_type: str) -> bool:
        """Check if this policy applies to the given query."""
        if self.query_types and query_type not in self.query_types:
            return False
        if self.pattern:
            return bool(re.search(self.pattern, query, re.IGNORECASE))
        return True


@dataclass
class QueryRecord:
    """
    A single intercepted query with its TIBET provenance token.

    This is the audit trail entry. Immutable once created.
    """
    id: str
    query: str
    query_type: str  # SELECT, INSERT, UPDATE, DELETE, DDL, OTHER
    caller_id: str
    timestamp: str
    allowed: bool
    tibet_token_id: str
    context: dict = field(default_factory=dict)
    blocked_by: str = ""  # Policy name that blocked it
    alerted_by: list[str] = field(default_factory=list)  # Policies that flagged it
    affected_tables: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "query": self.query,
            "query_type": self.query_type,
            "caller_id": self.caller_id,
            "timestamp": self.timestamp,
            "allowed": self.allowed,
            "tibet_token_id": self.tibet_token_id,
            "context": self.context,
            "blocked_by": self.blocked_by,
            "alerted_by": self.alerted_by,
            "affected_tables": self.affected_tables,
        }


# ---------------------------------------------------------------------------
# SQL parser (simple, keyword-based)
# ---------------------------------------------------------------------------

# Patterns for detecting dangerous queries
_RE_DROP = re.compile(
    r"\b(DROP\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW))\b", re.IGNORECASE
)
_RE_TRUNCATE = re.compile(r"\bTRUNCATE\s+", re.IGNORECASE)
_RE_DELETE_NO_WHERE = re.compile(
    r"^\s*DELETE\s+FROM\s+\S+\s*;?\s*$", re.IGNORECASE
)
_RE_GRANT_REVOKE = re.compile(r"\b(GRANT|REVOKE)\b", re.IGNORECASE)

# Table extraction patterns
_RE_FROM = re.compile(r"\bFROM\s+([a-zA-Z_][\w.]*)", re.IGNORECASE)
_RE_JOIN = re.compile(r"\bJOIN\s+([a-zA-Z_][\w.]*)", re.IGNORECASE)
_RE_INTO = re.compile(r"\bINTO\s+([a-zA-Z_][\w.]*)", re.IGNORECASE)
_RE_UPDATE_TABLE = re.compile(r"\bUPDATE\s+([a-zA-Z_][\w.]*)", re.IGNORECASE)
_RE_DROP_TABLE = re.compile(
    r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)\s+(?:IF\s+EXISTS\s+)?([a-zA-Z_][\w.]*)",
    re.IGNORECASE,
)
_RE_TRUNCATE_TABLE = re.compile(
    r"\bTRUNCATE\s+(?:TABLE\s+)?([a-zA-Z_][\w.]*)", re.IGNORECASE
)
_RE_ALTER_TABLE = re.compile(
    r"\bALTER\s+TABLE\s+([a-zA-Z_][\w.]*)", re.IGNORECASE
)


def _detect_query_type(query: str) -> str:
    """Detect query type from the first keyword."""
    stripped = query.strip().upper()
    if stripped.startswith("SELECT"):
        return "SELECT"
    if stripped.startswith("INSERT"):
        return "INSERT"
    if stripped.startswith("UPDATE"):
        return "UPDATE"
    if stripped.startswith("DELETE"):
        return "DELETE"
    ddl_keywords = ("CREATE", "DROP", "ALTER", "TRUNCATE", "GRANT", "REVOKE")
    for kw in ddl_keywords:
        if stripped.startswith(kw):
            return "DDL"
    return "OTHER"


def _extract_tables(query: str) -> list[str]:
    """Extract table names referenced in the query."""
    tables: list[str] = []
    for pattern in (
        _RE_FROM, _RE_JOIN, _RE_INTO, _RE_UPDATE_TABLE,
        _RE_DROP_TABLE, _RE_TRUNCATE_TABLE, _RE_ALTER_TABLE,
    ):
        tables.extend(pattern.findall(query))
    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for t in tables:
        t_lower = t.lower()
        if t_lower not in seen:
            seen.add(t_lower)
            unique.append(t)
    return unique


# ---------------------------------------------------------------------------
# Default policies
# ---------------------------------------------------------------------------

def _default_policies() -> list[QueryPolicy]:
    """The three default security policies."""
    return [
        QueryPolicy(
            name="block-drop-table",
            query_types=["DDL"],
            pattern=r"\b(DROP\s+(TABLE|DATABASE|SCHEMA))\b",
            action="BLOCK",
            description="Block DROP TABLE / DROP DATABASE / DROP SCHEMA",
        ),
        QueryPolicy(
            name="alert-delete-no-where",
            query_types=["DELETE"],
            pattern=r"^\s*DELETE\s+FROM\s+\S+\s*;?\s*$",
            action="ALERT",
            description="Flag DELETE without WHERE clause — full table wipe risk",
        ),
        QueryPolicy(
            name="alert-privilege-change",
            query_types=["DDL"],
            pattern=r"\b(GRANT|REVOKE)\b",
            action="ALERT",
            description="Flag GRANT / REVOKE privilege changes",
        ),
    ]


# ---------------------------------------------------------------------------
# QueryProxy — the core engine
# ---------------------------------------------------------------------------

class QueryProxy:
    """
    Immutable Database Proxy.

    Sits between application and database. Every query is intercepted,
    classified, checked against policies, and given a TIBET token.

    Usage::

        proxy = QueryProxy(database_target="postgresql://localhost/mydb")

        record = proxy.intercept(
            query="SELECT * FROM users",
            caller_id="jis:backend-api:v2.1",
        )
        print(record.tibet_token_id)  # Provenance token

        # Block dangerous queries
        record = proxy.intercept(
            query="DROP TABLE users",
            caller_id="jis:dev-intern:session-7",
        )
        print(record.allowed)  # False
    """

    def __init__(
        self,
        database_target: str = "unknown",
        actor: str = "tibet-db",
        load_defaults: bool = True,
    ):
        self.database_target = database_target
        self.provenance = DbProvenance(actor=actor, database_target=database_target)
        self.policies: list[QueryPolicy] = []
        self._records: list[QueryRecord] = []

        if load_defaults:
            for policy in _default_policies():
                self.policies.append(policy)

    def add_policy(self, policy: QueryPolicy) -> None:
        """Add a query policy to the proxy."""
        self.policies.append(policy)

    def intercept(
        self,
        query: str,
        caller_id: str = "unknown",
        context: dict | None = None,
    ) -> QueryRecord:
        """
        Intercept a query, apply policies, create TIBET token.

        Args:
            query: The SQL query string
            caller_id: JIS identity of the caller (e.g., "jis:backend-api:v2.1")
            context: Optional context dict (endpoint, method, intent, etc.)

        Returns:
            QueryRecord with provenance token and policy decision
        """
        ctx = context or {}
        now = datetime.now(timezone.utc).isoformat()
        query_type = _detect_query_type(query)
        tables = _extract_tables(query)

        # Evaluate policies
        allowed = True
        blocked_by = ""
        alerted_by: list[str] = []

        for policy in self.policies:
            if policy.matches(query, query_type):
                if policy.action == "BLOCK":
                    allowed = False
                    blocked_by = policy.name
                    break
                elif policy.action == "ALERT":
                    alerted_by.append(policy.name)

        # Create TIBET token
        token = self.provenance.create_token(
            query=query,
            query_type=query_type,
            caller_id=caller_id,
            allowed=allowed,
            affected_tables=tables,
            context=ctx,
        )

        record = QueryRecord(
            id=token.token_id,
            query=query,
            query_type=query_type,
            caller_id=caller_id,
            timestamp=now,
            allowed=allowed,
            tibet_token_id=token.token_id,
            context=ctx,
            blocked_by=blocked_by,
            alerted_by=alerted_by,
            affected_tables=tables,
        )
        self._records.append(record)
        return record

    def query_log(
        self,
        since: str | None = None,
        until: str | None = None,
        caller_id: str | None = None,
    ) -> list[QueryRecord]:
        """
        Search query history with optional filters.

        Args:
            since: ISO 8601 timestamp — only records after this time
            until: ISO 8601 timestamp — only records before this time
            caller_id: Filter by caller identity

        Returns:
            List of matching QueryRecord entries
        """
        results: list[QueryRecord] = []
        for record in self._records:
            if since and record.timestamp < since:
                continue
            if until and record.timestamp > until:
                continue
            if caller_id and record.caller_id != caller_id:
                continue
            results.append(record)
        return results

    def forensics(self, query_pattern: str) -> list[QueryRecord]:
        """
        Forensics mode — find all queries matching a regex pattern.

        Used for post-incident investigation. Find every suspicious
        query across the entire audit trail.

        Args:
            query_pattern: Regex pattern to search for

        Returns:
            List of matching QueryRecord entries
        """
        compiled = re.compile(query_pattern, re.IGNORECASE)
        return [r for r in self._records if compiled.search(r.query)]

    def stats(self) -> dict:
        """
        Query statistics: counts by type, top callers, blocked queries.

        Returns:
            Dict with query statistics
        """
        type_counts = Counter(r.query_type for r in self._records)
        caller_counts = Counter(r.caller_id for r in self._records)
        blocked = [r for r in self._records if not r.allowed]
        alerted = [r for r in self._records if r.alerted_by]

        return {
            "total_queries": len(self._records),
            "by_type": dict(type_counts.most_common()),
            "top_callers": dict(caller_counts.most_common(10)),
            "blocked_count": len(blocked),
            "alerted_count": len(alerted),
            "blocked_queries": [
                {"query": r.query, "caller": r.caller_id, "policy": r.blocked_by}
                for r in blocked
            ],
            "policies_active": len(self.policies),
            "tibet_tokens": len(self.provenance.chain()),
        }
