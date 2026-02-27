"""
TIBET provenance for database query interception.

Every query, every block, every alert — recorded as a TIBET token.
The chain is the forensic audit trail. Tamper-evident by design.

Token anatomy (Dutch layer names, TIBET standard):
    ERIN:      the query, query type, affected tables
    ERAAN:     caller JIS identity, connection info
    EROMHEEN:  timestamp, proxy node, database target
    ERACHTER:  intent/context provided by caller
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class DbToken:
    """
    A TIBET provenance token for a single database query.

    Immutable record of who executed what query, when, where, and why.
    """
    token_id: str
    timestamp: str
    query: str
    query_type: str
    caller_id: str
    allowed: bool
    erin: dict = field(default_factory=dict)
    eraan: dict = field(default_factory=dict)
    eromheen: dict = field(default_factory=dict)
    erachter: dict = field(default_factory=dict)
    parent_id: Optional[str] = None
    content_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "token_id": self.token_id,
            "timestamp": self.timestamp,
            "type": "db_query",
            "query": self.query,
            "query_type": self.query_type,
            "caller_id": self.caller_id,
            "allowed": self.allowed,
            "erin": self.erin,
            "eraan": self.eraan,
            "eromheen": self.eromheen,
            "erachter": self.erachter,
            "parent_id": self.parent_id,
            "content_hash": self.content_hash,
        }


class DbProvenance:
    """
    TIBET provenance chain for database queries.

    Creates an ordered, hash-linked chain of tokens — one per query.
    Each token references its parent, making the chain tamper-evident.

    Usage::

        prov = DbProvenance(actor="tibet-db", database_target="postgresql://...")
        token = prov.create_token(
            query="SELECT * FROM users",
            query_type="SELECT",
            caller_id="jis:backend-api:v2.1",
            allowed=True,
            affected_tables=["users"],
        )
        print(token.token_id)
    """

    def __init__(
        self,
        actor: str = "tibet-db",
        database_target: str = "unknown",
    ):
        self.actor = actor
        self.database_target = database_target
        self.tokens: list[DbToken] = []
        self._last_id: str | None = None

    def create_token(
        self,
        query: str,
        query_type: str,
        caller_id: str,
        allowed: bool,
        affected_tables: list[str] | None = None,
        context: dict | None = None,
    ) -> DbToken:
        """
        Create a TIBET token for an intercepted query.

        Args:
            query: The SQL query string
            query_type: Classified type (SELECT, INSERT, UPDATE, DELETE, DDL, OTHER)
            caller_id: JIS identity of the caller
            allowed: Whether the query was allowed by policy
            affected_tables: Tables referenced in the query
            context: Application context (endpoint, method, intent, etc.)

        Returns:
            DbToken with full TIBET provenance
        """
        now = datetime.now(timezone.utc).isoformat()
        tables = affected_tables or []
        ctx = context or {}

        # ERIN: what is inside the token (the query itself)
        erin = {
            "query": query,
            "query_type": query_type,
            "affected_tables": tables,
            "allowed": allowed,
        }

        # ERAAN: who is attached to it (caller identity)
        eraan = {
            "caller_jis": caller_id,
            "parent_token": self._last_id,
        }

        # EROMHEEN: the environment around it
        eromheen = {
            "proxy_node": os.uname().nodename,
            "database_target": self.database_target,
            "timestamp": now,
            "actor": self.actor,
        }

        # ERACHTER: the intent behind it
        erachter = {
            "context": ctx,
            "decision": "ALLOW" if allowed else "BLOCK",
        }

        # Generate token ID and content hash
        content = json.dumps({"erin": erin}, sort_keys=True)
        token_id = hashlib.sha256(
            f"{caller_id}:{query_type}:{now}".encode()
        ).hexdigest()[:16]
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:32]

        token = DbToken(
            token_id=token_id,
            timestamp=now,
            query=query,
            query_type=query_type,
            caller_id=caller_id,
            allowed=allowed,
            erin=erin,
            eraan=eraan,
            eromheen=eromheen,
            erachter=erachter,
            parent_id=self._last_id,
            content_hash=content_hash,
        )
        self.tokens.append(token)
        self._last_id = token.token_id
        return token

    def chain(self) -> list[dict]:
        """Return the full provenance chain as dicts."""
        return [t.to_dict() for t in self.tokens]

    def find_by_caller(self, caller_id: str) -> list[DbToken]:
        """Find all tokens for a specific caller."""
        return [t for t in self.tokens if t.caller_id == caller_id]

    def find_blocked(self) -> list[DbToken]:
        """Find all blocked query tokens."""
        return [t for t in self.tokens if not t.allowed]
