from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from time import monotonic
from time import time as wall_time
from typing import Literal
from uuid import uuid4

TTL = 300
DecisionKind = Literal["deny", "once", "session", "forever"]


@dataclass(frozen=True)
class Action:
    client_id: str
    workspace_id: str
    tool: str
    path: str
    content: str | None
    command: str | None


@dataclass
class Ticket:
    action: Action
    version: str
    category: str
    session_key: str
    session_scoped: bool
    deadline: float
    expires_at: str
    status: str = "pending"
    session_exp: float | None = None


class Approvals:
    def __init__(self):
        self.tickets: dict[str, Ticket] = {}
        self.session_grants: set[tuple[str, str, str]] = set()
        self.session_expiries: dict[tuple[str, str, str], float] = {}

    def _expire(self):
        now = monotonic()
        self.tickets = {k: v for k, v in self.tickets.items() if v.deadline > now}
        now_wall = wall_time()
        expired = [k for k, exp in self.session_expiries.items() if exp <= now_wall]
        for key in expired:
            self.session_expiries.pop(key, None)
            self.session_grants.discard(key)

    def has_session_grant(self, client_id: str, session_key: str, category: str) -> bool:
        self._expire()
        return bool(session_key and (client_id, session_key, category) in self.session_grants)

    def grant_session(
        self, client_id: str, session_key: str, category: str, *, expires_at: float | None = None
    ) -> None:
        if session_key and category:
            entry = (client_id, session_key, category)
            self.session_grants.add(entry)
            if expires_at is not None:
                self.session_expiries[entry] = expires_at

    def _drop_sessions(self, should_drop: Callable[[str, str], bool]) -> None:
        self.session_grants = {
            item for item in self.session_grants if not should_drop(item[0], item[1])
        }
        self.session_expiries = {
            item: exp
            for item, exp in self.session_expiries.items()
            if not should_drop(item[0], item[1])
        }
        self.tickets = {
            key: ticket
            for key, ticket in self.tickets.items()
            if not should_drop(ticket.action.client_id, ticket.session_key)
        }

    def clear_session(self, client_id: str, session_key: str | None = None) -> None:
        self._drop_sessions(
            lambda cid, sk: cid == client_id and (session_key is None or sk == session_key)
        )

    def clear_session_category(self, client_id: str, category: str) -> int:
        before = len(self.session_grants)
        self.session_grants = {
            item
            for item in self.session_grants
            if not (item[0] == client_id and item[2] == category)
        }
        self.session_expiries = {
            item: exp
            for item, exp in self.session_expiries.items()
            if not (item[0] == client_id and item[2] == category)
        }
        return before - len(self.session_grants)

    def purge_sessions(self, should_drop: Callable[[str], bool]) -> None:
        self._drop_sessions(lambda _cid, sk: should_drop(sk))

    def session_categories(self, client_id: str, session_key: str | None = None) -> list[str]:
        self._expire()
        return sorted(
            {
                cat
                for cid, sk, cat in self.session_grants
                if cid == client_id and (session_key is None or sk == session_key)
            }
        )

    def active_session_grants_detail(self, client_id: str | None = None) -> list[dict]:
        self._expire()
        return [
            {
                "client_id": cid,
                "session_key": sk,
                "category": cat,
                "session_scoped": sk.startswith("mcp:"),
            }
            for cid, sk, cat in sorted(self.session_grants, key=lambda x: (x[0], x[2], x[1]))
            if client_id is None or cid == client_id
        ]

    def cancel(self, *, client_id=None, workspace_id=None):
        self.tickets = {
            key: ticket
            for key, ticket in self.tickets.items()
            if ticket.action.client_id != client_id and ticket.action.workspace_id != workspace_id
        }
        if client_id is not None:
            self.clear_session(client_id)

    def cancel_ticket(self, key: str) -> Ticket | None:
        self._expire()
        return self.tickets.pop(key, None)

    def _serialize_tickets(self, status: str) -> list[dict]:
        self._expire()
        return [
            dict(
                id=key,
                **asdict(ticket.action),
                category=ticket.category,
                session_key=ticket.session_key,
                session_scoped=ticket.session_scoped,
                expires_at=ticket.expires_at,
                status=ticket.status,
            )
            for key, ticket in self.tickets.items()
            if ticket.status == status
        ]

    def pending(self):
        return self._serialize_tickets("pending")

    def approved_unconsumed(self):
        return self._serialize_tickets("approved")

    def decide(
        self, key: str, decision: DecisionKind, *, apply_session: bool = True
    ) -> Ticket | None:
        self._expire()
        ticket = self.tickets.get(key)
        if not ticket or ticket.status != "pending":
            return None
        if decision == "deny":
            ticket.status = "denied"
            return ticket
        ticket.status = "approved"
        if apply_session and decision in ("session", "forever"):
            if decision == "session":
                self.grant_session(
                    ticket.action.client_id,
                    ticket.session_key,
                    ticket.category,
                    expires_at=ticket.session_exp,
                )
            self.tickets.pop(key, None)
        return ticket

    def require(
        self,
        action: Action,
        version: str,
        category: str = "",
        session_key: str = "",
        session_scoped: bool = False,
        session_exp: float | None = None,
    ) -> dict | None:
        self._expire()
        for key, ticket in list(self.tickets.items()):
            if ticket.action != action:
                continue
            if ticket.version != version:
                del self.tickets[key]
                break
            if ticket.status == "pending":
                return {"status": "pending", "approval_id": key}
            del self.tickets[key]
            if ticket.status == "denied":
                raise PermissionError
            return None
        if len(self.tickets) >= 64:
            raise PermissionError
        key = str(uuid4())
        expiry = datetime.now(UTC) + timedelta(seconds=TTL)
        self.tickets[key] = Ticket(
            action,
            version,
            category,
            session_key,
            session_scoped,
            monotonic() + TTL,
            expiry.isoformat(),
            session_exp=session_exp,
        )
        return {"status": "pending", "approval_id": key}
