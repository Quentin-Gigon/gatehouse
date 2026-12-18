"""Secret requests: an agent asks the person for a value (API key, pairing code, sudo password).

The person answers in a prompt in the Gatehouse app, never in the agent's chat. The value travels
from the app to the broker over the app's authenticated channel, stays in the broker's memory only
(never in state.db or the audit log), and is handed out exactly once, to the agent that asked.

This is a different thing from website credentials. Those are never returned to anyone. A secret
request hands a value the person chose to give to an agent; what it keeps out of reach is the chat
transcript, the model's context and the harness's logs, not the agent's own user account.
"""
from __future__ import annotations

import re
import secrets
import time
import unicodedata
from dataclasses import dataclass, field

PENDING, PROVIDED, DECLINED, EXPIRED, CANCELLED, REDEEMED = (
    "pending", "provided", "declined", "expired", "cancelled", "redeemed")
TERMINAL = {DECLINED, EXPIRED, CANCELLED, REDEEMED}

DEFAULT_WAIT = 300.0
MIN_WAIT, MAX_WAIT = 30.0, 900.0
ABANDON_AFTER = 20.0          # no status poll for this long: the agent's run is gone, close the prompt
UNREDEEMED_TTL = 600.0        # a provided value nobody collected is dropped after this
FORGET_AFTER = 3600.0         # finished requests are forgotten after this
MAX_PENDING_PER_AGENT = 3
MAX_VALUE = 16 * 1024
LIMITS = {"label": 120, "reason": 500, "placeholder": 80}


SCHEME = "gatehouse://"


def slug(name: str) -> str:
    s = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", s).strip("-") or "item"


def references(creds) -> dict:
    """Each account's reference: gatehouse://<name-slug>, or gatehouse://<id> when two names collide.
    A reference names an account for Gatehouse to use (sign in); it never stands for its password."""
    counts: dict[str, int] = {}
    for c in creds:
        counts[slug(c.name)] = counts.get(slug(c.name), 0) + 1
    return {c.id: SCHEME + (slug(c.name) if counts[slug(c.name)] == 1 else c.id) for c in creds}


def resolve_reference(creds, text):
    """The account a reference names ('gatehouse://moodle', by name slug or id), or None."""
    s = str(text or "").strip()
    if not s.lower().startswith(SCHEME) or len(s) > 200:
        return None
    name = s[len(SCHEME):].strip("/").lower()
    if not name or "/" in name:
        return None
    refs = references(creds)
    hits = [c for c in creds if refs[c.id] == SCHEME + name or c.id == name]
    return hits[0] if len(hits) == 1 else None


def clean_text(value, limit: int) -> str:
    """Agent-written text shown to the person: one line, no control or bidi-override characters."""
    s = "" if value is None else str(value)
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if ch in "\n\r\t":
            out.append(" ")
        elif cat.startswith("C"):        # control, format (incl. bidi overrides), private use, unassigned
            continue
        else:
            out.append(ch)
    return " ".join("".join(out).split())[:limit]


@dataclass
class SecretRequest:
    id: str
    agent_id: str
    label: str
    reason: str
    placeholder: str
    expires_at: float
    created_at: float = field(default_factory=time.time)
    last_poll: float = field(default_factory=time.time)
    status: str = PENDING
    detail: str = "waiting_for_the_user"
    value: str | None = field(default=None, repr=False)
    answered_at: float | None = None

    def public(self) -> dict:
        """What the agent may see. Never the value."""
        return {"request_id": self.id, "status": self.status, "detail": self.detail,
                "expires_at": round(self.expires_at)}

    def prompt(self, agent_name: str) -> dict:
        """What the app needs to show the prompt."""
        return {"type": "secret_request", "request_id": self.id, "agent": agent_name, "label": self.label,
                "reason": self.reason, "placeholder": self.placeholder, "expires_at": round(self.expires_at)}


class SecretDesk:
    """In-memory book of secret requests. All methods are synchronous; the broker does the I/O."""

    def __init__(self, abandon_after: float = ABANDON_AFTER):
        self.requests: dict[str, SecretRequest] = {}
        self.abandon_after = abandon_after

    def open(self, agent_id: str, p: dict, now: float | None = None) -> SecretRequest | str:
        """A new pending request, or a fixed word saying why not."""
        now = time.time() if now is None else now
        label = clean_text(p.get("label"), LIMITS["label"])
        if not label:
            return "label_required"
        pending = [r for r in self.requests.values() if r.agent_id == agent_id and r.status == PENDING]
        if len(pending) >= MAX_PENDING_PER_AGENT:
            return "too_many_pending_requests"
        try:
            wait = float(p.get("wait_seconds", DEFAULT_WAIT))
        except (TypeError, ValueError):
            wait = DEFAULT_WAIT
        wait = min(max(wait, MIN_WAIT), MAX_WAIT)
        req = SecretRequest("sec_" + secrets.token_hex(10), agent_id, label,
                            clean_text(p.get("reason"), LIMITS["reason"]),
                            clean_text(p.get("placeholder"), LIMITS["placeholder"]), now + wait,
                            created_at=now, last_poll=now)
        self.requests[req.id] = req
        return req

    def own(self, agent_id: str, request_id) -> SecretRequest | None:
        req = self.requests.get(str(request_id or ""))
        return req if req and req.agent_id == agent_id else None

    def poll(self, req: SecretRequest, now: float | None = None) -> None:
        req.last_poll = time.time() if now is None else now

    def answer(self, request_id, value, declined: bool, now: float | None = None) -> SecretRequest | None:
        """The person answered in the app. Only a pending request can be answered, once."""
        req = self.requests.get(str(request_id or ""))
        if req is None or req.status != PENDING:
            return None
        now = time.time() if now is None else now
        if declined or not isinstance(value, str) or not value:
            req.status, req.detail = DECLINED, "the_user_declined"
        elif len(value) > MAX_VALUE:
            req.status, req.detail = DECLINED, "value_too_long"
        else:
            req.status, req.detail, req.value = PROVIDED, "ready", value
        req.answered_at = now
        return req

    def redeem(self, req: SecretRequest) -> str | None:
        """Hand the value out once, then forget it."""
        if req.status != PROVIDED or req.value is None:
            return None
        value, req.value = req.value, None
        req.status, req.detail = REDEEMED, "delivered"
        return value

    def cancel(self, req: SecretRequest, detail: str = "cancelled_by_agent") -> bool:
        """Close a request that has not been collected yet. True if the app's prompt must close."""
        if req.status not in (PENDING, PROVIDED):
            return False
        was_pending = req.status == PENDING
        req.value = None
        req.status, req.detail = CANCELLED, detail
        return was_pending

    def sweep(self, now: float | None = None) -> list[SecretRequest]:
        """Expire, abandon and forget. Returns requests whose prompt the app must close."""
        now = time.time() if now is None else now
        close = []
        for req in list(self.requests.values()):
            if req.status == PENDING and now >= req.expires_at:
                req.status, req.detail = EXPIRED, "the_user_did_not_answer_in_time"
                close.append(req)
            elif req.status == PENDING and now - req.last_poll > self.abandon_after:
                req.status, req.detail = CANCELLED, "the_agent_stopped_waiting"
                close.append(req)
            elif req.status == PROVIDED and now - (req.answered_at or now) > UNREDEEMED_TTL:
                req.value = None
                req.status, req.detail = EXPIRED, "not_collected_in_time"
            elif req.status in TERMINAL and now - req.created_at > FORGET_AFTER:
                del self.requests[req.id]
        return close

    def pending(self) -> list[SecretRequest]:
        return [r for r in self.requests.values() if r.status == PENDING]

    def drop_agent(self, agent_id: str) -> list[SecretRequest]:
        """A revoked agent loses its open requests."""
        close = []
        for req in self.requests.values():
            if req.agent_id == agent_id and self.cancel(req, "agent_revoked"):
                close.append(req)
        return close
