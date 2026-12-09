"""MCP adapter (stdio). Exposes the broker's agent API as tools.

Implements the small part of the Model Context Protocol needed for tools, on
the standard library only, so the adapter has no dependency of its own. It
holds the agent's request-signing key; it never sees credential values because
the broker never returns any.

Config: a JSON file {"url","agent_id","sign_key"} named by GATEHOUSE_AGENT_CONFIG.

One exception to "never sees a value": request_secret. There the person types a value for the agent
in the Gatehouse app; this adapter collects it once and writes it to an owner-only file, so the
value reaches the agent's commands without passing through the chat or the model.
"""
from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
from pathlib import Path

from .client import BrokerClient

PROTOCOL = "2025-06-18"
WAITING = ("in_progress", "human_verification_required")

INSTRUCTIONS = """Gatehouse signs you in to websites the user has authorized, without ever showing you the password.

- Call list_authorized_accounts to see which accounts you may use. If the account you need is not listed, ask the user to allow it in the Gatehouse app (Websites, then switch your app on); do not ask for the password.
- Browse those sites with the `gatehouse-browser` tools. They drive the browser that holds your signed-in sessions; other browsers are not signed in by request_login.
- Exception, computer use in Safari: if you work by controlling the user's screen in Safari, call sign_in_in_safari instead. The Gatehouse app types the login into Safari for you; keep your hands off the keyboard and mouse until it returns. It only works for accounts the user allowed in Safari.
- To sign in: open the site with gatehouse-browser, call request_login with the account_id, and on signed_in or already_signed_in continue in gatehouse-browser. The broker closes the browser connection while it types and your tabs are replaced by one signed-in tab; take a fresh snapshot before acting.
- human_verification_required: the site wants a CAPTCHA or a code. Tell the user Gatehouse is waiting for them (the app shows a notification; in a terminal, `gatehouse-admin handoff`), then poll get_login_status.
- permission_required: tell the user to open Gatehouse, Needs You, and allow or deny the request. login_failed or permission_denied: stop and tell the user; never retry login_failed.
- Never type passwords or one-time codes yourself and never ask the user for them.
- When you need a value only the user has (an API key, a pairing code, a sudo password), call request_secret instead of asking in chat.
- If you ask the user for a website password and they answer with a Gatehouse reference such as gatehouse://moodle, pass it to request_login as account_id. Gatehouse signs you in; you never get the password, and there is no way to get it. The user answers in a private prompt in the Gatehouse app; you get the path of an owner-only file holding the value. Use it only inside the command that needs it, for example `sudo -S -p '' cmd < "$FILE"` or `TOKEN="$(cat "$FILE")" cmd`. Never print, echo, cat or log the file, and never copy the value into chat, code or another file. Don't use it for website logins Gatehouse already keeps: use request_login."""

TOOLS = [
    {"name": "list_authorized_accounts",
     "description": "List the accounts the user has authorized you to sign in to. Returns names, usernames and websites, never passwords.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "request_login",
     "description": ("Ask the broker to sign the shared browser in to an authorized account. The broker types the credentials itself; "
                     "your browser connection is closed while it does and you must reconnect afterwards. Waits up to wait_seconds, "
                     "then returns a status: signed_in, already_signed_in, permission_required, permission_denied, vault_locked, "
                     "human_verification_required, login_failed, unsupported_login_flow or in_progress. Do not retry login_failed; "
                     "tell the user instead. On human_verification_required ask the user to run `gatehouse-admin handoff`."),
     "inputSchema": {"type": "object", "required": ["account_id"], "properties": {
         "account_id": {"type": "string", "description": "An account_id from list_authorized_accounts, or a gatehouse:// reference the user gave you."},
         "browser_session_id": {"type": "string", "description": "Defaults to your current browser session."},
         "wait_seconds": {"type": "number", "default": 60}}}},
    {"name": "sign_in_in_safari",
     "description": ("For agents that control the user's screen (computer use) and work in Safari. The Gatehouse app opens the "
                     "account's sign-in page in a new Safari tab and types the credentials itself; you never see them. Do not "
                     "touch the keyboard or mouse until this returns. Only works for accounts the user allowed in Safari and while "
                     "the Gatehouse app is running. Returns signed_in, login_failed (do not retry; tell the user), "
                     "unsupported_login_flow, permission_denied or permission_required. If a CAPTCHA appears on screen, ask the user to solve it."),
     "inputSchema": {"type": "object", "required": ["account_id"], "properties": {
         "account_id": {"type": "string"}, "wait_seconds": {"type": "number", "default": 120}}}},
    {"name": "request_secret",
     "description": ("Ask the user privately for a value only they have: an API key, token, pairing code or sudo password. "
                     "The Gatehouse app shows a private prompt; the value never appears in the chat. Waits up to "
                     "wait_seconds for the answer. On status provided, `file` is the path of an owner-only file holding "
                     "the value (no trailing newline), valid for 24 hours: pass it to the command that needs it, e.g. "
                     "`sudo -S -p '' cmd < FILE` or `KEY=\"$(cat FILE)\" cmd`, and never print or read it into the "
                     "conversation. Other statuses: declined, expired, cancelled, permission_denied (secret requests "
                     "are off; ask the user to turn them on in Gatehouse Settings), app_not_running. Do not ask again "
                     "after declined unless the user tells you to. Not for website logins: use request_login, which "
                     "also accepts a gatehouse:// reference the user gives you."),
     "inputSchema": {"type": "object", "required": ["label", "reason"], "properties": {
         "label": {"type": "string", "description": "What you need, in a few words, e.g. 'OpenAI API key' or 'sudo password'."},
         "reason": {"type": "string", "description": "One sentence on what you will use it for, shown to the user."},
         "placeholder": {"type": "string", "description": "Optional hint for the input, e.g. 'sk-...'."},
         "wait_seconds": {"type": "number", "default": 300, "description": "How long the prompt stays open (30-900)."}}}},
    {"name": "discard_secret",
     "description": "Delete a secret file from request_secret once you no longer need it.",
     "inputSchema": {"type": "object", "required": ["file"], "properties": {"file": {"type": "string"}}}},
    {"name": "get_login_status", "description": "Check a login request, e.g. while the user completes a CAPTCHA or MFA prompt.",
     "inputSchema": {"type": "object", "required": ["request_id"], "properties": {"request_id": {"type": "string"}}}},
    {"name": "logout",
     "description": "Remove the local browser session (cookies, storage) for an account's websites. Does not end the session on the website's servers.",
     "inputSchema": {"type": "object", "required": ["account_id"], "properties": {
         "account_id": {"type": "string"}, "browser_session_id": {"type": "string"}}}},
]


SECRET_FILE_TTL = 24 * 3600.0
WAITING_SECRET = ("pending",)


def secrets_dir() -> Path:
    return Path(os.environ.get("GATEHOUSE_SECRETS_DIR", "~/.config/gatehouse/secrets")).expanduser()


class Adapter:
    def __init__(self, client: BrokerClient, secret_dir: Path | None = None):
        self.c = client
        self.secret_dir = secret_dir or secrets_dir()
        self.cancelled: set = set()          # MCP request ids the client cancelled (filled by the reader thread)
        self.closed = threading.Event()      # the client went away: stdin closed
        self.current_id = None

    # --- secret files ------------------------------------------------------------
    def _ensure_dir(self) -> Path:
        d = self.secret_dir
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        return d

    def sweep_secret_files(self, now: float | None = None) -> None:
        """Delete secret files older than 24 hours."""
        now = time.time() if now is None else now
        try:
            entries = list(self.secret_dir.iterdir())
        except OSError:
            return
        for f in entries:
            try:
                if f.is_file() and not f.is_symlink() and now - f.stat().st_mtime > SECRET_FILE_TTL:
                    f.unlink()
            except OSError:
                pass

    def _write_secret(self, request_id: str, value: str) -> Path:
        d = self._ensure_dir()
        path = d / f"{request_id}.secret"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(value)
        return path

    def _stopped(self) -> bool:
        return self.closed.is_set() or (self.current_id is not None and self.current_id in self.cancelled)

    def request_secret(self, args: dict) -> dict:
        self.sweep_secret_files()
        body = {k: args.get(k) for k in ("label", "reason", "placeholder", "wait_seconds") if args.get(k) is not None}
        _, r = self.c.call("/v1/secret/request", body)
        rid = r.get("request_id")
        while rid and r.get("status") in WAITING_SECRET:
            if self._stopped():
                _, r = self.c.call("/v1/secret/cancel", {"request_id": rid})
                return r
            time.sleep(1.0)
            _, r = self.c.call("/v1/secret/status", {"request_id": rid})
        if not rid or r.get("status") != "provided":
            return r
        _, got = self.c.call("/v1/secret/redeem", {"request_id": rid})
        value = got.pop("value", None)
        if not isinstance(value, str):
            return got
        path = self._write_secret(rid, value)
        del value
        return {"request_id": rid, "status": "provided", "delivery": "file", "file": str(path),
                "expires_at": round(time.time() + SECRET_FILE_TTL),
                "usage": "Pass the file to the one command that needs it, e.g. `sudo -S -p '' cmd < FILE` or "
                         "`KEY=\"$(cat FILE)\" cmd`. Never print or read it into the conversation."}

    def discard_secret(self, args: dict) -> dict:
        try:
            f = Path(str(args.get("file") or ""))
            if f.parent.resolve() != self.secret_dir.resolve() or not f.name.endswith(".secret") or f.is_symlink():
                return {"status": "refused", "detail": "not_a_gatehouse_secret_file"}
            f.unlink()
            return {"status": "discarded"}
        except FileNotFoundError:
            return {"status": "discarded", "detail": "already_gone"}
        except OSError:
            return {"status": "refused", "detail": "could_not_delete"}

    def _session(self, args: dict) -> str | None:
        return args.get("browser_session_id") or self.c.call("/v1/browser")[1].get("browser_session_id")

    def tool(self, name: str, args: dict) -> dict:
        if name == "list_authorized_accounts":
            return self.c.call("/v1/accounts")[1]
        if name == "request_login":
            _, r = self.c.call("/v1/login", {"account_id": args.get("account_id"), "browser_session_id": self._session(args)})
            end = time.time() + min(float(args.get("wait_seconds", 60)), 600)
            while r.get("request_id") and r.get("status") == "in_progress" and time.time() < end:
                time.sleep(1.0)
                _, r = self.c.call("/v1/login/status", {"request_id": r["request_id"]})
            return r
        if name == "sign_in_in_safari":
            _, r = self.c.call("/v1/safari/login", {"account_id": args.get("account_id")})
            end = time.time() + min(float(args.get("wait_seconds", 120)), 600)
            while r.get("request_id") and r.get("status") == "in_progress" and time.time() < end:
                time.sleep(1.0)
                _, r = self.c.call("/v1/login/status", {"request_id": r["request_id"]})
            return r
        if name == "request_secret":
            return self.request_secret(args)
        if name == "discard_secret":
            return self.discard_secret(args)
        if name == "get_login_status":
            return self.c.call("/v1/login/status", {"request_id": args.get("request_id")})[1]
        if name == "logout":
            return self.c.call("/v1/logout", {"account_id": args.get("account_id"), "browser_session_id": self._session(args)})[1]
        raise KeyError(name)

    def handle(self, msg: dict) -> dict | None:
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:
            return None  # notification
        if method == "initialize":
            result = {"protocolVersion": (msg.get("params") or {}).get("protocolVersion", PROTOCOL),
                      "capabilities": {"tools": {}}, "serverInfo": {"name": "gatehouse", "version": "0.3.0"},
                      "instructions": INSTRUCTIONS}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = msg.get("params") or {}
            self.current_id = mid
            try:
                data = self.tool(params.get("name", ""), params.get("arguments") or {})
                result = {"content": [{"type": "text", "text": json.dumps(data)}], "isError": False}
            except KeyError:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool"}}
            except Exception:
                result = {"content": [{"type": "text", "text": json.dumps({"status": "broker_unreachable"})}], "isError": True}
            finally:
                self.current_id = None
                self.cancelled.discard(mid)
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}


def main() -> None:
    path = os.environ.get("GATEHOUSE_AGENT_CONFIG")
    if not path:
        print("GATEHOUSE_AGENT_CONFIG is not set", file=sys.stderr)
        raise SystemExit(2)
    with open(os.path.expanduser(path)) as f:
        cfg = json.load(f)
    adapter = Adapter(BrokerClient(cfg["url"], cfg["agent_id"], cfg["sign_key"]))
    adapter.sweep_secret_files()
    inbox: queue.Queue = queue.Queue()
    threading.Thread(target=read_stdin, args=(sys.stdin, adapter, inbox), daemon=True).start()
    while True:
        msg = inbox.get()
        if msg is None:
            return
        reply = adapter.handle(msg) if isinstance(msg, dict) else \
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


def read_stdin(stream, adapter: Adapter, inbox: queue.Queue) -> None:
    """Read messages while a tool call may still be running, so a cancellation (the user interrupted
    the agent) or the client going away can close a waiting secret prompt at once."""
    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            inbox.put("parse error")
            continue
        if isinstance(msg, dict) and msg.get("method") == "notifications/cancelled":
            adapter.cancelled.add((msg.get("params") or {}).get("requestId"))
            continue
        inbox.put(msg)
    adapter.closed.set()
    inbox.put(None)


if __name__ == "__main__":
    main()
