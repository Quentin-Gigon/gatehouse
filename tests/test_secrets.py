"""Secret requests: an agent asks, the person answers in the app, the value is handed out once."""
import asyncio
import json
import os
import stat
import threading
import time

from gatehouse import secret_requests as S
from gatehouse.client import BrokerClient
from gatehouse.mcp_adapter import Adapter

from test_safari import connect_filler, register_filler

VALUE = "sk-test-0123456789-not-a-real-key"


async def admin(env, path, body):
    token = env.store.add_admin_token(600)
    async with env.http.post(f"http://127.0.0.1:{env.port}/admin/{path}",
                             headers={"Authorization": f"Bearer {token}"}, json=body) as r:
        return await r.json()


async def app(env, enabled=True):
    """Switch the feature on and connect a stand-in for the Gatehouse app."""
    if enabled:
        await admin(env, "secrets/settings", {"enabled": True})
    return await connect_filler(env, await register_filler(env))


async def next_msg(ws, kind, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = await ws.receive_json(timeout=max(0.1, end - time.monotonic()))
        if m.get("type") == kind:
            return m
    raise AssertionError(f"no {kind}")


async def test_off_by_default_and_needs_the_app(env):
    _, r = await env.api("/v1/secret/request", {"label": "API key", "reason": "deploy"})
    assert r["status"] == "permission_denied" and r["request_id"] is None
    await admin(env, "secrets/settings", {"enabled": True})
    _, r = await env.api("/v1/secret/request", {"label": "API key", "reason": "deploy"})
    assert (r["status"], r["detail"]) == ("app_not_running", "gatehouse_app_not_running_ask_the_user_to_open_it")


async def test_answer_is_redeemed_once_and_never_stored(env):
    ws = await app(env)
    _, r = await env.api("/v1/secret/request", {"label": "OpenAI‮ key\x1b[31m", "reason": "run\nthe tests"})
    assert r["status"] == "pending"
    prompt = await next_msg(ws, "secret_request")
    assert prompt["request_id"] == r["request_id"] and prompt["agent"] == "test-agent"
    assert prompt["label"] == "OpenAI key[31m" and prompt["reason"] == "run the tests"   # no bidi/escape chars
    assert "value" not in prompt
    _, s = await env.api("/v1/secret/redeem", {"request_id": r["request_id"]})
    assert s["status"] == "pending" and "value" not in s                                # nothing to hand out yet
    await ws.send_json({"type": "secret_answer", "request_id": r["request_id"], "value": VALUE})
    for _ in range(50):
        _, s = await env.api("/v1/secret/status", {"request_id": r["request_id"]})
        if s["status"] != "pending":
            break
        await asyncio.sleep(0.05)
    assert s["status"] == "provided" and "value" not in s
    _, got = await env.api("/v1/secret/redeem", {"request_id": r["request_id"]})
    assert got["value"] == VALUE
    _, again = await env.api("/v1/secret/redeem", {"request_id": r["request_id"]})
    assert again["status"] == "redeemed" and "value" not in again
    await ws.send_json({"type": "secret_answer", "request_id": r["request_id"], "value": "second"})   # too late
    await ws.close()
    for f in env.paths.home.rglob("*"):
        if f.is_file():
            assert VALUE.encode() not in f.read_bytes(), f
    assert all(VALUE not in json.dumps(dict(row)) for row in env.store.audit_rows(200))


async def test_other_agents_cannot_read_or_redeem(env):
    ws = await app(env)
    _, r = await env.api("/v1/secret/request", {"label": "token", "reason": "x"})
    await next_msg(ws, "secret_request")
    await ws.send_json({"type": "secret_answer", "request_id": r["request_id"], "value": VALUE})
    other = env.store.add_agent("other")
    oc = BrokerClient(env.client.url, other["agent_id"], other["sign_key"])
    for path in ("/v1/secret/status", "/v1/secret/redeem", "/v1/secret/cancel"):
        _, x = await env.api(path, {"request_id": r["request_id"]}, client=oc)
        assert x["status"] == "unknown_request" and "value" not in x
    await asyncio.sleep(0.2)
    _, got = await env.api("/v1/secret/redeem", {"request_id": r["request_id"]})
    assert got["value"] == VALUE
    await ws.close()


async def test_decline_cancel_and_reconnect(env):
    ws = await app(env)
    _, a = await env.api("/v1/secret/request", {"label": "one", "reason": "x"})
    _, b = await env.api("/v1/secret/request", {"label": "two", "reason": "x"})
    await ws.send_json({"type": "secret_answer", "request_id": a["request_id"], "declined": True})
    await asyncio.sleep(0.2)
    _, s = await env.api("/v1/secret/status", {"request_id": a["request_id"]})
    assert (s["status"], s["detail"]) == ("declined", "the_user_declined")
    _, c = await env.api("/v1/secret/cancel", {"request_id": b["request_id"]})
    assert c["status"] == "cancelled"
    closed = await next_msg(ws, "secret_close")
    assert closed["request_id"] == b["request_id"]
    # A pending prompt is shown again to an app that reconnects.
    _, d = await env.api("/v1/secret/request", {"label": "three", "reason": "x"})
    await ws.close()
    ws2 = await connect_filler(env, await register_filler(env))
    assert (await next_msg(ws2, "secret_request"))["request_id"] == d["request_id"]
    assert (await next_msg(ws2, "secret_sync"))["pending"] == [d["request_id"]]
    await ws2.close()


async def test_abandoned_prompt_closes(env):
    env.broker.secrets.abandon_after = 0.5
    ws = await app(env)
    _, r = await env.api("/v1/secret/request", {"label": "pairing code", "reason": "x"})
    await next_msg(ws, "secret_request")
    closed = await next_msg(ws, "secret_close", timeout=4)
    assert closed["request_id"] == r["request_id"]
    _, s = await env.api("/v1/secret/status", {"request_id": r["request_id"]})
    assert (s["status"], s["detail"]) == ("cancelled", "the_agent_stopped_waiting")
    await ws.close()


async def test_turning_off_closes_open_prompts(env):
    ws = await app(env)
    _, r = await env.api("/v1/secret/request", {"label": "k", "reason": "x"})
    await next_msg(ws, "secret_request")
    await admin(env, "secrets/settings", {"enabled": False})
    assert (await next_msg(ws, "secret_close"))["request_id"] == r["request_id"]
    await ws.close()


def test_desk_limits_and_expiry():
    d = S.SecretDesk()
    assert d.open("a", {"label": "  "}) == "label_required"
    reqs = [d.open("a", {"label": f"k{i}", "wait_seconds": 1}, now=0) for i in range(3)]
    assert d.open("a", {"label": "k4"}, now=0) == "too_many_pending_requests"
    assert reqs[0].expires_at == S.MIN_WAIT
    assert d.answer(reqs[1].id, "x" * (S.MAX_VALUE + 1), False, now=1).detail == "value_too_long"
    d.answer(reqs[2].id, "v", False, now=1)
    closed = d.sweep(now=S.MIN_WAIT)
    assert [r.id for r in closed] == [reqs[0].id] and reqs[0].status == S.EXPIRED
    d.sweep(now=1 + S.UNREDEEMED_TTL + 1)
    assert reqs[2].status == S.EXPIRED and reqs[2].value is None


async def test_adapter_writes_an_owner_only_file(env, tmp_path):
    ws = await app(env)
    adapter = Adapter(env.client, secret_dir=tmp_path / "secrets")
    msg = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
           "params": {"name": "request_secret", "arguments": {"label": "sudo password", "reason": "install"}}}
    call = asyncio.create_task(asyncio.to_thread(adapter.handle, msg))
    prompt = await next_msg(ws, "secret_request")
    await ws.send_json({"type": "secret_answer", "request_id": prompt["request_id"], "value": VALUE})
    reply = await asyncio.wait_for(call, 10)
    text = reply["result"]["content"][0]["text"]
    assert VALUE not in text
    out = json.loads(text)
    assert out["status"] == "provided"
    f = tmp_path / "secrets" / f"{prompt['request_id']}.secret"
    assert out["file"] == str(f) and f.read_text() == VALUE
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and stat.S_IMODE(f.parent.stat().st_mode) == 0o700
    assert adapter.discard_secret({"file": "/etc/hosts"})["status"] == "refused"
    assert adapter.discard_secret({"file": str(f)})["status"] == "discarded" and not f.exists()
    old = adapter._write_secret("sec_old", "x")
    os.utime(old, (time.time() - 25 * 3600,) * 2)
    adapter.sweep_secret_files()
    assert not old.exists()
    await ws.close()


async def test_adapter_cancellation_closes_the_prompt(env, tmp_path):
    ws = await app(env)
    adapter = Adapter(env.client, secret_dir=tmp_path)
    msg = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
           "params": {"name": "request_secret", "arguments": {"label": "k", "reason": "x"}}}
    call = asyncio.create_task(asyncio.to_thread(adapter.handle, msg))
    prompt = await next_msg(ws, "secret_request")
    threading.Timer(0.1, lambda: adapter.cancelled.add(9)).start()    # what the reader thread does
    closed = await next_msg(ws, "secret_close")
    assert closed["request_id"] == prompt["request_id"]
    reply = await asyncio.wait_for(call, 10)
    assert json.loads(reply["result"]["content"][0]["text"])["status"] == "cancelled"
    await ws.close()


async def test_stdio_adapter_cancel_closes_the_prompt(env, tmp_path):
    """The real adapter process: a cancellation arriving mid-wait reaches the broker and the app."""
    import subprocess
    import sys
    from pathlib import Path

    ws = await app(env)
    cfg = tmp_path / "agent.json"
    cfg.write_text(json.dumps({"url": env.client.url, "agent_id": env.agent["agent_id"], "sign_key": env.agent["sign_key"]}))
    src = str(Path(__file__).parent.parent / "src")
    proc = subprocess.Popen([sys.executable, "-m", "gatehouse.mcp_adapter"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            env={**os.environ, "GATEHOUSE_AGENT_CONFIG": str(cfg), "GATEHOUSE_SECRETS_DIR": str(tmp_path / "s"),
                                 "PYTHONPATH": src}, text=True)

    def send(m):
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        init = json.loads(await asyncio.to_thread(proc.stdout.readline))
        assert "request_secret" in init["result"]["instructions"]
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in json.loads(await asyncio.to_thread(proc.stdout.readline))["result"]["tools"]}
        assert {"request_secret", "discard_secret"} <= names
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
              "params": {"name": "request_secret", "arguments": {"label": "k", "reason": "x"}}})
        prompt = await next_msg(ws, "secret_request")
        send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 3}})
        assert (await next_msg(ws, "secret_close"))["request_id"] == prompt["request_id"]
        reply = json.loads(await asyncio.wait_for(asyncio.to_thread(proc.stdout.readline), 10))
        assert reply["id"] == 3 and json.loads(reply["result"]["content"][0]["text"])["status"] == "cancelled"
    finally:
        proc.stdin.close()
        proc.wait(5)
        await ws.close()


def test_references_name_accounts():
    from gatehouse.vault import new_credential
    a = new_credential("Moodle ETH", "q", "pw", origins=["https://moodle.example"])
    c1, c2 = new_credential("Twin", "", "1"), new_credential("Twin", "", "2")
    creds = [a, c1, c2]
    refs = S.references(creds)
    assert refs[a.id] == "gatehouse://moodle-eth" and refs[c1.id] == f"gatehouse://{c1.id}"   # collision: id
    assert S.resolve_reference(creds, " GATEHOUSE://Moodle-ETH/ ") is a
    assert S.resolve_reference(creds, f"gatehouse://{c2.id}") is c2
    for bad in ("gatehouse://twin", "gatehouse://moodle-eth/password", "op://x/y/z", "gatehouse://", "moodle-eth"):
        assert S.resolve_reference(creds, bad) is None, bad


async def test_reference_signs_in_and_never_returns_the_password(env):
    from fakesite import PASSWORD
    from gatehouse import login as L
    cid = env.add_account()                                   # "Synthetic Books"
    other = env.add_account()                                 # same name: references fall back to ids
    env.grant(cid)
    ref = f"gatehouse://{cid}"
    r = await env.login(ref)
    assert r["status"] == L.SIGNED_IN and r["account_id"] == cid
    assert PASSWORD not in json.dumps(r)
    for unknown in (f"gatehouse://{other}", "gatehouse://synthetic-books", "gatehouse://nope"):
        sid = await env.session_id()
        _, d = await env.api("/v1/login", {"account_id": unknown, "browser_session_id": sid})
        assert (d["status"], d["detail"]) == (L.PERMISSION_DENIED, "not_authorized"), unknown   # no grant / ambiguous / unknown alike


async def test_no_agent_or_admin_route_returns_a_stored_password(env):
    from fakesite import PASSWORD
    cid = env.add_account()
    env.grant(cid)
    ws = await app(env)
    _, r = await env.api("/v1/secret/request", {"label": "Moodle password", "reason": "x", "reference": "gatehouse://synthetic-books"})
    prompt = await next_msg(ws, "secret_request")
    assert PASSWORD not in json.dumps(prompt) and "source" not in prompt
    token = env.store.add_admin_token(600)
    for path in ("secret/release", "secret/add"):                       # no such routes
        async with env.http.post(f"http://127.0.0.1:{env.port}/admin/{path}", headers={"Authorization": f"Bearer {token}"},
                                 json={"request_id": r["request_id"], "account_id": cid}) as resp:
            assert resp.status == 404
    overview = await admin(env, "overview", {})
    assert PASSWORD not in json.dumps(overview)
    assert any(a["reference"] == "gatehouse://synthetic-books" for a in overview["accounts"])
    await ws.close()
