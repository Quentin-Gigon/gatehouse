# Agent interface

## MCP tools (`gatehouse-mcp`)

| Tool | Arguments | Returns |
|---|---|---|
| `list_authorized_accounts` | none | `{status, accounts:[{account_id, name, username, origins, has_totp}]}` |
| `request_login` | `account_id` (or a `gatehouse://` reference), optional `browser_session_id`, optional `wait_seconds` (default 60) | `{request_id, account_id, status, detail}` |
| `get_login_status` | `request_id` | same shape |
| `logout` | `account_id`, optional `browser_session_id` | `{account_id, status, detail}` |
| `request_secret` | `label`, `reason`, optional `placeholder`, optional `wait_seconds` (default 300, 30–900) | `{request_id, status, detail}`; on `provided` also `file`, `expires_at` |
| `discard_secret` | `file` | `{status}` |

There is no tool, endpoint or parameter that returns a website password or TOTP value. `request_secret` hands the agent a value the person typed for it; see [Secret requests](#secret-requests).

The adapter reads `GATEHOUSE_AGENT_CONFIG`, a JSON file `{"url", "agent_id", "sign_key"}` written by `gatehouse agent add`.

### Statuses

| Status | Meaning | What the agent should do |
|---|---|---|
| `signed_in` | Login completed | Reconnect the browser tool and continue |
| `already_signed_in` | A session was already there | Continue |
| `in_progress` | Still working | Poll `get_login_status` |
| `human_verification_required` | A person must finish a challenge | Tell the user to run `gatehouse-admin handoff`; poll |
| `permission_required` | Grant expired, used up, or the site redirected to a website not approved | Tell the user; they run `gatehouse approvals` |
| `permission_denied` | No grant, revoked, logins disabled, or unknown account | Stop |
| `vault_locked` | Broker running without the vault key | Tell the user |
| `login_failed` | Rejected credentials, timeout, navigation or page error | Stop. Do not retry |
| `unsupported_login_flow` | No recognizable form | Stop |
| `cancelled` | Cancelled by the agent | n/a |

`detail` is a fixed word such as `credentials_rejected`, `redirected_to_unapproved_origin`, `form_action_mismatch`, `human_verification_timeout`, `blocked_after_repeated_failures_user_must_reset`. It never contains page content or values.

## Gatehouse references

Every account has a reference: `gatehouse://<name>` (the name lower-cased, other characters turned into `-`), or `gatehouse://<id>` when two accounts share a name. The app shows it with a copy button on each website.

When an agent asks you for a website password, answer with the reference instead. The agent passes it to `request_login` as `account_id` and Gatehouse signs in as usual. A reference names an account for Gatehouse to use; it never stands for the password, and no tool, endpoint or app screen turns it into one. A reference to an account the agent has no access to, an ambiguous one and an unknown one all return `permission_denied` / `not_authorized`.

## Secret requests

When an agent needs a value only the person has (an API key, a pairing code, a sudo password), it calls `request_secret` instead of asking in chat. The feature is off until the person switches on **Settings › Let agents ask you for secrets**, and it needs the Gatehouse app running.

1. The broker opens a request (in memory only) and sends the app a prompt: the agent's name, its `label`, `reason` and `placeholder`, cleaned of control and bidi characters and cut to 120/500/80 characters. The app shows a floating panel and a notification.
2. The person types the value, gives a 1Password reference (`op://vault/item/field`, read by the app with `op read` as the person), or declines.
3. The app sends the answer over its authenticated channel. The broker keeps the value in memory, never in `state.db` or the audit log.
4. The adapter collects it once (`/v1/secret/redeem`) and writes it to `~/.config/gatehouse/secrets/<request_id>.secret`: mode 0600 in a 0700 folder, no trailing newline. The tool result carries the path, never the value. The adapter deletes files older than 24 hours whenever it starts or handles a request; `discard_secret` deletes one sooner.

The prompt closes when the request expires (`wait_seconds`), when the agent cancels the tool call (MCP `notifications/cancelled`) or its client disconnects, when nothing has polled for 20 seconds (the run is gone), when the person switches the feature off, or when the agent is revoked. A provided value not collected within 10 minutes is dropped.

| Status | Meaning |
|---|---|
| `pending` | Waiting for the person |
| `provided` | Answered; `file` holds the value |
| `declined` | The person said no (or the value was over 16 KiB). Don't ask again unless told to |
| `expired` | Nobody answered in time, or the value wasn't collected |
| `cancelled` | The agent stopped waiting, the feature was switched off, or the agent was revoked |
| `permission_denied` | Secret requests are off |
| `app_not_running` | The Gatehouse app isn't connected |
| `invalid_request` | `label` missing, or already 3 requests open for this agent |

## HTTP API

`POST` to `http://127.0.0.1:<port>` with a JSON body.

| Path | Body |
|---|---|
| `/v1/accounts` | `{}` |
| `/v1/browser` | `{}` → `{browser_session_id, gate_open}`; starts the agent's browser if needed |
| `/v1/login` | `{account_id, browser_session_id}` |
| `/v1/login/status` | `{request_id}` |
| `/v1/login/cancel` | `{request_id}` |
| `/v1/logout` | `{account_id, browser_session_id}` |
| `/v1/secret/request` | `{label, reason, placeholder?, wait_seconds?}` |
| `/v1/secret/status` | `{request_id}`; also the agent's heartbeat |
| `/v1/secret/redeem` | `{request_id}` → `value` once, only for the agent that asked |
| `/v1/secret/cancel` | `{request_id}` |

Headers on every request:

```
X-GH-Agent:     agt_...
X-GH-Timestamp: <unix seconds>            (within 60 s of the broker's clock)
X-GH-Nonce:     <16-128 random characters, never reused>
X-GH-Signature: hex(HMAC-SHA256(sign_key, METHOD "\n" PATH "\n" TIMESTAMP "\n" NONCE "\n" hex(SHA256(body))))
```

`gatehouse/client.py` is a reference implementation in about 40 lines.

Behaviour: one login runs at a time per browser. A second `/v1/login` for the same account while one is running returns the running request. A request can be read or cancelled only by the agent that made it. `browser_session_id` changes whenever the agent's browser restarts, and a login naming another agent's session is refused.

## Browser relay

`gatehouse agent add` prints `http://127.0.0.1:<port>/cdp/<token>`. Give it to a DevTools-capable browser tool:

- `GET /cdp/<token>/json/version` returns `webSocketDebuggerUrl`, as Chromium's own endpoint would.
- `ws://127.0.0.1:<port>/cdp/<token>/devtools/browser` carries the protocol.

Tested with Playwright's `connect_over_cdp`. During a protected login the socket closes and reconnects get HTTP 423; reconnect after `signed_in`. After a login all previous tabs are gone and one tab holds the signed-in page.

The token is a capability for that agent's browser. Treat it like a key; the broker's access log is disabled so it is not written to disk.

After `signed_in`, the agent finds one tab: the signed-in page, freshly loaded. The tab in which the password was typed no longer exists.

## Human handoff page

`GET /handoff/<token>` is the only route meant for a person's browser. It serves a page that streams the login tab, and its WebSocket (`/handoff/<token>/ws`) carries the input. Tokens exist only while a login is in `human_verification_required` and are listed by `gatehouse handoff` (`gatehouse-admin handoff` in the service install). Opening a link shows a code prompt; `POST /handoff/<token>/claim` with the code printed by the CLI sets an HttpOnly, SameSite=Strict cookie for that browser, and any other browser is refused afterwards. Five wrong codes retire the link and issue a new token and code. These routes accept an `Origin` header only when it equals the broker's own address.
