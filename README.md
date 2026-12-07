# QPC: plug-and-play post-quantum cryptography for AI agents

Hybrid post-quantum security behind a tiny API. Every secret is protected by
**both** a classical and a post-quantum primitive, so it stays safe if either one is broken.

| Purpose | Classical | Post-quantum (NIST) | Combined as |
|---|---|---|---|
| Key exchange | X25519 | ML-KEM-768 (FIPS 203) | HKDF over both secrets + both public inputs/ciphertexts |
| Signatures | Ed25519 | ML-DSA-65 (FIPS 204) | both must verify |
| Data | AES-256-GCM | (256-bit key already quantum-resistant) | AEAD |

## Install and use

```bash
pip install -e .        # pure Python, no native libraries
qpc selftest
```

```python
from qpc import Agent

alice, bob = Agent("alice"), Agent("bob")     # keys auto-created in ~/.qpc
alice.add_peer("bob", bob.card)               # pin each other's public card
bob.add_peer("alice", alice.card)

blob = alice.seal("bob", {"task": "summarise"})   # encrypted + signed + replay-safe
msg = bob.open(blob)                              # raises on any tampering
print(msg.json(), msg.sender.fingerprint)
```

Live forward-secret channel:

```python
srv = await bob.serve(handler, port=9000)
conn = await alice.connect("127.0.0.1", 9000, server="bob")
await conn.send(b"hi"); print(await conn.recv())
```

CLI: `qpc init`, `qpc card`, `qpc trust <name> <card>`, `qpc seal <name>`, `qpc open`.

## Backends

| Backend | Speed (ML-DSA sign) | Notes |
|---|---|---|
| `liboqs` (auto-used when installed) | ~0.1 ms | C implementation, the recommended production path |
| pure Python (fallback) | ~31 ms | zero native deps, not constant-time |

```bash
brew install liboqs            # or build liboqs from source on Linux
pip install -e ".[oqs]"
qpc selftest                   # prints the active backend
```

`QPC_BACKEND=auto|oqs|python` forces a choice (`oqs` fails loudly if unavailable).
`auto` never downloads or compiles anything. Both backends use the standard FIPS 203/204 key formats and interoperate (tested both ways).

## Middleware: protect an HTTP app or MCP server

```python
# server: wrap any ASGI app (FastAPI, Starlette, MCP streamable-http ...)
from qpc import Agent
from qpc.asgi import QPCMiddleware
srv = Agent("server", strict=True)          # strict = only pinned clients
srv.add_peer("alice", ALICE_CARD)
app = QPCMiddleware(app, srv)               # plaintext requests now get HTTP 426
# handlers can read the verified caller from the `x-qpc-peer` header (fingerprint)

# client: any httpx-based SDK, unchanged
import httpx
from qpc.http import AsyncQPCTransport      # or QPCTransport for sync
client = httpx.AsyncClient(transport=AsyncQPCTransport(alice, SERVER_CARD))
```

Stdlib-only client: `SecureHTTPClient("https://host", alice, server=SERVER_CARD).get("/x")` (`.stream()` for incremental bodies).
MCP example (official SDK, `mcp<2`): [examples/mcp_over_qpc.py](examples/mcp_over_qpc.py).

### How it stays cheap, streamable and WebSocket-capable

One hybrid handshake per client (the only place that uses signatures) creates a session. After that every
HTTP request/response is just AES-256-GCM:

| Per-request cost (local, Starlette) | liboqs | pure Python |
|---|---|---|
| one sealed envelope per request (`stateless=True`) | 1.2 ms | 68 ms |
| session records (default) | 0.35 ms | 0.36 ms |

- **Concurrent & out-of-order** requests share a session (replay window of 4096 counters).
- **Streaming (SSE etc.)**: responses are framed AEAD records with a "final" flag, delivered incrementally;
  truncation, reordering or splicing a stream is detected.
- **WebSockets**: `qpc.ws.connect(AsyncQPCTransport(...), "ws://host/path")`: per-socket keys, strictly ordered
  encrypted frames; the app sees a normal WebSocket plus the verified `x-qpc-peer` header. Needs `pip install websockets`.
- Sessions expire (default 1 h), survive server restarts transparently (client re-handshakes on 401), and keep forward secrecy.
- Tested against Starlette, FastAPI, Quart, Litestar, Django (ASGI) and a hand-written raw ASGI app, over real uvicorn servers
  with the sync httpx transport, async transport and stdlib client.

- **Streaming uploads**: bodies over 256 KB, or any generator/async-iterator body, go up as framed AEAD streams and are
  never buffered by QPC (cap: `max_upload`, default 1 GiB). A truncated or tampered upload is never answered as success.
- **Trailers**: ASGI response trailers are carried (`StreamResponse.trailers`, `qpc.http.trailers(httpx_response)`).
- **WSGI apps** (Flask, Bottle ...): `QPCMiddleware(WSGIAdapter(flask_app), agent)` (`qpc.wsgi`). Request bodies are
  buffered to a temp file (WSGI is synchronous); responses stream.
- Tested servers: uvicorn, Hypercorn, Daphne. Tested MCP SDK 1.x in JSON **and** SSE modes on one handshake.

Not supported by design: HTTP/2 server push (deprecated and removed from browsers; there is nothing to carry).
Still use TLS for the outer network hop where you can. See [SECURITY.md](SECURITY.md) for the threat model, the
self-review log and the open questions an independent reviewer should answer.

## Plug in without touching your code

```bash
# Secure ANY existing HTTP service (any language): front door that only pinned peers can pass
qpc init server && qpc trust agent "<agent card>" --as server
qpc serve --upstream http://127.0.0.1:8000 --as server --listen 0.0.0.0:8443 --audit audit.jsonl

# Your unmodified client/SDK/curl talks plain HTTP to a local door that tunnels through QPC
qpc proxy --to http://host:8443 --server server --as agent --listen 127.0.0.1:9000
```
The upstream sees the verified caller in `x-qpc-peer` (bind it to localhost; the sidecar is the trust boundary).

## Agent-framework adapters

```python
# MCP server: one wrapper + optional per-tool authorisation by verified identity
from qpc.adapters.mcp import protect, require_peer, client_factory, peer
@mcp.tool()
@require_peer(agent, "analyst")
def add(a: int, b: int, ctx: Context) -> int: ...
app = protect(mcp, agent)                       # serve with uvicorn/hypercorn/daphne

# Any MCP client: official SDK, LangChain (langchain-mcp-adapters), Google ADK
streamablehttp_client(url, httpx_client_factory=client_factory(me, SERVER_CARD))
MultiServerMCPClient({"t": langchain_connection(me, SERVER_CARD, url)})
McpToolset(connection_params=adk_connection_params(me, SERVER_CARD, url))

# Plain REST tools for ADK / LangChain / Gemini function calling
from qpc.adapters.tools import RemoteTools
rt = RemoteTools(me, "https://host", SERVER_CARD)
transfer = rt.function("transfer_funds", "Send money.", {"to": str, "amount": float})
tools = [rt.adk(transfer)]    # or rt.langchain(transfer), or pass `transfer` directly
```
Flask/Bottle/Django-WSGI: `QPCMiddleware(WSGIAdapter(app), agent)`.

## Key lifecycle and audit

```python
cert = agent.revocation_certificate("laptop stolen")  # make it NOW, keep it offline; publish if the key leaks
stmt = agent.rotate(grace_seconds=7 * 86400)          # new keys; peers run peer_agent.apply(stmt)
server_agent.apply(cert)  /  middleware.revoke(fp)    # refused immediately, live sessions are dropped
log = AuditLog("audit.jsonl", key=SECRET)             # hash-chained (HMAC) JSON lines: who/what/when, no bodies or queries
QPCMiddleware(app, agent, audit=log);  qpc audit-verify audit.jsonl --key-env AUDIT_KEY [--anchor <hash>]
```
CLI: `qpc rotate`, `qpc revoke-cert`, `qpc revoke <peer>`, `qpc apply` (statement on stdin).
Revocation/rotation statements are signed (a revocation by the key itself, a rotation by both old and new key), so
peers can apply them from any untrusted channel.

## What you get

- **Sealed messages** (store-and-forward): encrypted to the recipient, signed by the sender,
  bound to the recipient, expiring, replay-protected.
- **Channels**: mutual authentication, ephemeral keys (forward secrecy), ordered records.
- **Trust**: pinned identities, optional TOFU, and a hard `KeyChanged` error if a known peer's key changes.
- **Key files**: mode 0600, optional scrypt + AES-GCM passphrase encryption.

## Honest limitations (read before production)

- Not independently audited; the handshake design needs formal review.
- Without liboqs, ML-KEM/ML-DSA fall back to pure-Python libraries that are **not constant-time** and slow. Use the liboqs backend in production.
- liboqs itself is a research-grade project and not formally audited either; check its release notes for your version.
- Python can't reliably zero secrets in memory.
- "Plug in and it protects the system" holds only for traffic and messages that go through QPC.
  It does not secure your OS, prompts, or tools, and it won't retrofit existing TLS or SSH.
  Natural next steps: ASGI/MCP middleware, a TLS hybrid-group config guide, and a liboqs backend.


## Sidecars relay WebSockets; live ADK example; durable replay protection

- `qpc serve` / `qpc proxy` now relay WebSockets in both directions (text and binary, subprotocols, the verified peer is passed as `x-qpc-peer`). Needs `websockets`.
- `examples/adk_over_qpc.py` runs a real Google ADK agent (Gemini on Vertex AI) whose tools are called over QPC.
- One-shot sealed messages are replay-protected by a SQLite cache that persists across restarts and is shared by worker processes on the same host (`Agent(replay=...)` to override).
