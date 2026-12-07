# QPC security notes

**Status: not independently audited.** This file is the material an outside reviewer needs, plus the results of an
author self-review. Treat QPC as experimental until a qualified reviewer has gone through it.

## Goals
- Confidentiality, integrity and authenticity of agent/service traffic against an attacker who records today and
  decrypts later with a quantum computer ("harvest now, decrypt later") **or** who can actively tamper with traffic.
- Hybrid everywhere: secrets need both X25519 *and* ML-KEM-768 broken; signatures need both Ed25519 *and* ML-DSA-65 forged.

## Non-goals
- Compromised endpoints, malware, prompt injection, authorization logic inside your app (QPC authenticates the caller
  and exposes `x-qpc-peer`; deciding what that caller may do is your job).
- Traffic analysis (sizes and timing are visible), denial of service beyond basic caps.
- Replacing TLS for browsers. Use QPC for agent-to-agent/service links, ideally inside TLS.

## Protocol summary
1. **Handshake (once per client)**: client signs `ClientHello` (identity, fresh ephemeral hybrid KEM key, nonce, timestamp,
   optional expected server fingerprint). Server verifies, encapsulates to the ephemeral key, signs the transcript.
   Keys: HKDF-SHA256 over the KEM secret, salted with the transcript hash -> c2s, s2c, master. Ephemeral secrets are
   discarded (forward secrecy). Hello replays are rejected inside the freshness window.
2. **Requests**: AES-256-GCM records `sid | counter | mode | ct`; counters are unique per session, accepted once inside a
   4096-wide window (concurrent/out-of-order safe). Large bodies use framed streams with a final-frame flag.
3. **Responses**: framed AEAD stream bound to (session, request counter); missing final frame = truncation error.
4. **WebSockets**: per-socket keys from `HKDF(master, sid, wsid)`; strictly ordered frames; open record is a normal request.
5. **Sealed envelopes** (store-and-forward): KEM to recipient, sign header+ciphertext, bound to recipient fingerprint, TTL, replay cache.

## Self-review log (author, not independent)
| Finding | Status |
|---|---|
| A recorded `ClientHello` could be replayed to make the server allocate sessions and evict real ones | **Fixed**: `HelloReplayCache` |
| Truncated/tampered uploads could produce a "successful" response | **Fixed**: stream ends without final frame; client raises |
| Frame size > limit silently aborted uploads | **Fixed**: client splits into 1 MiB frames |
| **API audit:** with `require=False`, plaintext requests could forge the `x-qpc-peer` identity header (auth bypass) | **Fixed**: header scrubbed on every pass-through path |
| **API audit:** inner method/path/headers were unvalidated (CRLF in values, bad names, `//` paths, header bombs, odd methods) | **Fixed**: strict allow-list validation, 403 on violation |
| **API audit:** anonymous (`allow_unknown_clients`) servers pinned and persisted every stranger's key (disk/memory growth) | **Fixed**: new `open` trust mode records nothing |
| **API audit:** one valid peer could churn handshakes and evict other peers' sessions | **Fixed**: per-peer session cap evicts only that peer's own |
| **API audit:** unknown identities cost a full signature verification before being rejected | **Fixed**: strict mode rejects unpinned callers before verifying |
| **API audit:** unlimited concurrent requests/WebSockets per peer; unbounded WebSocket queue and message size | **Fixed**: `max_inflight_per_peer` (429), bounded queue, `max_ws_message` |
| **API audit (example app):** `transfer_funds` accepted negative amounts and malformed JSON | **Fixed**: strict input validation |
| **Fresh-context review F1** (confirmed): `x_qpc_peer` spoofs the verified identity on WSGI/Django-style apps (they fold `_` into `-`) | **Fixed**: normalised matching everywhere, `_` rejected in header names, WSGI ignores `_` names and exposes `environ["qpc.peer"]` |
| **Review F2** (confirmed): a session id is visible in transit, so anyone could hold a peer's in-flight slots with half-sent requests (lock-out) | **Fixed**: slots counted only after the first authenticated frame; head/idle timeouts |
| **Review F3** (confirmed): TCP `serve` defaulted to TOFU, pinning and persisting every stranger | **Fixed**: refuses unless strict or `allow_unknown_clients` (then open store) |
| **Review F4/F5** (confirmed): sender-chosen envelope lifetime grew the replay cache without bound; cache keyed by `msg_id` alone | **Fixed**: lifetime cap (1 h), bounded heap-expiring cache that fails closed, keyed by (sender, msg_id) |
| **Review F6** (confirmed): throwaway identities could churn out legit sessions on open servers | **Fixed**: LRU eviction, per-IP and global handshake rate limits |
| **Review F7** (confirmed): WSGI adapter decoded the path twice (traversal/ACL bypass risk) | **Fixed** |
| **Review F8**: WebSocket open record skipped input validation | **Fixed**: same validator as HTTP |
| **Review F9**: session id was outside the signed handshake (on-path DoS) | **Fixed**: sid is inside the signed ServerHello |
| **Review F10**: stateless replay protection is per-process memory (restart/multi-worker window ≈ ttl) | **Fixed**: `Agent` now uses a durable SQLite replay cache (`<dir>/<name>.replay.db`, 0600) that survives restarts and is shared by all worker processes on one host; it fails closed on storage errors. Workers on *different hosts* need a shared file system, or a custom cache with the same `check_and_add` method |
| **Review F11 + note**: low-order X25519 point raised a raw `ValueError`; TCP and HTTP records shared key material | **Fixed**: clean rejection; TCP keys are HKDF-separated from mux keys |
| Error responses distinguish 401 (unknown session) from 403 (bad record) | Accepted: needed for session recovery; reveals only that a session id does not exist |
| Pure-Python ML-KEM/ML-DSA are not constant-time | Mitigated by liboqs backend; fallback documented |
| Python cannot zeroize key material | Open (language limitation) |

### API-security checklist (OWASP API Top 10 mapping)
Broken object/function-level authz: app's job, QPC supplies a verified `x-qpc-peer` (never forgeable now) ·
Broken authentication: hybrid-signed handshake, pinning, replay caches · Unrestricted resource consumption: body/upload/header/ws caps,
per-peer limits, cheap pre-auth rejects (no global rate limiter yet: put one in front, e.g. per IP) ·
Security misconfiguration: servers refuse TOFU unless explicitly allowed; plaintext gets 426 · SSRF/injection: inner request is validated, never used to build outbound URLs.
Not covered: per-IP rate limiting, audit logging, key rotation/revocation workflow, mTLS-style cert lifecycle.

## Review history
1. Author self-review (above).
2. **Fresh-context AI adversarial review** of commit `aeb7f81` (no break in handshake, KDF, AEAD or nonce
   discipline; 11 findings in the HTTP/WSGI glue and resource limits, all fixed with regression tests in
   `tests/test_review_findings.py`). This is a useful second pair of eyes but it is **not** a substitute for a
   human cryptographer or a professional audit.
3. Human / third-party review: **still outstanding**.

## Questions for an independent reviewer
- Is binding the ClientHello signature to an *optional* expected server fingerprint sufficient against unknown-key-share
  attacks when the client does TOFU instead of pinning?
- Key confirmation: the client proves possession only implicitly (first valid AEAD record). Is an explicit confirm needed?
- Session-id as bearer of server state: should sids be MAC-bound to the client identity to prevent cross-client probing?
- Counter window of 4096 and 1 h session lifetime: appropriate? Rekeying is by new handshake only.
- Combiner design (HKDF over `ss_kem || ss_x25519` with public inputs as info) versus X-Wing/draft-ietf-tls-hybrid-design.
- liboqs version pinning and supply-chain handling.

## Reporting
Open an issue at https://github.com/SIDDHAPPA/qpc/issues, or contact the maintainer privately for sensitive reports.
