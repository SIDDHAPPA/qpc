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
| Error responses distinguish 401 (unknown session) from 403 (bad record) | Accepted: needed for session recovery; reveals only that a session id does not exist |
| Pure-Python ML-KEM/ML-DSA are not constant-time | Mitigated by liboqs backend; fallback documented |
| Python cannot zeroize key material | Open (language limitation) |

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
