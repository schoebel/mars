# MARS transport authentication, integrity and encryption design

Status: design proposal. This document describes the threat model, protocol design, phased implementation and operational requirements for securing MARS peer-to-peer traffic. It is not an implementation description of the current tree.

## 1. Scope

MARS replicates data between peer nodes over TCP. Every peer runs a kernel module that opens three listeners and initiates outbound connections to other peers. The transport carries:

- cluster metadata commands (`CMD_CONNECT`, `CMD_GETINFO`, `CMD_GETENTS`, `CMD_PUSH_LINK`, `CMD_PUSH_CHECK`, `CMD_NOTIFY`, `CMD_NOP`)
- block data and completion callbacks (`CMD_MREF`, `CMD_CB`)
- compressed payloads and structures described by metadata headers

This design covers authentication of peers, integrity protection of commands and data in transit, confidentiality of commands and data in transit, protection against replay and downgrade, and the key-management operations needed to run the mechanism.

### In scope

- All TCP connections on the MARS meta, replication and sync ports.
- Both directions of traffic over a connection.
- Peer identity, command authorization and cluster bootstrap.
- Keys used for transport security and their rotation and revocation.

### Out of scope

- Encryption of data at rest on the backing block device or on `/mars`.
- Protection against a compromised kernel, a root account on a peer, or physical access to a peer.
- Untrusted user-space programs on the same host, except that keys must not be readable by non-root users through the `/mars` symlink tree.
- Denial of service from an already authenticated peer beyond existing limits.
- Hardening of user-space scripts and kernel input parsing. Those are separate fixes and are prerequisites for the command authorization described below.

## 2. Current security posture

The current transport is plain TCP created with `sock_create_kern()` in `kernel/mars_net.c`. Data is sent and received with `kernel_sendmsg()` and `kernel_recvmsg()` in `_mars_send_raw()` and `mars_recv_raw()`. Sockets are created without TLS, IPsec policy enforcement or application-layer authentication. The listeners bind to all IPv4 addresses on the configured MARS port (`CONFIG_MARS_DEFAULT_PORT` plus `MARS_TRAFFIC_META`, `MARS_TRAFFIC_REPLICATION` and `MARS_TRAFFIC_SYNC`).

The protocol starts directly with a fixed descriptor header (`MARS_DESC_MAGIC`), followed by field metadata and field values. There is no identity exchange, no key exchange, no record authentication and no confidentiality. The server `handler_thread()` in `kernel/mars_server.c` reads the first command from any accepted socket.

Authentication and authorization gaps observed in the current tree:

- Any host that can reach a MARS port can send commands. The server does not ask who the peer is before creating a brick and processing `CMD_CONNECT`, `CMD_GETENTS`, `CMD_MREF`, `CMD_PUSH_LINK` or `CMD_PUSH_CHECK`.
- `CMD_PUSH_LINK` can create symlinks under `/mars/` and currently also `/dev/`. Path lexical checks do not replace authentication and need to remain fail-closed.
- `CMD_MREF` drives the replication brick attached to a resource. An unauthenticated remote peer can invoke the data path for any path that `CMD_CONNECT` accepted.
- `CMD_NOTIFY` and `CMD_PUSH_CHECK` can trigger local work. They are not attributable to a peer.
- Peer addresses are learned from `/mars/ips/ip-*` symlinks. Those entries and the peer host name are not cryptographically bound to a node.
- The existing checksums (`MREF_CHKSUM_MD5`, `MREF_CHKSUM_SHA1`, `MREF_CHKSUM_CRC32C`, `MREF_CHKSUM_CRC32`) detect accidental corruption of block payloads. They are not keyed MACs, do not cover command metadata and do not prevent an active attacker from rewriting data and recomputing the checksum.
- Lamport timestamps order events within the protocol. They are supplied by the remote side and are not an authentication or anti-replay mechanism.
- Compression flags and lengths are validated for bounds, but currently no authenticated binding exists between command fields and the payload bytes that follow.
- `marsadm join-cluster` asks an administrator to supply or confirm a peer IP address or symlink, but the handshake itself has no cryptographic enrollment step.

## 3. Assets and trust boundaries

| Asset | Why it matters | Current exposure |
| --- | --- | --- |
| Replicated block payloads and logs | Customer data and transaction history | Readable and writable on the wire by anyone who can reach a MARS port |
| Cluster metadata under `/mars` | Determines resources, peers, roles and replication state | Enumerable through `CMD_GETENTS`; writable in places through `CMD_PUSH_LINK` |
| Resource data path | Attaching `CMD_CONNECT` exposes the brick that handles `CMD_MREF` | Any unauthenticated client that passes path validation |
| Peer identity and IP map | Controls which host a node connects to and trusts | Based on configuration and symlinks, not on authentication |
| Trigger and synchronization decisions | Can cause load spikes and alter replication behavior | `CMD_NOTIFY`, `CMD_PUSH_CHECK` accepted from unauthenticated sockets |
| Transport keys (future) | Root of all authentication and encryption | Not present today; must be protected from non-root users |

Trust boundaries:

1. Network boundary between peer hosts. Treat it as hostile until a session is authenticated.
2. Host boundary between an unprivileged local user and the kernel module or root administrative files. Transport keys belong on the trusted side of this boundary.
3. Administrative boundary for enrollment and key distribution. An administrator installs keys or approves a peer binding out of band on each node.

Assumptions:

- Each peer has a stable configured identity, for example its MARS host name (`my_id()`), separate from its IP address.
- Root on a peer is trusted to hold that peer's keys. If root on a peer is compromised, that peer can impersonate itself and read its own keys. Revocation removes trust in that identity for future connections.
- The administrator provisions and rotates keys over an out-of-band trusted channel.

## 4. Threat model

| ID | Threat | Example | Impact | Primary mitigation phase |
| --- | --- | --- | --- | --- |
| T1 | Unauthenticated command injection | Any reachable host sends `CMD_CONNECT` or `CMD_PUSH_LINK` | Data tampering, unintended brick attachment, cluster metadata changes | Phase 1 |
| T2 | Peer impersonation or IP reuse | A host takes over an old IP or ARP/DNS redirects a peer host name | Unauthorized replication, data theft or corruption | Phase 1 |
| T3 | On-path modification of commands or blocks | Network attacker flips bytes or rewrites metadata in flight | Silent data corruption, wrong replication state | Phase 1 |
| T4 | Replay and reordering | Attacker records records from an old session and injects them into a new or existing one | Stale writes, inconsistent logs, duplicate operations | Phase 1 |
| T5 | Downgrade to legacy plaintext | Client or server is tricked into accepting the old protocol or an optional weaker suite | All transport protections bypassed | Phase 1 |
| T6 | Cross-protocol and reflection attacks | Data captured from the sync port is replayed to the replication port or reflected to the sender | Bypass of per-channel policy | Phase 1 handshake transcript binding |
| T7 | Passive eavesdropping | Attacker captures replication or sync traffic | Disclosure of customer data and cluster metadata | Phase 2 |
| T8 | Traffic analysis | Attacker observes connection timing, sizes and peer pairs | Leakage of replication activity and volume | Partial mitigation in Phase 2, residual risk documented |
| T9 | Unauthenticated resource exhaustion | Attacker opens many connections and forces handshake or handler allocation | CPU, memory and thread exhaustion | Phase 1 handshake limits and pre-auth throttling |
| T10 | Key compromise and stale keys | Lost node or old key remains valid after decommissioning | Impersonation until old key is removed | Phase 3 key rotation and revocation |
| T11 | Misconfigured optional mode | Administrator leaves legacy mode enabled indefinitely | Transport remains unauthenticated | Phase 1 fail-closed policy and Phase 3 audit metrics |
| T12 | Compressed payload abuse | Authenticated or unauthenticated peer sends crafted compression flags or lengths | Memory or CPU exhaustion, parser failure | Separate input validation prerequisites, covered by authenticated metadata in Phase 1 |

## 5. Security objectives

1. Every accepted transport connection must either complete mutual authentication as a known peer or be rejected before any MARS command is processed.
2. Each session must be cryptographically bound to protocol version, traffic type, both peer identities, negotiated algorithms and fresh nonces from both sides.
3. Every application command, structure field and payload chunk must be integrity protected and bound to its session and sequence number.
4. Replay, reordering, truncation and splicing between sessions or traffic types must be detected and cause connection termination.
5. Downgrade from required authentication or encryption must be impossible. There must be no silent fallback.
6. Confidentiality, when enforced, must cover all MARS traffic on all three ports, including commands, metadata, compression headers and payloads.
7. Authentication must not grant unlimited authorization. An authenticated peer may only perform commands valid for its configured role and resources.
8. Key material must be stored root-only, never logged, and removable through a documented rotation and revocation procedure.
9. The mechanism must be implementable inside the kernel module without requiring a userspace proxy on the data path, and must remain testable on supported kernel versions.

## 6. Design overview

### 6.1 Transport layers

Add a security layer between the TCP socket and the existing MARS record code in `kernel/mars_net.c`.

Current layering:

    MARS commands and structures (desc_send_struct, desc_recv_struct, mars_send_mref, mars_recv_mref)
        -> mars_send_raw / mars_recv_raw
            -> _mars_send_raw / kernel_recvmsg
                -> TCP socket

Proposed layering:

    MARS commands and structures
        -> mars_send_raw / mars_recv_raw
            -> record protection layer (framing, sequence, MAC or AEAD)
                -> session layer (handshake, keys, counters, state)
                    -> TCP socket

The existing `mars_send_raw()` buffering with `cork` already coalesces the pieces of a logical record into `msock->s_buffer`, and `mars_recv_raw()` is the single receive path for descriptor fields and payloads. Protecting the byte stream at this boundary covers both metadata and payload without changing every call site.

Important integration detail: `mars_send_raw()` is called several times per logical structure with `cork` enabled. The security layer must not encrypt each individual `mars_send_raw()` call as a separate protocol record unless it preserves the stream semantics expected by `mars_recv_raw()`. Use one of these two approaches:

1. Stream framing: buffer plaintext up to a bounded frame (for example 64 KiB) and emit protected frames. The receiver decrypts and verifies frames into a plaintext buffer from which `mars_recv_raw()` satisfies arbitrary read sizes.
2. Preserve corked chunks as frames only if the receiver maintains a plaintext staging buffer that reconstructs the byte stream. The frame boundaries remain internal to the security layer and are not visible to descriptor parsing.

The first approach is simpler to reason about. `mars_send_raw()` should flush a frame when the buffer reaches the frame limit or when a non-corked send finishes the current logical message, subject to a bounded flush delay so interactive metadata is not held indefinitely. The receiver must enforce the frame limit before allocating or decrypting.

### 6.2 Session states

Each `struct mars_socket` gains a session state:

| State | Description | Allowed operations |
| --- | --- | --- |
| `SESSION_INIT` | Fresh TCP socket | Handshake bytes only |
| `SESSION_AUTHENTICATED` | Handshake complete and authorized | Commands subject to peer policy |
| `SESSION_ESTABLISHED` | Keys and counters active for record protection | Normal protected traffic |
| `SESSION_FAILED` | Auth, MAC, framing or replay failure | No application data; socket shutdown |

An unauthenticated socket must never call the existing command dispatcher. A socket in `SESSION_AUTHENTICATED` without encryption may carry integrity-protected plaintext in Phase 1. A socket in `SESSION_ESTABLISHED` in Phase 2 or later must use agreed AEAD record protection.

### 6.3 Peer identity

Identity must be a stable configured name, not an IP address and not a pointer or file path. Use the MARS host identity already used for cluster links (`my_id()` and peer names from `/mars/ips/ip-*` and resource configuration) as the local and remote identity strings, constrained to the same safe character set used for host identifiers. The transport identity table maps each configured peer name to a key record:

- local identity: this node's `my_id()` value
- remote identity: configured peer name
- key id: opaque short identifier for rotation
- key material: per-direction derived keys after handshake

The IP address is used only to establish TCP connectivity. It is never accepted as proof of identity. A connection from a new or unexpected IP that authenticates with a valid peer key is accepted under that peer identity, with a log message about the address change. A connection claiming a peer identity without the matching key is rejected regardless of source IP.

Bootstrap identity binding for a new cluster member is administrative:

- The administrator generates a key for the new member on an existing node and transfers the corresponding public configuration and key material over an out-of-band trusted channel.
- `marsadm join-cluster` must not trust a peer identity learned only from an unauthenticated `CMD_PUSH_LINK` or `CMD_GETENTS` exchange. The enrollment operation must occur after both sides have keys configured, or through an explicit one-time enrollment token that is itself bound to the expected identity and expires.

### 6.4 Capability negotiation and versioning

Bump the transport protocol version for the authenticated protocol. Do not hide security negotiation inside the existing descriptor header. Define a small fixed-size preamble with its own magic value distinct from `MARS_DESC_MAGIC`:

    struct mars_auth_preamble {
        __be32 magic;          /* MARS_AUTH_MAGIC, distinct from descriptor magic */
        __u16 version;         /* auth protocol version */
        __u16 type;            /* client hello, server hello, confirm, alert */
        __be16 traffic_type;   /* META, REPLICATION or SYNC */
        __be16 flags;          /* capability bitmap */
        __be32 length;         /* payload length, bounded */
    };

The preamble must be parsed with strict length validation and before any allocation proportional to attacker-controlled length.

Policy is a module parameter or configuration value with explicit modes:

| Policy | Behavior | Intended use |
| --- | --- | --- |
| `off` | Legacy protocol accepted, no protection | Explicit temporary compatibility mode only; logs a warning at module load |
| `optional` | Authenticated sessions negotiated when both sides support it; legacy sessions accepted and counted as insecure | Rolling upgrade window |
| `required` | Only authenticated sessions accepted; legacy preamble or failed handshake closes the connection | Default target state |

Rules for negotiation:

- In `required` mode, a peer that offers legacy data, an unknown auth version, an unauthenticated suite or no overlapping algorithm is rejected. There is no fallback.
- In `optional` mode, a legacy session is marked `SESSION_UNAUTHENTICATED` and must not be treated as authenticated for authorization decisions. The mode must be visible in logs, status output and metrics.
- A negotiated session records the selected version, cipher suite and policy in `struct mars_socket`. The selected values are included in the handshake transcript and protected by the final MAC or AEAD.
- Cross-traffic-type binding: the traffic type from the listening port is included in the handshake transcript and key derivation. A client connecting to the meta port cannot reuse that session on the sync port, and a message captured on one port cannot be replayed on another.

### 6.5 Handshake

The handshake is a mutual challenge-response using a pre-shared per-peer key. It avoids public-key infrastructure in Phase 1 and runs entirely in kernel crypto API code. Public-key or certificate-based identity can be added later as an alternative authentication method without changing the record layer.

Notation:

- `PID_C`, `PID_S`: client and server peer identities
- `K`: pre-shared key for the pair, looked up by `PID_C` on the server and by `PID_S` on the client
- `KID`: key identifier
- `NC`, `NS`: fresh random nonces, at least 256 bits, from a kernel CSPRNG (`get_random_bytes()`)
- `TT`: traffic type from the port (`META`, `REPLICATION` or `SYNC`)
- `V`: selected protocol version
- `CS`: selected cipher suite identifier
- `CAPS`: negotiated capability flags
- `H`: SHA-256 or SHA-512 digest using the kernel crypto API
- `HMAC`: HMAC with SHA-256 or SHA-512 using the kernel crypto API
- `HKDF`: HKDF extract and expand built from HMAC-SHA-256 or HMAC-SHA-512

Message sequence, with client as TCP initiator and server as TCP acceptor:

1. `AUTH_CLIENT_HELLO` from client:
   - preamble magic, protocol version, `TT`, capability bitmap
   - `PID_C`, `KID`
   - `NC`
   - offered cipher suites and record-layer options
2. `AUTH_SERVER_HELLO` from server:
   - preamble magic, selected version, `TT`, selected cipher suite and options
   - `PID_S`, `KID`
   - `NS`
   - server capability bitmap
   - If the server cannot find a key for `PID_C` and `KID`, it must still send a generic failure without revealing whether the identity, key id or source address exists. It must not reveal whether only one of identity or key id is known.
3. `AUTH_CLIENT_CONFIRM` from client:
   - `client_mac = HMAC(K, "client" || H(transcript))`
4. `AUTH_SERVER_CONFIRM` from server:
   - `server_mac = HMAC(K, "server" || H(transcript) || client_mac)`
5. Both sides verify the peer MAC with a constant-time comparison before accepting application data or sending confirmations that depend on the peer's key.

Transcript construction must serialize every negotiated field unambiguously, using explicit length prefixes:

    transcript = "MARS-AUTH-v1"
              || version || traffic_type || client_identity || server_identity
              || key_id || client_nonce || server_nonce
              || client_caps || server_caps || selected_suite || selected_options

Requirements:

- Both nonces are generated from a cryptographic RNG for every connection. An all-zero or repeated nonce from the peer must be rejected.
- The server must not select an algorithm that was not offered by the client, and the client must reject a server selection it did not offer.
- The handshake must include explicit role labels (`client` and `server`) to prevent reflection.
- All handshake messages are length bounded and parsed into fixed-size stack or preallocated buffers. Total handshake size has a small fixed maximum.
- Handshake timeouts and retry counts are bounded. Failed attempts are counted per peer and per source address. The server should defer allocation of full handler bricks and callback threads until the handshake succeeds, or at minimum apply a strict pre-auth concurrency cap and rate limit.
- On failure, send a fixed generic alert if the socket is still writable, then shut down the socket. Do not include key, MAC, identity existence or internal error details in the alert.

### 6.6 Key derivation

After both confirmations succeed, derive directional keys from the pre-shared key and handshake transcript. Never use the pre-shared key directly as a traffic key.

Inputs:

- IKM: pre-shared key `K`
- salt: `H("MARS-AUTH-salt" || client_nonce || server_nonce)`
- info: `"MARS-AUTH-v1" || H(transcript) || traffic_type`

Derive separate directions with distinct labels:

- `c2s` keys for client to server
- `s2c` keys for server to client
- separate subkeys for each purpose (MAC in Phase 1; AEAD key and nonce base in Phase 2)

For Phase 1 (integrity without encryption), derive `c2s_mac_key` and `s2c_mac_key` and a random per-session `mac_iv` included in the transcript. For Phase 2 (AEAD), derive a 256-bit `c2s_aead_key` and `s2c_aead_key` plus a per-direction nonce construction prefix. Derive all keys at session establishment and keep material in kernel memory that is zeroized with `memzero_explicit()` on socket teardown and key replacement.

Key separation across traffic types is mandatory, even for the same peer pair, so a key or record from the meta port cannot be used on the replication or sync port.

### 6.7 Record protection

All data after the handshake uses the selected protection mode. In Phase 1 the mode is MAC-only; in Phase 2 the mode is AEAD (encryption with integrity). The mode for a session is selected during the handshake and recorded in the session state.

Proposed frame header:

    struct mars_sec_header {
        __be32 magic;      /* MARS_SEC_MAGIC */
        __be16 type;       /* DATA, PING, CLOSE, ALERT */
        __be16 flags;
        __be32 length;     /* ciphertext or plaintext length, bounded */
        __be64 seq;        /* monotonically increasing per direction */
    };

Frame processing rules:

- The sequence number starts at 0 for each direction after the handshake and increments for every frame. It is never reused within a session key.
- Receiver accepts strictly increasing sequence numbers. Duplicate, out-of-order or wrapped sequence numbers cause immediate connection failure. TCP already preserves ordering; this check detects injection and replay after a session is established.
- The header is authenticated as associated data. In Phase 1 the MAC covers the header and plaintext payload. In Phase 2 the AEAD associated data covers the header and the AEAD tag covers ciphertext. Any change to type, flags, length or sequence invalidates the frame.
- Frame length is capped by a protocol constant, for example 64 KiB plaintext plus tag. Reject zero-length frames unless explicitly valid for the frame type. Reject frames that exceed the bound before allocating memory.
- Nonce construction for AEAD must be unique per key and direction. Use a per-direction 96-bit nonce built from a direction-specific prefix and the 64-bit sequence number, or a fresh per-session nonce prefix derived from HKDF. Never allow sequence wrap; before the counter reaches its limit, require rekey or close the connection.
- In Phase 1, MAC = HMAC-SHA-256 or HMAC-SHA-512 keyed with the direction key and applied over the header and plaintext, with constant-time verification. Truncation to 128 bits is optional only if the full transcript and limits justify it; using the full tag is preferred for simplicity and safety.
- In Phase 2, use AEAD ChaCha20-Poly1305 or AES-256-GCM (RFC 8439 or NIST SP 800-38D). The preferred default is AES-256-GCM where hardware acceleration is available, with ChaCha20-Poly1305 as an interoperable software option. Both must be authenticated choices in the handshake; do not silently substitute one for the other.
- Decryption or MAC verification must complete before any plaintext byte is passed to descriptor parsing, decompression or brick logic. If verification fails, discard and zeroize staging buffers, close the connection and increment a failure counter.
- Truncation attacks: a stream ending inside a frame or without a valid final frame must close the session and report an error. A `CLOSE` alert should be authenticated like any other frame.
- Backpressure and corking: encryption must not hold the socket lock or sleep while holding preempt-disabled state. Use the existing thread context and allocation patterns of `mars_net.c`, with atomic or non-sleeping allocation where required. Avoid unbounded queues per socket.
- Compression interaction: compression happens before the security layer in `_mars_send_mref()`, so the security layer sees compressed bytes. The authenticated command metadata must include compression flags and lengths, and the receiver must validate decompressed length bounds before decompression. This prevents an attacker from changing compression parameters without invalidating the MAC or AEAD tag.

Why not kernel TLS only: MARS supports multiple kernel generations and already has a userspace-free kernel socket data path. Kernel TLS can be considered as an implementation backend for Phase 2 only if the minimum supported kernel provides the required ULP and handshake integration for all traffic classes, and if key handshake can be completed in kernel without a userspace daemon per connection. The design keeps the protocol independent so an in-kernel AEAD record layer remains the portable baseline.

### 6.8 Authorization after authentication

Authentication establishes who the peer is. It does not make every peer an administrator. Add an authorization layer in `kernel/mars_server.c` attached to the authenticated peer identity from the session.

Baseline rules:

- `CMD_CONNECT`: allow only when the authenticated peer identity is configured for that resource and the requested path passes strict lexical confinement under the expected resource data or log directories. Deny paths not matching the configured resource and peer role.
- `CMD_MREF`: allow only on an established replication channel for a resource the peer is authorized to replicate. Enforce direction and read/write flags against the peer role. Do not accept remote `MREF_WRITE` or `MREF_MAY_WRITE` flags where the protocol does not require them for that direction.
- `CMD_GETENTS`: restrict to the MARS metadata subtree and the peer's permitted resource scope. Do not allow arbitrary path traversal or unbounded directory listings.
- `CMD_PUSH_LINK`: treat as an administrative cluster protocol operation, not as a generic remote symlink primitive. Restrict target paths to an explicit set of cluster control paths, remove `/dev` write capability, and only accept it from authenticated peers with an explicit push permission. For newly provisioned clusters prefer typed control commands over arbitrary symlink target/value pairs.
- `CMD_PUSH_CHECK`: accept only for authenticated peers and valid resource scope. Rate limit checks.
- `CMD_NOTIFY` and `CMD_GETINFO`: accept only from authenticated peers; apply rate limits and size bounds.
- `CMD_NOP`: harmless but still require an authenticated or explicitly legacy session state per policy.
- Any unknown command code and any command field that fails validation is a protocol error resulting in connection shutdown.

The authorization checks must be fail-closed: an unknown peer, missing key, missing resource membership, invalid path or unsupported flag combination denies the command. Lexical path and argument validation must always be applied before any filesystem operation, independently of authentication, but they are not a substitute for authenticated peer authorization.

### 6.9 Key storage and management

Key material must not live in `/mars` because `/mars` is a replicated, inspectable symlink tree and may be exposed to non-root processes or copied by administrative tooling.

Proposed storage:

- Root-only directory, for example `/etc/mars/transport-keys/` owned by root:root with mode 0700.
- One file per peer relationship or one versioned key database, mode 0600, regular file only. Reject symlinks with `O_NOFOLLOW` and verify ownership and mode before reading.
- Key file format: versioned text or binary with explicit fields for version, local identity, remote identity, key id, algorithm, key material in hex or base64, creation time, optional validity window and state (`active`, `retiring`, `revoked`). Parsing must be strict and size bounded.
- Kernel loading: load keys at module initialization and on an explicit root-only reload operation. The exact kernel-to-userspace control channel can be a root-only sysfs/procfs or netlink interface implemented with `marsadm`; it must not accept untrusted remote input. Key material is copied into kernel memory, never printed in module parameters, logs or debug output.
- In-memory handling: zeroize keys with `memzero_explicit()` on free, reload, socket teardown and module unload. Do not retain copies in long-lived command structures or debug dumps. Mask key identifiers only if needed; never log key bytes, MACs or derived keys.
- Key scope: per-peer keys are preferred over one cluster-wide key because revocation of one peer does not require rekeying every other peer. A cluster key may be supported only as an explicit simplified deployment option with documented trade-offs.

Administrative operations in `marsadm` (new subcommands, run as root):

- generate a peer key and print/export the public installation instructions without printing the secret in logs
- import a key for a peer with strict file permission checks
- list key ids and peer bindings without revealing secret material
- reload keys into the running module
- rotate a key by adding a new key id while keeping the previous key id usable for a bounded overlap window
- revoke a key id, making it unusable for new handshakes immediately and closing sessions that depend on it when feasible

Key rotation procedure:

1. Administrator generates a new key id for the pair on both peer hosts and reloads keys, with both old and new keys marked usable.
2. New connections negotiate the newest mutually supported key id. Existing sessions may continue on the old key until they close or up to a configured retirement time.
3. After the overlap window and confirmation that no old-key sessions remain, mark the old key revoked and reload.
4. Revocation must be available immediately for a lost or decommissioned node; it must not wait for a rotation window.

Bootstrap and enrollment:

- Keys are distributed out of band by the administrator (for example over the existing administrative SSH channel), never over unauthenticated MARS transport.
- `marsadm join-cluster` must require that both nodes already have keys for each other or perform an explicit enrollment step with a one-time token delivered out of band. The join operation must not install trust based solely on a remote `CMD_PUSH_LINK` or `CMD_GETENTS` response.
- A one-time token, if implemented, is bound to the new peer identity, the expected cluster identity, an expiry time and a hash of the advertised key. It is consumed on first successful enrollment and rejected on reuse.

### 6.10 Algorithm and kernel compatibility

Use the Linux kernel crypto API only through a small compatibility layer in `kernel/compat.h` and a new transport crypto module. MARS already contains compatibility handling for `crypto_shash` and older hash APIs in `kernel/mars_generic.c`.

Requirements:

- SHA-256 or SHA-512 for hashing and HMAC; never MD5 or SHA-1 for security decisions.
- HKDF built from HMAC-SHA-256 or HMAC-SHA-512, implemented in kernel code with constant-time comparison helpers (`crypto_memneq()` where available; otherwise a local constant-time compare).
- AEAD selection with compile-time and runtime capability detection for ChaCha20-Poly1305 and AES-GCM. If the configured algorithm is unavailable on a kernel, fail closed with a clear error and refuse to establish an encrypted session. Do not silently weaken to MAC-only or plaintext unless policy explicitly permits that mode and logs it.
- `get_random_bytes()` for nonces and ephemeral secrets. Check return behavior according to the kernel API available on supported versions.
- Prefer `crypto_shash`/`crypto_aead` asynchronous-safe use in process context. Keep crypto transforms per CPU or per socket as appropriate, and free transforms on module unload.
- Build compatibility code paths with explicit `#if` guards and test on the oldest and newest supported kernel versions.

## 7. Implementation phases

The work is split into independently reviewable phases. Each phase must be mergeable without requiring the next phase, and each phase must fail closed for the protection it claims.

### Phase 1: Authentication, integrity and authorization

Scope:

- `struct mars_socket` session state and capability fields.
- Auth preamble parser and ClientHello/ServerHello/Confirm/Alert messages.
- Per-peer PSK key file loading and root-only key store.
- Mutual HMAC-SHA-256 (or SHA-512) handshake with transcript binding, nonces, key ids and constant-time comparison.
- Per-frame HMAC integrity protection with sequence numbers for all records; plaintext on wire, no encryption.
- Policy modes `off`, `optional`, `required` with explicit logging and metrics.
- Pre-auth resource limits and handshake rate limiting.
- Authorization baseline for commands tied to peer identity and resource membership.
- `marsadm` key generation, import, list, reload and basic revocation commands.
- Reject unauthenticated sessions in `required` mode before handler brick creation or before any command dispatch.

Deliverables and acceptance criteria:

- A connection with a wrong key, wrong key id, wrong traffic type, replayed nonce, replayed frame or modified frame is rejected and closed.
- A legacy client is rejected in `required` mode and accepted only in `optional` or `off` with an explicit insecure state and metric.
- A valid peer can still join a cluster and replicate data with the same functional behavior as today.
- Handshake and frame parsers have negative tests for malformed lengths, duplicate nonces, reflection and cross-port replay.
- No secret material appears in logs.

Rollback:

- Switch policy back to `optional` or `off` and reload, or revert the commit. Because Phase 1 changes the wire protocol, rolling back a running cluster requires all peers to speak the legacy protocol or to be downgraded together during a maintenance window. Do not make rollback automatic.

### Phase 2: Confidentiality with AEAD

Scope:

- Negotiate AEAD cipher suite and options during the Phase 1 handshake, bound into the transcript.
- Replace Phase 1 per-frame HMAC with AEAD protection for all frames in encrypted sessions.
- Derive directional AEAD keys and nonce prefixes with HKDF and sequence-labelled nonces.
- Enforce replay, ordering, frame bounds, truncation detection and key wrap limits.
- Compression and metadata fields authenticated together with payload.
- Policy option for integrity-only versus encrypted sessions during migration, with explicit operator configuration; `required` encrypted mode admits only AEAD sessions.
- Performance tuning and cipher selection for AES-GCM with hardware acceleration and ChaCha20-Poly1305.

Deliverables and acceptance criteria:

- Ciphertext of metadata, commands and payloads changes every session; a capture cannot be replayed across sessions or directions.
- Tampering with any header field, ciphertext byte, tag or length closes the connection.
- Cross-port, cross-direction and reflection tests fail.
- Rekey or reconnect occurs before sequence exhaustion.
- Throughput and CPU benchmarks on supported hardware are recorded and accepted against a documented budget.

Rollback:

- Switch policy to integrity-only or `required` with MAC-only in Phase 1 mode, or revert the commit. Because AEAD is negotiated up front, downgrade is explicit and logged, never silent.

### Phase 3: Key lifecycle and operational hardening

Scope:

- Rotation overlap window enforcement and automatic retirement of old keys.
- Revocation propagation, session invalidation for revoked key ids, key expiry handling.
- Audit and monitoring integration: counters for handshakes succeeded/failed, legacy sessions, MAC failures, replay drops, downgrade attempts and key age; rate-limited kernel logs without secrets.
- `marsadm` commands for rotation workflow, key status, health reporting and emergency revocation.
- One-time enrollment token or guided bootstrap for new members, with expiry and replay protection.
- Optional alternative authentication method (for example certificate-based or external key management) behind the same session interface if operational requirements demand it.
- Documentation updates for administrators, including threat model, key handling and incident procedures.

Deliverables and acceptance criteria:

- Rotation from key id A to key id B works without cluster downtime, then A can be revoked and new sessions using A fail immediately.
- A revoked peer cannot complete a handshake even if it knows the old key.
- Metrics and logs allow an operator to confirm that no legacy or failed sessions remain before declaring rollout complete.
- Runbooks cover lost peer, compromised key, misconfigured policy and rollback.

### Later option: data at rest

Disk encryption, `/mars` metadata protection and key management for stored data are separate from transport security. They should be designed in their own proposal because they affect performance, backup, migration and recovery differently from wire transport.

## 8. Integration points in the tree

| Area | File / function | Required change |
| --- | --- | --- |
| Socket structure | `kernel/mars_net.h` `struct mars_socket` | Add session state, negotiated version, suite, policy, sequence counters, key references and auth failure counters |
| Raw send | `kernel/mars_net.c` `mars_send_raw()` | Frame and protect bytes after handshake; preserve cork semantics and buffer limits; reject sends in failed state |
| Raw receive | `kernel/mars_net.c` `mars_recv_raw()` | Decrypt and authenticate frames before returning plaintext; enforce sequence and length limits |
| Socket creation | `kernel/mars_net.c` `mars_create_socket()` / `mars_accept_socket()` | Initialize security state; enforce bind/listen policy and pre-auth limits |
| Handshake entry | `kernel/mars_client.c` `_setup_channel()` or sender/receiver startup; `kernel/mars_server.c` `port_thread()` / `handler_thread()` | Run handshake once before first `CMD_CONNECT` or command read; client starts handshake, server validates it |
| Command dispatch | `kernel/mars_server.c` `handler_thread()` | Reject unauthenticated commands; apply peer authorization policy per command |
| Client command send | `kernel/mars_client.c` `_get_channel()` / `_request_info()` | Ensure all sends wait for session established after TCP connect; handle auth failure as connection failure with retry policy |
| Descriptor parser | `kernel/mars_net.c` `desc_recv_struct()`, `_desc_recv_item()` | Treat all metadata as untrusted; continue strict length/field validation; rely on transport authentication for integrity |
| MREF data path | `kernel/mars_net.c` `_mars_send_mref()`, `mars_recv_mref()` | Protect payloads and compression metadata; check decompression bounds; enforce direction and peer authorization |
| Key configuration | new kernel module component and `userspace/marsadm` | Root-only key storage, loading, reload, rotation and revocation operations |
| Module parameters | `kernel/mars_net.c` or dedicated config | Add policy and algorithm selection parameters with safe defaults and startup validation |

The `mars_cmd.cmd_stamp` Lamport time field and other existing metadata remain protocol ordering data. Do not remove them, but do not use them as authentication. Their values are authenticated by the transport layer after Phase 1.

## 9. Testing plan

Testing is split into unit-level, protocol-level, integration and performance tests. The repository currently has no automated test suite for this area; the phases should add a small test harness that can exercise the security framing and handshake without requiring a full cluster.

Unit tests:

- Handshake transcript serialization and parsing with all field boundaries, length limits and unknown flags.
- Nonce generation and rejection of zero or duplicate peer nonces.
- HMAC and AEAD test vectors against published vectors for the selected algorithms.
- Constant-time comparison and key zeroization paths (review plus instrumented build).
- HKDF derivation labels for client to server, server to client and each traffic type.

Protocol-level negative tests:

- Wrong pre-shared key, wrong key id, unknown peer identity, mismatched traffic type.
- Modified handshake field, missing confirmation, truncated handshake and oversized preamble.
- Replayed frame, reordered frame, duplicate sequence, sequence wrap attempt, frame crossing maximum length.
- Modified header flags, modified ciphertext, modified MAC or AEAD tag, truncated final frame.
- Cross-port replay from meta to replication and sync, and reflected frames back to the sender.
- Downgrade attempt: legacy data to a `required` server, server selecting an unoffered suite, optional mode marking a legacy session insecure.
- Compression metadata tampering and decompression boundary cases.

Integration tests:

- Two-node loopback or VM cluster with Phase 1 integrity-only mode, then Phase 2 encrypted mode.
- Rolling upgrade from legacy nodes through `optional` to `required` with monitoring of insecure session counters.
- `marsadm` key generation, import, reload, rotation and revocation on a running cluster.
- Node decommission and IP reuse scenario: old IP cannot authenticate without the peer key.
- Restart and reconnect after auth failure, with bounded retry behavior and no handler leak.

Performance tests:

- Throughput and CPU overhead for metadata, replication and sync traffic with integrity-only and encrypted modes.
- Large block transfers and many small metadata messages.
- High connection churn and failed handshake flood against the pre-auth limits.
- Compare AES-GCM with hardware acceleration against ChaCha20-Poly1305 on representative CPUs.

## 10. Operational considerations

- Defaults: new clusters should start with `required` once keys are provisioned. Existing clusters should use a documented upgrade path with `optional` during the transition and `required` as the steady state. Defaulting to `off` indefinitely is not acceptable for a security release.
- Visibility: expose counts of authenticated sessions, legacy sessions, failed handshakes, MAC or AEAD failures, replay drops and key ids in status output such as `marsadm` status views and kernel logs. Never expose key material.
- Failure handling: authentication and integrity failures are security events. Log at a bounded rate with peer identity, key id and source address, trigger existing connection shutdown paths, and do not retry with weaker settings.
- Resource limits: cap unauthenticated connections, handshake parsing memory, handshake duration and retries. Existing handler limits (for example `HANDLER_LIMIT`) should not be consumed by sockets that have not authenticated.
- Time: nonce validity and handshake timeout must be short enough to limit replay and resource holding, while allowing TCP retransmissions and slow peers. Use monotonic kernel time for timeouts, not wall clock alone.
- Compatibility: old kernels without required crypto algorithms must fail closed when a protected mode is configured. Operators must see a clear kernel log and `marsadm` error explaining the missing algorithm rather than an unexplained connection failure.
- Incident response: revocation of a peer key must be possible without rotating every other peer. After key compromise, treat data received from that peer as potentially malicious and verify replicated state using existing checksums and logs.

## 11. Open questions and assumptions

1. Minimum supported kernel version and available crypto API surface. This determines whether `crypto_aead` ChaCha20-Poly1305 and AES-GCM are guaranteed, and whether a compatibility fallback to HMAC-only Phase 1 is required for older kernels.
2. Whether the project wants a cluster-wide pre-shared key option for simpler deployments or only per-peer keys. The design recommends per-peer keys with a documented cluster-wide option only if operationally necessary.
3. Where the kernel should read keys from on the oldest supported distributions: a root-only file path read at module load and reload, a kernel keyring, or a small root-only control channel exposed through `marsadm`.
4. Whether future requirements include certificate-based mutual authentication or external key managers. The handshake and session layer should leave room for an alternative authentication method without changing the record layer.
5. Whether IPv6, if added later to MARS transport, needs any change to peer binding. The design binds identity to peer name and key, so IP family should remain a connectivity detail.
6. Whether compression should be allowed on encrypted traffic by default. It is needed for existing bandwidth behavior, but the authenticated metadata must bind compression parameters and decompression limits; optionally allow disabling compression for highly sensitive links.
7. Whether encrypted transport is sufficient or whether encryption at rest is required separately for customer data stored in replicated block devices and `/mars` metadata. This design assumes at-rest encryption is a separate workstream.

## 12. Summary of decisions

- Use an in-kernel session protocol above TCP with explicit preamble, version, traffic type, identity, nonce and algorithm negotiation.
- Authenticate peers with per-peer pre-shared keys using HMAC-SHA-256 or HMAC-SHA-512 and HKDF; fail closed on any mismatch.
- Protect every MARS record and payload with sequence-bound integrity in Phase 1 and AEAD confidentiality in Phase 2.
- Bind sessions to traffic type and direction to prevent cross-port replay and reflection.
- Keep authorization separate from authentication and scope every command to the authenticated peer and resource.
- Store keys root-only outside `/mars`, never log secrets, and support rotation and immediate revocation.
- Roll out through explicit `off`, `optional` and `required` policies, with no silent downgrade and a documented rollback procedure.
