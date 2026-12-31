# Protocol 6 design note: triple-hybrid key exchange and hybrid room signatures

Status: **implemented, not released.** See "Decisions made during
implementation" at the end for where the implementation settled the open
questions. docs/E2E_DESIGN.md describes protocol 6 as built.
Target release: QuietRoom 6.0.0 (breaking: protocol 5 clients cannot connect).

## 1. Goal

Protocol 5 keys every pairwise channel with X25519 **and** ML-KEM-768. That
protects recorded traffic unless both fail. Protocol 6 adds two hedges:

1. **A third, structurally different KEM: FrodoKEM-976.** Message keys then
   need X25519, ML-KEM-768 *and* FrodoKEM to be broken. FrodoKEM relies on
   plain (unstructured) lattices. ML-KEM relies on module lattices, whose extra
   structure is what makes it small and fast. A weakness in that structure, an
   implementation flaw, or a deliberately weakened standard would not carry
   over to FrodoKEM. Germany's BSI and other European agencies recommend
   FrodoKEM as the conservative choice.
2. **Hybrid room-message signatures: Ed25519 + ML-DSA-65 (FIPS 204).** A
   message is accepted only if both signatures verify.

## 2. What actually depends on classical crypto today

Writing this note corrected an earlier, broader claim. Here is the full list of
classical public-key uses in protocol 5, and what breaking each one would give
an attacker:

| Use | Algorithm | Who can see the public key | Impact if classical crypto is broken |
|---|---|---|---|
| DM / file / room-key channels | X25519 + ML-KEM-768 | members | None: ML-KEM still holds. DMs carry no signatures; they are authenticated by the channel keys. |
| Safety numbers, room proofs, room salts | SHA-512, HMAC, Argon2id | n/a | None (symmetric / hash-based). |
| **Room-message signatures** | Ed25519 | members | **Another member who knows the room password could forge messages that appear to come from someone else.** The server alone cannot do this, because it has no chain keys. |
| Access key (TLS client certificate) | ECDSA P-384 (P-256 until 6.0.0) | only access-file holders | Small. A stranger is dropped at the gate before TLS starts; the gate token is an HMAC keyed by the *private* access key, so it needs no public key and is post-quantum safe. The certificate never reaches outsiders (TLS 1.3 encrypts it), so they have no public key to attack. |
| Server certificate | ECDSA P-384 (P-256 until 6.0.0) | only access-file holders | An access holder who can also intercept the network could impersonate the server to other users. That gives them what a malicious server has: the lobby (which they can read anyway) and metadata. E2E content stays protected. |
| TLS key exchange | X25519MLKEM768 or SecP384r1MLKEM1024; P-384 alone for clients without ML-KEM | n/a | None for the hybrids. The P-384 fallback is classical: recorded lobby and open-room traffic of such a client would be exposed if P-384 were broken. |

So the hybrid-signature work closes one specific gap: forgery inside a
password room by another password holder. It is worth doing in the same
breaking release, but it is a smaller gain than the KEM change.

The certificates (access and server) stay ECDSA in protocol 6. Go's TLS stack
cannot use ML-DSA certificates yet, and the gate already keeps those keys away
from outsiders. We will revisit this when Go supports ML-DSA in TLS.

## 3. Primitives

| Purpose | Protocol 5 | Protocol 6 |
|---|---|---|
| Key agreement | X25519 + ML-KEM-768 | X25519 + ML-KEM-768 + **FrodoKEM-976-SHAKE** |
| Room signatures | Ed25519 | Ed25519 **+ ML-DSA-65** (both required) |
| Everything else | unchanged | unchanged (labels `v5` → `v6`) |

Why these parameter sets:

- **FrodoKEM-976** is NIST category 3, matching ML-KEM-768. FrodoKEM-640 (the
  only size in the `circl` library today) is category 1, and BSI recommends 976
  or 1344. 1344 would add about 40% to every key and ciphertext for a margin we
  do not need.
- **The SHAKE variant** rather than AES: identical security. It runs well in
  pure Go on every platform we build for (including arm), without depending
  on AES hardware.
- **ML-DSA-65** is category 3, matching the rest.

Sizes (raw bytes):

| Item | Size | Base64 in JSON |
|---|---|---|
| FrodoKEM-976 public key (`fk`) | 15 632 | ~20.9 KB |
| FrodoKEM-976 ciphertext | 15 792 (ISO version, includes a 48-byte salt) | ~21.1 KB |
| FrodoKEM-976 shared secret | 24 | n/a |
| ML-DSA-65 public key (`qk`) | 1 952 | ~2.6 KB |
| ML-DSA-65 signature | 3 309 | ~4.4 KB |

Every message stays under the 64 KB frame limit: a `hello` comes to about 25 KB
and a `kem` to about 23 KB. The server already sends one `peer` message per
member online, so no message ever carries many members' keys.

## 4. Session keys

On connecting, a client creates five key pairs:

| Field | Key | New in 6 |
|---|---|---|
| `kx` | X25519 | |
| `sk` | Ed25519 | |
| `ek` | ML-KEM-768 encapsulation key | |
| `fk` | FrodoKEM-976 public key | ✓ |
| `qk` | ML-DSA-65 verification key | ✓ |

`hello`, `peer` and `joined` carry all five. The server checks exact lengths
(and the FIPS 203 encoding of `ek`, as now) and relays them.

### Key digest

The keys add up to about 19 KB, so instead of feeding them raw into every
derivation, each member's keys are hashed once:

```
K = SHA-512(pack("QuietRoom v6 keys", kx, sk, ek, fk, qk))
```

`K` (64 bytes) stands for "this member's session keys" in the pair
derivation, safety numbers and room proofs below. Collision resistance of
SHA-512 means a substituted key changes `K`.

## 5. Pairwise channels

The sender encapsulates to both of the recipient's KEM keys:

```
x            = X25519(sender kx, recipient kx)
(k1, c1)     = ML-KEM-768.Encapsulate(recipient ek)
(k2, c2)     = FrodoKEM-976.Encapsulate(recipient fk)
ck           = HKDF-SHA256(x ‖ k1 ‖ k2,
                 info = pack("QuietRoom v6 pair", K_sender, K_recipient, c1, c2), 32 bytes)
```

- **`kem` message:** becomes `kem{to, ct, fct}` and carries both ciphertexts.
  It is still sent once per sender and recipient, ahead of the first sealed
  message, relayed once by the server, and accepted once by the recipient.
  Length checks: `ct` exactly 1088 bytes, `fct` exactly 15 744.
- **Combiner:** the info binds both members' keys and both ciphertexts, as in
  protocol 5 (X-Wing style). Reading a direction requires all three secrets.
- **Unchanged:** the chain, message keys, AAD, skipped-key handling and replay
  rules.

### Encapsulate when needed, not on join

Today `NewPair` runs for every member as soon as their keys arrive, which
includes the ML-KEM encapsulation. FrodoKEM-976 costs a few milliseconds per
operation in pure Go, more on phones. Joining a server with 50 members online
would then spend a noticeable time encapsulating for people we may never talk
to.

Protocol 6 therefore splits this:

- **When keys arrive:** `NewPair` does only the X25519 step.
- **On the first `Seal`:** both encapsulations run, and the `kem` message is
  produced then.
- **Receiving side:** unchanged; it decapsulates on `AcceptKEM`.

The wire format is unaffected; only the timing changes.

## 6. Room messages

```
input = pack("QuietRoom v6 room signature", room, kid, n, ct)
sig   = Ed25519(sk, input)
qsig  = ML-DSA-65.Sign(qk private, input, context = "QuietRoom v6 room")
```

- **Wire:** `chat` gains a `qsig` field.
- **Verifying:** a receiver accepts a message only if both `sig` and `qsig`
  verify against the sender's `sk` and `qk` (AND, not OR). Forging a message
  then needs both Ed25519 and ML-DSA broken.
- **Signing mode:** ML-DSA signing uses the default hedged (randomized) mode.
  Verification does not depend on that, so Go and Python interoperate either
  way.
- **Cost:** each room message grows by about 4.4 KB on the wire. Padded, a
  short message moves from the 1 KB frame class to the 8 KB class. That is fine
  for chat, but it is the most visible cost of this change.

## 7. Safety numbers and room proofs

- **Safety number:** `h = SHA-512(pack("QuietRoom v6 safety number", lower(name), K))`,
  then 5200 iterations of `h = SHA-512(h ‖ K)`. Iterating over the 64-byte
  digest instead of the raw keys keeps this fast on phones; hashing 19 KB 5200
  times would take a noticeable fraction of a second. The digit format is
  unchanged.
- **Room proof:** `HMAC(auth, pack("QuietRoom v6 room member", room, lower(name), K))`.

Both now cover `fk` and `qk` through `K`.

## 8. Libraries

| | Go (server, CLI, GUI) | Python connector |
|---|---|---|
| ML-KEM-768 | `crypto/mlkem` (std) | `cryptography` ≥ 50 |
| ML-DSA-65 | `github.com/cloudflare/circl/sign/mldsa/mldsa65`; not in the Go std lib (Go 1.26) | `cryptography` ≥ 50 (`MLDSA65PrivateKey`, supports `context`), checked locally |
| FrodoKEM-976-SHAKE | **Not available.** `circl` has only FrodoKEM-640-SHAKE. | **Not in `cryptography`.** `liboqs-python` (needs the liboqs C library; Homebrew and pip have 0.16) |

### FrodoKEM in Go: options

1. **Port circl's FrodoKEM-640-SHAKE to the 976 parameters** in a small
   package `e2e/frodo976` (recommended). FrodoKEM is a simple scheme: the 976
   set changes n, the noise table, SHAKE128 → SHAKE256 and the secret length.
   circl is BSD-3-licensed, which is compatible with AGPL; we keep its notice.
   It must pass the official FrodoKEM known-answer tests (KATs) and a
   cross-check against liboqs in CI before anything else is built on it.
2. **Use liboqs through cgo.** Rejected: it breaks the pure-Go cross-compiled
   release builds (9 CLI targets).
3. **Use FrodoKEM-640 from circl as is.** Simplest, but category 1. This is the
   fallback if the port proves troublesome.

## 9. Open questions to settle before coding

1. **Exact FrodoKEM variant.** FrodoKEM's NIST round-3 specification and the
   newer ISO draft differ (the ISO version adds a salt to encapsulation, and
   the ciphertext grows by it). Go and Python must implement *the same one*.
   circl follows round 3. **We need to confirm which one liboqs 0.16
   implements**, then pin it with KATs on both sides. If liboqs moved to the
   ISO version, the Go port follows the ISO version and the sizes above change
   slightly.
2. **Python dependency.** `liboqs-python` makes the connector need a native
   library (`brew install liboqs`, or the pip package building it). Is that
   acceptable for connector users, or should we look for a pure-Python
   FrodoKEM (slow: about 7.6 M multiply-adds per operation, roughly seconds
   without numpy)?
3. **Library audit status.** circl's ML-DSA and the FrodoKEM port are not
   formally audited. This is acceptable because both are hedges *on top of*
   protocol 5's primitives: a bug in them cannot make things weaker than
   protocol 5, as long as the combiner (section 5) and the AND-verification
   (section 6) are right. Those two places get the closest tests.

## 10. Testing

- **Fuzz targets:** KATs for FrodoKEM-976 and ML-DSA-65, plus `FuzzAcceptKEM`
  extended to the two-ciphertext `kem` message.
- **Hybrid tests:** a channel fails if any one of the three secrets differs
  (extending `TestPairNeedsBothSecrets` to three secrets). A room message is
  refused if either signature is missing, wrong, or from another member's key.
- **Server attack tests:** bad `fk` / `qk` lengths in `hello`; oversized or
  repeated `kem` messages; `chat` without `qsig`.
- **Interop:** Go ↔ Python integration tests (as today).
- **Performance:** check joining with 100 members online on a low-end device, and room
  chat throughput with the larger frames.

## 11. Rollout

- Protocol `Version = 6`; all labels `v5` → `v6`; release 6.0.0.
- **Update together:** server, CLI, GUI and connector. Testers on 5.x are cut off until they update, as with 5.0.
- **Docs:** `E2E_DESIGN.md` is rewritten for protocol 6 and this note is
  removed, or kept as history.

## 12. Cost summary

| | Protocol 5 | Protocol 6 |
|---|---|---|
| `hello` / `joined` / `peer` | ~2 KB | ~25 KB |
| First message to a member (`kem`) | ~1.5 KB | ~23 KB |
| Room message (short text) | ~1 KB frame | ~8 KB frame |
| DM / file chunks | unchanged | unchanged |
| CPU per new channel | < 1 ms | a few ms (more on phones) |

## 13. Decisions made during implementation

- **FrodoKEM variant: ISO (salted).** liboqs 0.16 implements the ISO
  preliminary standardization proposal (2023-03-14): a 48-byte salt goes
  into the hash and the ciphertext (15 792 bytes), and seedSE is 48 bytes.
  It is the variant recommended for keys that receive many encapsulations.
  The salt-free "eFrodoKEM" is not used.
- **Go implementation:** `e2e/frodo976`, written from the reference C code at
  the commit liboqs uses (microsoft/PQCrypto-LWEKE a2f9dec, MIT). It
  regenerates the official 100-vector known-answer file and matches its
  SHA-256 exactly, and it was cross-checked against liboqs 0.16.0 in both
  directions (Go encapsulates, liboqs decapsulates, and the reverse).
  Matrix A is generated row by row, so no call needs the 1.9 MB matrix.
  It takes about 4 ms per operation on an M-series Mac.
- **Python: the liboqs shared library through ctypes, not liboqs-python.**
  liboqs-python downloads and builds liboqs from the internet on import when
  it is missing (without hash pinning), and logs to stdout. The connector
  instead calls the three exported FrodoKEM-976-SHAKE functions directly.
  It finds the library on the system path, in Homebrew's prefixes, under
  `$OQS_INSTALL_PATH`, or at `$QUIETROOM_LIBOQS`; refuses liboqs older than
  0.16; and never downloads anything. CI builds a FrodoKEM-only liboqs 0.16.0
  from the hash-pinned release tarball (a few seconds).
- **ML-DSA-65:** CIRCL `sign/mldsa/mldsa65` in Go, `cryptography`'s
  `MLDSA65PrivateKey` in Python, with context string `"QuietRoom v6 room"`.
  The Go↔Python integration tests exercise both directions.
