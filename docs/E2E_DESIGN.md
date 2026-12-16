# End-to-end encryption (protocol 6)

QuietRoom encrypts **direct messages, file transfers and password rooms**
between clients. The server relays ciphertext it cannot read. The lobby and
rooms without a password stay readable by the server: they are public to
everyone holding the access file, and a server could join them like any
member anyway.

The design keeps QuietRoom's model: no accounts, no long-term keys, nothing
stored. Every key below is created per connection, kept in memory only and
discarded when the connection ends.

Implementations: Go package [`e2e`](../e2e) (server, CLI, GUI) and the
Python connector ([`connector/quietroom_connector.py`](../connector/quietroom_connector.py)).
The integration tests run both against each other.

## Goals and limits

The server, or anyone who controls it, must not be able to:

- read direct messages, file names, file contents or password-room messages;
- forge or alter them without detection;
- join a password room as a member without knowing the password;
- read earlier messages with keys stolen later (forward secrecy);
- read recorded messages later with a quantum computer ("harvest now,
  decrypt later"): every pairwise channel is keyed by X25519, ML-KEM-768
  **and** FrodoKEM-976, so recorded traffic stays private unless all three
  are broken. FrodoKEM rests on plain (unstructured) lattices, so a weakness
  in ML-KEM's module-lattice structure, or in its standard, does not carry
  over to it.

Out of scope, by design or by nature:

- **Metadata.** The server still sees who is online, who sends a DM or file
  to whom and when, room names and members, and message sizes rounded up to a
  size class. Hiding that needs a mix network, not a better server.
- **Active key substitution in DMs** is detected, not prevented: a server can
  hand out its own keys and sit in the middle unless the two members compare
  safety numbers (see below). Password rooms do not have this weakness.
- **Availability.** A server can drop, delay or refuse to relay messages.
- **Weak room passwords.** A malicious server sees material it can test
  password guesses against offline; Argon2id makes each guess expensive, but
  only a strong password makes guessing hopeless.
- **Compromised devices.** A member's computer that is compromised exposes
  what that member can read.
- **Classical certificates.** The access key and the server certificate are
  ECDSA P-256, not post-quantum (Go's TLS cannot use ML-DSA certificates
  yet). Strangers never see either public key: the server drops a
  connection before TLS unless its gate token, an HMAC keyed by the private
  access key, is valid, and TLS 1.3 encrypts the certificates. So breaking
  ECDSA helps only someone who already holds the access file: they could
  pose as the server to other members, which gives them what a malicious
  server has (the lobby and metadata), not end-to-end encrypted content.
  Room-message signatures are hybrid (Ed25519 and ML-DSA-65), and safety
  numbers cover every key, so a substituted one is detected like any other.

## Primitives

| Purpose | Primitive |
|---|---|
| Key agreement | X25519 + ML-KEM-768 (FIPS 203) + FrodoKEM-976-SHAKE (ISO version, as in liboqs 0.16), hybrid |
| Signatures (room messages) | Ed25519 + ML-DSA-65 (FIPS 204), both required |
| Key derivation | HKDF-SHA256, HMAC-SHA256 |
| Encryption | ChaCha20-Poly1305 |
| Room passwords | Argon2id (t=3, m=64 MiB, p=4; RFC 9106) |
| Key digest, safety numbers | SHA-512; safety numbers iterate 5200 times (as in Signal) |

Every input to HKDF, an AAD, a MAC or a signature is built with `pack`: each
field prefixed with its length as a 4-byte big-endian integer, so fields can
never run into each other. Labels (`"QuietRoom v6 ..."`) separate every use.

Plaintexts are padded before encryption: `0x80` and zero bytes up to the next
power of two (at least 64 bytes, at most 32 KiB).

## Session keys

On connecting, a client creates five key pairs and sends the public halves
in `hello`:

| Field | Key | Use |
|---|---|---|
| `kx` | X25519 | key agreement |
| `sk` | Ed25519 | room-message signatures |
| `ek` | ML-KEM-768 encapsulation key | key agreement |
| `fk` | FrodoKEM-976 public key (15 632 bytes) | key agreement |
| `qk` | ML-DSA-65 verification key (1 952 bytes) | room-message signatures |

The server checks their format (exact lengths; for `ek`, the encoding check
FIPS 203 requires) and relays them: to the newcomer, a `peer` message for
everyone already online; to everyone, the newcomer's keys in its `joined`
notice.

Wherever a member's keys are bound into a derivation (channel keys, safety
numbers, room proofs), they enter as one digest:

```
K = SHA-512(pack("QuietRoom v6 keys", kx, sk, ek, fk, qk))
```

## Direct messages, file offers and room keys: pairwise channels

Each direction of a channel has its own chain key `ck`. The sender derives it
from X25519 between the two session keys and two post-quantum secrets it
encapsulates to the recipient's `ek` and `fk`:

```
x          = X25519(sender kx, recipient kx)
(k1, c1)   = ML-KEM-768.Encapsulate(recipient ek)
(k2, c2)   = FrodoKEM-976.Encapsulate(recipient fk)
ck         = HKDF(x ‖ k1 ‖ k2, info = pack("QuietRoom v6 pair", K_sender, K_recipient, c1, c2), 32 bytes)
```

The sender sends `c1` and `c2` once, in a `kem` message to the recipient,
before its first message on the channel (direct message, file offer or room
key); the recipient decapsulates them and derives the same `ck`. The server
relays a member's messages to another member in order, so the `kem` message
always arrives first. It relays one `kem` message per sender, recipient and
session and drops any further ones (and any with a missing or wrongly sized
ciphertext), and does not count them against rate limits: losing it would
leave the channel unreadable for the session. A recipient also accepts only
one; a made-up ciphertext (or a substituted key) gives the two sides
different chains, so messages fail to decrypt rather than leak. FrodoKEM, like
ML-KEM, never rejects a ciphertext of the right length (implicit rejection).

Reading a direction needs all three secrets: `x` (classical), `k1` and `k2`
(post-quantum, on different lattice problems). The info binds both members'
keys and both ciphertexts, as hybrid combiners such as X-Wing do.

The encapsulations run when a member first sends on the channel, not when the
peer's keys arrive: FrodoKEM takes a few milliseconds per operation, and a
member joining a busy server should not spend that on everyone online.

Each direction is a KDF chain (as in Signal's symmetric ratchet): message key
`mk = HMAC(ck, 0x01)`, next chain key `ck = HMAC(ck, 0x02)`. Message `n` is
encrypted with its own `mk` (so a zero nonce is safe):

```
ct  = ChaCha20-Poly1305(mk, nonce 0, pad(payload),
                        aad = pack("QuietRoom v6 pair message", wire type, sender kx, recipient kx, n))
```

The wire type (`dm`, `file_offer`, `rkey`) is authenticated, so the server
cannot pass one kind of message off as another. Old chain keys are discarded,
so a key stolen later cannot decrypt earlier messages. Receivers accept
messages up to 1024 ahead and keep up to 256 skipped keys for late arrivals; a
counter seen before is refused (no replays). A message that fails to decrypt
leaves the channel unchanged.

Session keys change with every connection, which also limits what a stolen
key could ever read to one session. There is no DH ratchet within a session
(no post-compromise security until the next connection).

Payloads are JSON: `{"text": ...}` for a DM; for a file offer
`{"name", "size", "sha256", "key"}`; for a room key see below.

### Safety numbers

Each member's session has a 30-digit number:

```
h = SHA-512(pack("QuietRoom v6 safety number", lower(name), K))
repeat 5200 times: h = SHA-512(h ‖ K)
number = six groups of five digits from h[0:30] (each 5 bytes mod 100000)
```

`K` is the key digest above, so the number covers all five keys. Iterating
over the 64-byte digest rather than the 19 KB of raw keys keeps this quick
on phones.

`/verify <user>` (CLI) and the 🔒 Verify button of a DM (GUI) show both numbers. If both members see the same two numbers
(compared in person, by phone, ...), the server did not substitute keys. The
numbers are per member rather than one combined number, so a server cannot
use a birthday attack to make substituted keys collide; it would need a
second preimage for one specific number. The numbers change with every
connection.

## File transfers

The sender picks a random 32-byte key per file and sends it, with the name,
real size and SHA-256, inside the encrypted offer. The file travels in chunks
that each fill one data frame exactly (32 744 bytes encrypted, 32 728 bytes of
file); the last chunk is padded with zeros. The server sees only the
encrypted size, which reveals the file size to the nearest chunk.

```
chunk i = ChaCha20-Poly1305(file key, nonce = i (8 bytes, big-endian) ‖ 0 0 0 ‖ last, chunk, aad = "QuietRoom v6 file")
```

`last` is 1 only for the final chunk (as in the STREAM construction), so
chunks cannot be reordered, dropped or the file cut short. The recipient also
checks the SHA-256 from the offer before keeping the file. Flow control counts
encrypted bytes; senders only send whole chunks.

## Password rooms

### Password to keys

```
salt     = SHA-256(pack("QuietRoom v6 room salt", room name))
secret   = Argon2id(password, salt, t=3, m=64 MiB, p=4, 32 bytes)
verifier = HKDF(secret, info = "QuietRoom v6 room verifier")
auth     = HKDF(secret, info = "QuietRoom v6 room auth")
```

The salt comes from the room name, so nothing needs to be stored. The password
never leaves the client.

### Joining

1. The client sends `join{room, vf: verifier}`. The server keeps SHA-256 of the
   first verifier (which makes the room end-to-end encrypted) and admits later
   joiners presenting the same verifier. This only stops people without the
   password from wasting room resources; it is not what protects the content.
2. The new member broadcasts `rhello{room, proof}` with
   `proof = HMAC(auth, pack("QuietRoom v6 room member", room, lower(name), K))`.
3. Every member who verifies the proof answers with an `rkey` on the pairwise
   channel: its own proof and the current state of its sending chain
   (`kid`, chain key, counter). The newcomer verifies the proof and answers
   with its own `rkey`, giving its chain from its first message (see below).

A member who cannot produce a valid proof (for example someone a malicious
server let in, or who obtained the verifier) gets no keys from anyone, and
members are warned. Because the proof needs `auth`, which needs the password,
**the server cannot join a password room as a reader**, and no safety-number
check is needed in password rooms.

### Messages

Each member has its own sending chain (sender keys, as in Signal groups),
identified by a random 32-bit `kid`:

```
ct    = ChaCha20-Poly1305(mk, nonce 0, pad({"text": ...}),
                          aad = pack("QuietRoom v6 room message", room, sender kx, kid, n))
input = pack("QuietRoom v6 room signature", room, kid, n, ct)
sig   = Ed25519(sender sk, input)
qsig  = ML-DSA-65(sender qk, input, context = "QuietRoom v6 room")
```

Every member holds every other member's chain key, so the signatures are what
stop one member from forging messages as another. A message is accepted only
if **both** verify, so forging one needs Ed25519 and ML-DSA-65 broken. The
ML-DSA signature adds 3 309 bytes to every room message. A newcomer receives the
chain at its current position and cannot derive earlier message keys: **no
history for newcomers**. When a member leaves, every remaining member who had
given them its key switches to a new chain (new `kid`) and sends it to the
others, so **a member who left cannot read what follows**.

Messages that arrive before the sender's key (for example right after a join)
are kept briefly (up to 64 per sender) and decrypted when the key arrives.

A newcomer may write before the keys are swapped (the exchange takes
milliseconds). Its chain has moved on by then, so the members it answers in
step 3, who were in the room first and received those messages, get its chain
**from its first message** rather than its current position; otherwise they
could not read them. This start is only offered while the chain is young (its
first 64 messages and 10 seconds), then wiped. Members who join later always
get the current position. The bound matters in one case: someone who knows
the password and, with the server's help, poses as an earlier member could
read what a newcomer wrote in its first seconds; never anything older.

## Protocol messages

See the message list in [`wire/msg.go`](../wire/msg.go). End-to-end
encryption messages (protocol 4, with the changes of protocols 5 and 6):

| Message | Fields | Notes |
|---|---|---|
| `hello` | `kx`, `sk`, `ek`, `fk`, `qk` | session keys; all required (`ek` since protocol 5, `fk` and `qk` since 6) |
| `peer` | `user`, `kx`, `sk`, `ek`, `fk`, `qk` | server → client, members already online |
| `joined` | `kx`, `sk`, `ek`, `fk`, `qk`, `locked` | keys on joining the chat; `locked` on joining a password room |
| `kem` | `to`, `ct`, `fct` | ML-KEM-768 (1088 bytes) and FrodoKEM-976 (15 792 bytes) ciphertexts opening a channel direction; once per recipient |
| `dm` | `to`, `n`, `ct` | no plain-text DMs; the sender gets a delivery notice without `ct` |
| `chat` | `kid`, `n`, `ct`, `sig`, `qsig` | password rooms only; plain `text` elsewhere |
| `join` | `vf` | replaces `password` |
| `rhello` | `room`, `proof` | |
| `rkey` | `to`, `n`, `ct` | pairwise-encrypted room key |
| `file_offer` | `size`, `n`, `ct` | `size` = encrypted bytes; name and hash are inside `ct` |

Protocol 5 added the ML-KEM-768 key (`ek`), the `kem` message and the hybrid
key derivation. Protocol 6 adds the FrodoKEM-976 key (`fk`) and ciphertext
(`fct`), the ML-DSA-65 key (`qk`) and signature (`qsig`), and the key digest
`K`, and changes every label from `v5` to `v6`. Clients and servers of
different protocol versions cannot talk to each other: the server refuses
other versions in `hello`.

### Sizes

| | Protocol 5 | Protocol 6 |
|---|---|---|
| Session keys in `hello` / `peer` / `joined` (base64) | ~2 KB | ~25 KB |
| `kem` message | ~1.5 KB | ~23 KB |
| Room message | +88 B signature | +88 B + ~4.4 KB signatures |
| DMs, file chunks | unchanged | unchanged |

### Implementations

FrodoKEM-976 has no implementation in Go's standard library. The Go package
[`e2e/frodo976`](../e2e/frodo976) follows the reference implementation
(microsoft/PQCrypto-LWEKE, the commit liboqs 0.16 uses) and reproduces its
100 known-answer tests byte for byte; it was also cross-checked against
liboqs in both directions. ML-DSA-65 comes from Cloudflare's CIRCL in Go and
from `cryptography` in Python. The Python connector calls FrodoKEM in the
liboqs shared library (0.16 or later) through ctypes.
