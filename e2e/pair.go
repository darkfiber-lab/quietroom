// Copyright (C) 2026 darkfiber-lab

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU Affero General Public License for more details.

// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package e2e

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Pair is the encrypted channel between this connection and one other
// member. It carries direct messages, file offers and room keys. Each
// direction has its own KDF chain; the wire message type is authenticated,
// so the server cannot pass one kind of message off as another.
//
// Each chain is keyed by a hybrid key agreement: X25519 between the two
// session keys, plus an ML-KEM-768 secret the sender encapsulated to the
// recipient. Reading a direction needs both, so it stays private unless
// X25519 and ML-KEM-768 are both broken. The sender's ML-KEM ciphertext
// travels once, in a kem message ahead of its first message (TakeKEM); the
// receiving chain starts when the peer's ciphertext arrives (AcceptKEM).
type Pair struct {
	mu      sync.Mutex
	id      *Identity
	self    PublicKeys
	peer    PublicKeys
	shared  []byte // X25519 secret, until the receiving chain exists
	kemOut  []byte // our ML-KEM ciphertext, until handed out by TakeKEM
	send    chain
	recv    recvChain
	recvSet bool
}

// NewPair sets up the channel with a member's session keys. The sending
// chain is ready at once; the receiving chain needs the peer's kem message.
func (id *Identity) NewPair(peer PublicKeys) (*Pair, error) {
	if bytes.Equal(peer.KX, id.pub.KX) {
		return nil, errors.New("cannot open a channel to ourselves")
	}
	pk, err := ecdhPublic(peer.KX)
	if err != nil {
		return nil, err
	}
	shared, err := id.kx.ECDH(pk)
	if err != nil {
		return nil, ErrKey // low-order point
	}
	ek, err := mlkem.NewEncapsulationKey768(peer.EK)
	if err != nil {
		return nil, ErrKey
	}
	kemSecret, kemCT := ek.Encapsulate()
	ck, err := pairChain(shared, kemSecret, id.pub, peer, kemCT)
	if err != nil {
		return nil, err
	}
	p := &Pair{id: id, self: id.pub, peer: peer, shared: shared, kemOut: kemCT}
	copy(p.send.ck[:], ck)
	return p, nil
}

// pairChain derives the chain key for messages from one member to another:
//
//	HKDF-SHA256(X25519 secret ‖ ML-KEM secret,
//	            info = pack(label, from kx, sk, ek, to kx, sk, ek, ML-KEM ciphertext))
//
// The info binds both members' keys and the ciphertext, so a substituted
// key or ciphertext gives a different chain.
func pairChain(shared, kemSecret []byte, from, to PublicKeys, kemCT []byte) ([]byte, error) {
	secret := append(append([]byte{}, shared...), kemSecret...)
	info := pack([]byte(labelPair), from.KX, from.SK, from.EK, to.KX, to.SK, to.EK, kemCT)
	return hkdf.Key(sha256.New, secret, nil, string(info), KeyLen)
}

// TakeKEM returns our ML-KEM ciphertext for the peer the first time it is
// called, and nil afterwards. It must reach the peer before the first
// message we seal (the server relays a member's messages in order).
func (p *Pair) TakeKEM() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	ct := p.kemOut
	p.kemOut = nil
	return ct
}

// AcceptKEM starts the receiving chain from the peer's ML-KEM ciphertext.
// A channel accepts one ciphertext; a second one is refused.
func (p *Pair) AcceptKEM(ct []byte) error {
	if len(ct) != KEMLen {
		return ErrKey
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recvSet {
		return errors.New("key exchange already done")
	}
	kemSecret, err := p.id.dk.Decapsulate(ct)
	if err != nil {
		return ErrKey
	}
	ck, err := pairChain(p.shared, kemSecret, p.peer, p.self, ct)
	if err != nil {
		return err
	}
	copy(p.recv.ck[:], ck)
	p.recvSet = true
	clear(p.shared)
	p.shared = nil
	return nil
}

// Peer returns the keys the channel was opened with.
func (p *Pair) Peer() PublicKeys { return p.peer }

func pairAAD(kind string, from, to PublicKeys, n uint32) []byte {
	return pack([]byte(labelPairAAD), []byte(kind), from.KX, to.KX, u32(n))
}

// Seal encrypts one message of the given wire type (dm, rkey, file_offer).
func (p *Pair) Seal(kind string, plain []byte) (n uint32, ct []byte, err error) {
	padded, err := pad(plain)
	if err != nil {
		return 0, nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	mk, n, err := p.send.next()
	if err != nil {
		return 0, nil, err
	}
	return n, sealOnce(mk, padded, pairAAD(kind, p.self, p.peer, n)), nil
}

// Open decrypts message n of the given wire type. A message that does not
// authenticate leaves the channel unchanged.
func (p *Pair) Open(kind string, n uint32, ct []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.recvSet {
		return nil, ErrDecrypt // the peer's kem message has not arrived
	}
	mk, commit, err := p.recv.key(n)
	if err != nil {
		return nil, err
	}
	padded, err := openOnce(mk, ct, pairAAD(kind, p.peer, p.self, n))
	if err != nil {
		return nil, err
	}
	plain, err := unpad(padded)
	if err != nil {
		return nil, err
	}
	commit()
	return plain, nil
}

// ── Safety numbers ─────────────────────────────────────────────────

// fingerprint is a member's 30-digit number for one session, computed like
// Signal's: 5200 iterations of SHA-512 over the keys and name.
func fingerprint(user string, pub PublicKeys) string {
	keys := append(append(append([]byte{}, pub.KX...), pub.SK...), pub.EK...)
	h := sha512.Sum512(pack([]byte(labelSafety), []byte(strings.ToLower(user)), keys))
	for i := 0; i < 5200; i++ {
		h = sha512.Sum512(append(h[:], keys...))
	}
	var b strings.Builder
	for i := 0; i < 6; i++ {
		c := h[i*5 : i*5+5]
		v := uint64(c[0])<<32 | uint64(c[1])<<24 | uint64(c[2])<<16 | uint64(c[3])<<8 | uint64(c[4])
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%05d", v%100000)
	}
	return b.String()
}

// SafetyNumber returns the number identifying a member's session keys.
// Two members compare both of their numbers over another channel: if they
// match, nobody (the server included) is between them. Numbers change with
// every connection.
func SafetyNumber(user string, pub PublicKeys) string { return fingerprint(user, pub) }
