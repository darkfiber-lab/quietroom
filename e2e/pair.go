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

	"github.com/darkfiber-lab/quietroom/e2e/frodo976"
)

// Pair is the encrypted channel between this connection and one other
// member. It carries direct messages, file offers and room keys. Each
// direction has its own KDF chain; the wire message type is authenticated,
// so the server cannot pass one kind of message off as another.
//
// Each chain is keyed by a triple-hybrid key agreement: X25519 between the
// two session keys, plus an ML-KEM-768 and a FrodoKEM-976 secret the sender
// encapsulated to the recipient. Reading a direction needs all three, so it
// stays private unless X25519, ML-KEM-768 and FrodoKEM-976 are all broken.
// The sender's ciphertexts travel once, in a kem message ahead of its first
// message (TakeKEM); the receiving chain starts when the peer's ciphertexts
// arrive (AcceptKEM).
//
// The encapsulations (a few milliseconds for FrodoKEM) run only when we
// first send to the member, not when their keys arrive, so joining a busy
// server stays fast.
type Pair struct {
	mu      sync.Mutex
	id      *Identity
	self    PublicKeys
	peer    PublicKeys
	shared  []byte // X25519 secret, until both chains exist
	kemOut  *KEM   // our ciphertexts, until handed out by TakeKEM
	send    chain
	sendSet bool
	recv    recvChain
	recvSet bool
}

// KEM holds the two post-quantum ciphertexts that open one direction of a
// channel.
type KEM struct {
	ML    []byte // ML-KEM-768, KEMLen bytes
	Frodo []byte // FrodoKEM-976, FKEMLen bytes
}

// NewPair sets up the channel with a member's session keys. It only does
// the X25519 step; the sending chain is created on first use and the
// receiving chain needs the peer's kem message.
func (id *Identity) NewPair(peer PublicKeys) (*Pair, error) {
	if bytes.Equal(peer.KX, id.pub.KX) {
		return nil, errors.New("cannot open a channel to ourselves")
	}
	if len(peer.EK) != EKLen || len(peer.FK) != FKLen {
		return nil, ErrKey
	}
	pk, err := ecdhPublic(peer.KX)
	if err != nil {
		return nil, err
	}
	shared, err := id.kx.ECDH(pk)
	if err != nil {
		return nil, ErrKey // low-order point
	}
	return &Pair{id: id, self: id.pub, peer: peer, shared: shared}, nil
}

// openSend creates the sending chain on first use: it encapsulates to the
// peer's ML-KEM and FrodoKEM keys and keeps the ciphertexts for TakeKEM.
// Called with p.mu held.
func (p *Pair) openSend() error {
	if p.sendSet {
		return nil
	}
	ek, err := mlkem.NewEncapsulationKey768(p.peer.EK)
	if err != nil {
		return ErrKey
	}
	k1, c1 := ek.Encapsulate()
	c2, k2, err := frodo976.Encapsulate(p.peer.FK)
	if err != nil {
		return ErrKey
	}
	ck, err := pairChain(p.shared, k1, k2, p.self, p.peer, c1, c2)
	clear(k1)
	clear(k2)
	if err != nil {
		return err
	}
	copy(p.send.ck[:], ck)
	p.kemOut = &KEM{ML: c1, Frodo: c2}
	p.sendSet = true
	p.forgetShared()
	return nil
}

// forgetShared wipes the X25519 secret once both chains exist.
func (p *Pair) forgetShared() {
	if p.sendSet && p.recvSet {
		clear(p.shared)
		p.shared = nil
	}
}

// pairChain derives the chain key for messages from one member to another:
//
//	HKDF-SHA256(X25519 secret ‖ ML-KEM secret ‖ FrodoKEM secret,
//	            info = pack(label, from keys digest, to keys digest, ML-KEM ct, FrodoKEM ct))
//
// The info binds both members' keys and both ciphertexts, so a substituted
// key or ciphertext gives a different chain.
func pairChain(shared, k1, k2 []byte, from, to PublicKeys, c1, c2 []byte) ([]byte, error) {
	secret := make([]byte, 0, len(shared)+len(k1)+len(k2))
	secret = append(append(append(secret, shared...), k1...), k2...)
	info := pack([]byte(labelPair), from.Digest(), to.Digest(), c1, c2)
	ck, err := hkdf.Key(sha256.New, secret, nil, string(info), KeyLen)
	clear(secret)
	return ck, err
}

// TakeKEM returns our ciphertexts for the peer the first time it is called
// (creating the sending chain if needed), and nil afterwards. They must
// reach the peer before the first message we seal (the server relays a
// member's messages in order).
func (p *Pair) TakeKEM() (*KEM, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.openSend(); err != nil {
		return nil, err
	}
	k := p.kemOut
	p.kemOut = nil
	return k, nil
}

// AcceptKEM starts the receiving chain from the peer's ciphertexts. A
// channel accepts one kem message; a second one is refused. FrodoKEM never
// rejects a ciphertext of the right length (implicit rejection): a forged
// one only gives the two sides different chains, so messages fail to
// decrypt.
func (p *Pair) AcceptKEM(k KEM) error {
	if len(k.ML) != KEMLen || len(k.Frodo) != FKEMLen {
		return ErrKey
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recvSet {
		return errors.New("key exchange already done")
	}
	k1, err := p.id.dk.Decapsulate(k.ML)
	if err != nil {
		return ErrKey
	}
	k2, err := p.id.fk.Decapsulate(k.Frodo)
	if err != nil {
		return ErrKey
	}
	ck, err := pairChain(p.shared, k1, k2, p.peer, p.self, k.ML, k.Frodo)
	clear(k1)
	clear(k2)
	if err != nil {
		return err
	}
	copy(p.recv.ck[:], ck)
	p.recvSet = true
	p.forgetShared()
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
	if err := p.openSend(); err != nil {
		return 0, nil, err
	}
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
// Signal's: 5200 iterations of SHA-512 over the name and the keys' digest
// (all five keys, see PublicKeys.Digest).
func fingerprint(user string, pub PublicKeys) string {
	keys := pub.Digest()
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
