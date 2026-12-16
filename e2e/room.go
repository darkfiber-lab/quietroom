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
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/argon2"
)

// Argon2id parameters for room passwords (RFC 9106, second recommended
// option). A malicious server sees material it could test password guesses
// against, so each guess is made expensive.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
)

// RoomSecret is what a room password yields. The password itself never
// leaves the client.
type RoomSecret struct {
	// Verifier is sent to the server, which admits members presenting the
	// same verifier. It reveals nothing about Auth.
	Verifier []byte
	auth     []byte // proves knowledge of the password to other members
	room     string
}

// DeriveRoom stretches a room password with Argon2id (about 64 MiB and a
// fraction of a second) and derives the verifier and the member key. The
// salt is fixed per room name, so nothing has to be stored anywhere.
func DeriveRoom(room, password string) RoomSecret {
	salt := sha256.Sum256(pack([]byte(labelRoomSalt), []byte(room)))
	secret := argon2.IDKey([]byte(password), salt[:], argonTime, argonMemory, argonThreads, KeyLen)
	vf, _ := hkdf.Key(sha256.New, secret, nil, labelRoomVf, KeyLen)
	auth, _ := hkdf.Key(sha256.New, secret, nil, labelRoomAuth, KeyLen)
	return RoomSecret{Verifier: vf, auth: auth, room: room}
}

// Proof shows other members that the holder of these session keys knows the
// room password. It binds the room, the member's name and all session keys
// (through their digest).
func (r RoomSecret) Proof(user string, pub PublicKeys) []byte {
	return hmacSHA256(r.auth, pack([]byte(labelProof), []byte(r.room), []byte(strings.ToLower(user)), pub.Digest()))
}

// CheckProof verifies another member's proof.
func (r RoomSecret) CheckProof(user string, pub PublicKeys, proof []byte) bool {
	return hmac.Equal(r.Proof(user, pub), proof)
}

// SenderKey is the state of one member's sending chain in a room, as handed
// to other members: from it they can derive this and later message keys,
// never earlier ones.
type SenderKey struct {
	KID uint32 // identifies this key; a new one is made after a member leaves
	CK  []byte
	N   uint32 // counter of the next message
}

// StartWindow and StartAge bound how long a new sending chain can still be
// shared from its first message (see StartKey): the key exchange after
// joining takes milliseconds, so these are generous.
const (
	StartWindow = 64
	StartAge    = 10 * time.Second
)

var now = time.Now // replaced in tests

// Sender is our own sending chain in one room.
type Sender struct {
	room string
	kid  uint32
	c    chain

	// The chain key before the first message, kept briefly for members
	// who were in the room before us (StartKey), then wiped.
	start   [KeyLen]byte
	startOK bool
	created time.Time
}

// NewSender creates a fresh sending chain with a random key ID.
func NewSender(room string) (*Sender, error) {
	s := &Sender{room: room}
	var b [4 + KeyLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	s.kid = binary.BigEndian.Uint32(b[:4])
	copy(s.c.ck[:], b[4:])
	s.start, s.startOK, s.created = s.c.ck, true, now()
	return s, nil
}

// Key returns the current chain state, to share with a member who joins
// after us: they cannot read anything we sent before.
func (s *Sender) Key() SenderKey {
	return SenderKey{KID: s.kid, CK: append([]byte{}, s.c.ck[:]...), N: s.c.n}
}

// StartKey returns the chain from its first message, to share with a
// member who was already in the room when we created it. They received
// everything we sent with it, including messages sent before our keys
// reached them; with Key they could not read those. It is only available
// for the first StartWindow messages and StartAge, then wiped, so it
// cannot later expose what we sent.
func (s *Sender) StartKey() (SenderKey, bool) {
	if !s.startOK || s.c.n >= StartWindow || now().Sub(s.created) > StartAge {
		s.forgetStart()
		return SenderKey{}, false
	}
	return SenderKey{KID: s.kid, CK: append([]byte{}, s.start[:]...), N: 0}, true
}

func (s *Sender) forgetStart() {
	clear(s.start[:])
	s.startOK = false
}

func roomAAD(room string, from PublicKeys, kid, n uint32) []byte {
	return pack([]byte(labelRoomAAD), []byte(room), from.KX, u32(kid), u32(n))
}

func roomSigInput(room string, kid, n uint32, ct []byte) []byte {
	return pack([]byte(labelRoomSig), []byte(room), u32(kid), u32(n), ct)
}

// RoomMessage is a sealed room message as it goes on the wire.
type RoomMessage struct {
	KID, N uint32
	CT     []byte
	Sig    []byte // Ed25519
	QSig   []byte // ML-DSA-65
}

// Seal encrypts a room message and signs it with both our session signing
// keys (Ed25519 and ML-DSA-65), so other members, who all hold our chain
// key, still cannot forge messages from us unless both schemes are broken.
func (s *Sender) Seal(id *Identity, plain []byte) (RoomMessage, error) {
	padded, err := pad(plain)
	if err != nil {
		return RoomMessage{}, err
	}
	mk, n, err := s.c.next()
	if err != nil {
		return RoomMessage{}, err
	}
	if s.c.n >= StartWindow {
		s.forgetStart()
	}
	ct := sealOnce(mk, padded, roomAAD(s.room, id.pub, s.kid, n))
	in := roomSigInput(s.room, s.kid, n, ct)
	qsig := make([]byte, QSigLen)
	if err := mldsa65.SignTo(id.qk, in, []byte(labelRoomCtx), true, qsig); err != nil {
		return RoomMessage{}, err
	}
	return RoomMessage{KID: s.kid, N: n, CT: ct, Sig: ed25519.Sign(id.sk, in), QSig: qsig}, nil
}

// Receiver holds another member's sending chain in one room.
type Receiver struct {
	room string
	from PublicKeys
	qk   *mldsa65.PublicKey
	kid  uint32
	r    recvChain
}

// NewReceiver accepts a member's sender key.
func NewReceiver(room string, from PublicKeys, k SenderKey) (*Receiver, error) {
	if len(k.CK) != KeyLen {
		return nil, errors.New("invalid sender key")
	}
	qk := new(mldsa65.PublicKey)
	if err := qk.UnmarshalBinary(from.QK); err != nil {
		return nil, ErrKey
	}
	rc := &Receiver{room: room, from: from, qk: qk, kid: k.KID}
	copy(rc.r.ck[:], k.CK)
	rc.r.n = k.N
	return rc, nil
}

// KID returns the key ID this receiver decrypts.
func (rc *Receiver) KID() uint32 { return rc.kid }

// Open checks both signatures and decrypts a room message. A message is
// accepted only if the Ed25519 and the ML-DSA-65 signature both verify.
func (rc *Receiver) Open(m RoomMessage) ([]byte, error) {
	kid, n, ct := m.KID, m.N, m.CT
	if kid != rc.kid || len(m.Sig) != ed25519.SignatureSize || len(m.QSig) != QSigLen {
		return nil, ErrDecrypt
	}
	in := roomSigInput(rc.room, kid, n, ct)
	if !ed25519.Verify(rc.from.SK, in, m.Sig) || !mldsa65.Verify(rc.qk, in, []byte(labelRoomCtx), m.QSig) {
		return nil, ErrDecrypt
	}
	mk, commit, err := rc.r.key(n)
	if err != nil {
		return nil, err
	}
	padded, err := openOnce(mk, ct, roomAAD(rc.room, rc.from, kid, n))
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
