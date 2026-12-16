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
	"crypto/ecdh"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func mustID(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pairs(t *testing.T) (a, b *Pair, ida, idb *Identity) {
	t.Helper()
	ida, idb = mustID(t), mustID(t)
	a, err := ida.NewPair(idb.Public())
	if err != nil {
		t.Fatal(err)
	}
	b, err = idb.NewPair(ida.Public())
	if err != nil {
		t.Fatal(err)
	}
	exchangeKEM(t, a, b)
	return a, b, ida, idb
}

// take returns a channel's kem message, failing the test if there is none.
func take(t *testing.T, p *Pair) KEM {
	t.Helper()
	k, err := p.TakeKEM()
	if err != nil || k == nil {
		t.Fatalf("TakeKEM: %v", err)
	}
	return *k
}

// exchangeKEM delivers each side's kem message to the other.
func exchangeKEM(t *testing.T, a, b *Pair) {
	t.Helper()
	if err := b.AcceptKEM(take(t, a)); err != nil {
		t.Fatal(err)
	}
	if err := a.AcceptKEM(take(t, b)); err != nil {
		t.Fatal(err)
	}
}

func TestPairKEMExchange(t *testing.T) {
	ida, idb := mustID(t), mustID(t)
	a, _ := ida.NewPair(idb.Public())
	b, _ := idb.NewPair(ida.Public())
	if a.sendSet || a.kemOut != nil {
		t.Fatal("encapsulated before the first message")
	}

	// Sending works at once; reading waits for the sender's ciphertexts.
	n, ct, err := a.Seal("dm", []byte("early"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open("dm", n, ct); err == nil {
		t.Fatal("message opened before the kem message")
	}
	kem := take(t, a)
	if len(kem.ML) != KEMLen || len(kem.Frodo) != FKEMLen {
		t.Fatal("ciphertext sizes")
	}
	if again, _ := a.TakeKEM(); again != nil {
		t.Fatal("TakeKEM must hand out the ciphertexts exactly once")
	}
	for _, bad := range []KEM{
		{ML: kem.ML[:KEMLen-1], Frodo: kem.Frodo}, {ML: kem.ML, Frodo: kem.Frodo[:FKEMLen-1]},
		{ML: kem.ML}, {Frodo: kem.Frodo},
	} {
		if b.AcceptKEM(bad) == nil {
			t.Fatal("short ciphertext accepted")
		}
	}
	if err := b.AcceptKEM(kem); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Open("dm", n, ct); err != nil || string(got) != "early" {
		t.Fatalf("message sealed before the kem message: %q %v", got, err)
	}
	// A second kem message (for example one a server made up) is refused and
	// leaves the channel working.
	fake, _ := mustID(t).NewPair(idb.Public())
	if b.AcceptKEM(take(t, fake)) == nil {
		t.Fatal("second kem message accepted")
	}
	n, ct, _ = a.Seal("dm", []byte("later"))
	if got, err := b.Open("dm", n, ct); err != nil || string(got) != "later" {
		t.Fatalf("after a refused kem message: %q %v", got, err)
	}
}

func TestPairNeedsAllSecrets(t *testing.T) {
	// The server swaps one of alice's ciphertexts for one it made itself to
	// bob's key: without every one of the sender's secrets, nothing decrypts.
	ida, idb := mustID(t), mustID(t)
	byServer, _ := mustID(t).NewPair(idb.Public())
	forged := take(t, byServer)
	for name, swap := range map[string]func(k KEM) KEM{
		"ML-KEM":   func(k KEM) KEM { return KEM{ML: forged.ML, Frodo: k.Frodo} },
		"FrodoKEM": func(k KEM) KEM { return KEM{ML: k.ML, Frodo: forged.Frodo} },
	} {
		a, _ := ida.NewPair(idb.Public())
		b, _ := idb.NewPair(ida.Public())
		if err := b.AcceptKEM(swap(take(t, a))); err != nil {
			t.Fatal(err)
		}
		n, ct, _ := a.Seal("dm", []byte("hi"))
		if _, err := b.Open("dm", n, ct); err == nil {
			t.Fatalf("decrypted without the sender's %s secret", name)
		}
	}

	// Someone who could break X25519 and one of the two KEMs still needs the
	// third secret: the chain is not derivable without it.
	c, _ := ida.NewPair(idb.Public())
	kem := take(t, c)
	shared, _ := ida.kx.ECDH(mustPub(t, idb.Public().KX))
	k1, _ := idb.dk.Decapsulate(kem.ML)
	k2, _ := idb.fk.Decapsulate(kem.Frodo)
	real, _ := pairChain(shared, k1, k2, ida.Public(), idb.Public(), kem.ML, kem.Frodo)
	if !bytes.Equal(real, c.send.ck[:]) {
		t.Fatal("test setup: recomputed chain differs")
	}
	for _, guess := range [][2][]byte{{make([]byte, 32), k2}, {k1, make([]byte, 24)}} {
		g, _ := pairChain(shared, guess[0], guess[1], ida.Public(), idb.Public(), kem.ML, kem.Frodo)
		if bytes.Equal(g, real) {
			t.Fatal("chain key does not depend on every KEM secret")
		}
	}
	if g, _ := pairChain(make([]byte, 32), k1, k2, ida.Public(), idb.Public(), kem.ML, kem.Frodo); bytes.Equal(g, real) {
		t.Fatal("chain key does not depend on the X25519 secret")
	}
}

func mustPub(t *testing.T, kx []byte) *ecdh.PublicKey {
	t.Helper()
	pk, err := ecdhPublic(kx)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestPairRoundTripBothDirections(t *testing.T) {
	a, b, _, _ := pairs(t)
	for i := 0; i < 5; i++ {
		n, ct, err := a.Seal("dm", []byte("hello bob"))
		if err != nil || n != uint32(i) {
			t.Fatalf("seal %d: n=%d err=%v", i, n, err)
		}
		got, err := b.Open("dm", n, ct)
		if err != nil || string(got) != "hello bob" {
			t.Fatalf("open %d: %q %v", i, got, err)
		}
		n, ct, _ = b.Seal("dm", []byte("hi alice"))
		if got, err := a.Open("dm", n, ct); err != nil || string(got) != "hi alice" {
			t.Fatalf("reply %d: %q %v", i, got, err)
		}
	}
}

func TestPairRejectsTamperReplayTypeAndStranger(t *testing.T) {
	a, b, _, _ := pairs(t)
	n, ct, _ := a.Seal("dm", []byte("secret"))

	bad := append([]byte{}, ct...)
	bad[3] ^= 1
	if _, err := b.Open("dm", n, bad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err := b.Open("rkey", n, ct); err == nil {
		t.Fatal("message accepted under another wire type")
	}
	if _, err := b.Open("dm", n+1, ct); err == nil {
		t.Fatal("message accepted under another counter")
	}
	// The failures above must not have disturbed the channel.
	if got, err := b.Open("dm", n, ct); err != nil || string(got) != "secret" {
		t.Fatalf("genuine message after failures: %q %v", got, err)
	}
	if _, err := b.Open("dm", n, ct); err == nil {
		t.Fatal("replay accepted")
	}

	// A third member (or the server) with its own keys cannot read it.
	mallory := mustID(t)
	m, _ := mallory.NewPair(a.self)
	n2, ct2, _ := a.Seal("dm", []byte("again"))
	if _, err := m.Open("dm", n2, ct2); err == nil {
		t.Fatal("stranger decrypted a pair message")
	}
}

func TestPairOutOfOrderAndSkip(t *testing.T) {
	a, b, _, _ := pairs(t)
	type msg struct {
		n  uint32
		ct []byte
	}
	var msgs []msg
	for i := 0; i < 10; i++ {
		n, ct, _ := a.Seal("dm", []byte{byte('0' + i)})
		msgs = append(msgs, msg{n, ct})
	}
	order := []int{2, 0, 9, 1, 5, 3}
	for _, i := range order {
		got, err := b.Open("dm", msgs[i].n, msgs[i].ct)
		if err != nil || got[0] != byte('0'+i) {
			t.Fatalf("message %d: %q %v", i, got, err)
		}
	}
	// Too far ahead is refused.
	for i := 0; i < MaxSkip+2; i++ {
		a.Seal("dm", nil)
	}
	n, ct, _ := a.Seal("dm", []byte("far"))
	if _, err := b.Open("dm", n, ct); err == nil {
		t.Fatal("counter beyond MaxSkip accepted")
	}
}

func TestPairMismatchedKeysFail(t *testing.T) {
	// The server hands alice a substituted key for bob: alice and bob end up
	// on different channels, and nothing decrypts.
	ida, idb, server := mustID(t), mustID(t), mustID(t)
	aliceToFake, _ := ida.NewPair(server.Public())
	bobFromAlice, _ := idb.NewPair(ida.Public())
	bobFromAlice.AcceptKEM(take(t, aliceToFake))
	n, ct, _ := aliceToFake.Seal("dm", []byte("hi"))
	if _, err := bobFromAlice.Open("dm", n, ct); err == nil {
		t.Fatal("decrypted across substituted keys")
	}
	if SafetyNumber("bob", server.Public()) == SafetyNumber("bob", idb.Public()) {
		t.Fatal("substituted key has the same safety number")
	}
	// Swapping any single key also changes the number.
	for name, swap := range map[string]func(p *PublicKeys){
		"X25519":   func(p *PublicKeys) { p.KX = server.Public().KX },
		"Ed25519":  func(p *PublicKeys) { p.SK = server.Public().SK },
		"ML-KEM":   func(p *PublicKeys) { p.EK = server.Public().EK },
		"FrodoKEM": func(p *PublicKeys) { p.FK = server.Public().FK },
		"ML-DSA":   func(p *PublicKeys) { p.QK = server.Public().QK },
	} {
		swapped := idb.Public()
		swap(&swapped)
		swapped.setDigest()
		if SafetyNumber("bob", swapped) == SafetyNumber("bob", idb.Public()) {
			t.Fatalf("safety number ignores the %s key", name)
		}
		if swapped.Equal(idb.Public()) {
			t.Fatalf("Equal ignores the %s key", name)
		}
	}
}

func TestSafetyNumberFormat(t *testing.T) {
	id := mustID(t)
	s := SafetyNumber("Alice", id.Public())
	if len(s) != 35 || strings.Count(s, " ") != 5 {
		t.Fatalf("unexpected format %q", s)
	}
	if s != SafetyNumber("alice", id.Public()) {
		t.Fatal("safety number depends on name case")
	}
}

func TestPadding(t *testing.T) {
	for _, n := range []int{0, 1, 62, 63, 64, 1000, 8192, MaxPadded - 1} {
		p, err := pad(bytes.Repeat([]byte{0}, n))
		if err != nil {
			t.Fatalf("pad %d: %v", n, err)
		}
		if len(p)&(len(p)-1) != 0 || len(p) < minPadded {
			t.Fatalf("pad %d gave %d bytes", n, len(p))
		}
		u, err := unpad(p)
		if err != nil || len(u) != n {
			t.Fatalf("unpad %d: %d %v", n, len(u), err)
		}
	}
	if _, err := pad(make([]byte, MaxPadded)); err == nil {
		t.Fatal("oversized plaintext padded")
	}
	if _, err := unpad(make([]byte, 64)); err == nil {
		t.Fatal("all-zero block unpadded")
	}
}

func TestParsePublicKeys(t *testing.T) {
	id := mustID(t)
	e := id.Public().Encode()
	p, err := ParsePublicKeys(e)
	if err != nil || !p.Equal(id.Public()) || !bytes.Equal(p.Digest(), id.Public().Digest()) {
		t.Fatalf("round trip: %v", err)
	}
	// An ML-KEM key whose coefficients are not reduced (all bits set) is not
	// a valid FIPS 203 encoding.
	unreduced := Encode(bytes.Repeat([]byte{0xff}, EKLen))
	set := func(f func(*EncodedKeys)) EncodedKeys { c := e; f(&c); return c }
	for _, c := range []EncodedKeys{
		set(func(c *EncodedKeys) { c.KX = "" }), set(func(c *EncodedKeys) { c.SK = "" }),
		set(func(c *EncodedKeys) { c.EK = "" }), set(func(c *EncodedKeys) { c.FK = "" }),
		set(func(c *EncodedKeys) { c.QK = "" }), set(func(c *EncodedKeys) { c.KX = "!!" }),
		set(func(c *EncodedKeys) { c.SK = Encode(make([]byte, 31)) }),
		set(func(c *EncodedKeys) { c.KX = Encode(make([]byte, 64)) }),
		set(func(c *EncodedKeys) { c.EK = Encode(make([]byte, EKLen-1)) }),
		set(func(c *EncodedKeys) { c.EK = Encode(make([]byte, EKLen+1)) }),
		set(func(c *EncodedKeys) { c.EK = unreduced }),
		set(func(c *EncodedKeys) { c.FK = Encode(make([]byte, FKLen-1)) }),
		set(func(c *EncodedKeys) { c.FK = Encode(make([]byte, FKLen+1)) }),
		set(func(c *EncodedKeys) { c.QK = Encode(make([]byte, QKLen-1)) }),
		set(func(c *EncodedKeys) { c.QK = Encode(make([]byte, QKLen+1)) }),
	} {
		if _, err := ParsePublicKeys(c); err == nil {
			t.Fatalf("accepted %.20q %.20q %.20q %.20q %.20q", c.KX, c.SK, c.EK, c.FK, c.QK)
		}
	}
	// A low-order X25519 point yields an all-zero secret and is refused.
	zero := set(func(c *EncodedKeys) { c.KX = Encode(make([]byte, 32)) })
	if p, err := ParsePublicKeys(zero); err == nil {
		if _, err := id.NewPair(p); err == nil {
			t.Fatal("low-order key accepted for a channel")
		}
	}
}

func TestRoomFlow(t *testing.T) {
	ida, idb := mustID(t), mustID(t)
	rs := DeriveRoom("#team", "correct horse battery staple")
	if !bytes.Equal(rs.Verifier, DeriveRoom("#team", "correct horse battery staple").Verifier) {
		t.Fatal("verifier not deterministic")
	}
	if bytes.Equal(rs.Verifier, DeriveRoom("#team", "wrong").Verifier) || bytes.Equal(rs.Verifier, DeriveRoom("#other", "correct horse battery staple").Verifier) {
		t.Fatal("verifier ignores password or room")
	}

	proof := rs.Proof("Alice", ida.Public())
	if !rs.CheckProof("alice", ida.Public(), proof) {
		t.Fatal("valid proof refused")
	}
	if rs.CheckProof("alice", idb.Public(), proof) || rs.CheckProof("bob", ida.Public(), proof) {
		t.Fatal("proof not bound to member")
	}
	for name, swap := range map[string]func(p *PublicKeys){
		"ML-KEM":   func(p *PublicKeys) { p.EK = idb.Public().EK },
		"FrodoKEM": func(p *PublicKeys) { p.FK = idb.Public().FK },
		"ML-DSA":   func(p *PublicKeys) { p.QK = idb.Public().QK },
	} {
		other := ida.Public()
		swap(&other)
		other.setDigest()
		if rs.CheckProof("alice", other, proof) {
			t.Fatalf("proof not bound to the %s key", name)
		}
	}
	if DeriveRoom("#team", "wrong").CheckProof("alice", ida.Public(), proof) {
		t.Fatal("proof checks with the wrong password")
	}

	send, _ := NewSender("#team")
	for i := 0; i < 3; i++ { // messages before bob joined
		send.Seal(ida, []byte("old"))
	}
	recv, err := NewReceiver("#team", ida.Public(), send.Key())
	if err != nil {
		t.Fatal(err)
	}
	m, _ := send.Seal(ida, []byte("hello room"))
	if m.N != 3 || len(m.QSig) != QSigLen {
		t.Fatalf("counter %d", m.N)
	}
	if got, err := recv.Open(m); err != nil || string(got) != "hello room" {
		t.Fatalf("open: %q %v", got, err)
	}

	// Forged or missing signatures, wrong key ID, other room: refused.
	m, _ = send.Seal(ida, []byte("x"))
	flip := func(b []byte) []byte { c := append([]byte{}, b...); c[0] ^= 1; return c }
	for name, bad := range map[string]RoomMessage{
		"Ed25519 signature": {KID: m.KID, N: m.N, CT: m.CT, Sig: flip(m.Sig), QSig: m.QSig},
		"ML-DSA signature":  {KID: m.KID, N: m.N, CT: m.CT, Sig: m.Sig, QSig: flip(m.QSig)},
		"no ML-DSA":         {KID: m.KID, N: m.N, CT: m.CT, Sig: m.Sig},
		"no Ed25519":        {KID: m.KID, N: m.N, CT: m.CT, QSig: m.QSig},
		"key id":            {KID: m.KID + 1, N: m.N, CT: m.CT, Sig: m.Sig, QSig: m.QSig},
	} {
		if _, err := recv.Open(bad); err == nil {
			t.Fatalf("bad %s accepted", name)
		}
	}
	other, _ := NewReceiver("#elsewhere", ida.Public(), send.Key())
	if _, err := other.Open(m); err == nil {
		t.Fatal("message accepted in another room")
	}
	// Bob holds alice's chain key, so he could compute the ciphertext, but
	// without alice's signing keys the message is refused, even if he could
	// forge one of her two signatures.
	// The impostor encrypts exactly as alice would (her keys in the AAD) but
	// signs with bob's keys.
	impostor := &Sender{room: "#team", kid: send.kid, c: send.c}
	asAlice := &Identity{sk: idb.sk, qk: idb.qk, pub: ida.Public()}
	forged, _ := impostor.Seal(asAlice, []byte("I am alice"))
	if _, err := recv.Open(forged); err == nil {
		t.Fatal("member forged a message from another member")
	}
	in := roomSigInput("#team", forged.KID, forged.N, forged.CT)
	withEd := forged
	withEd.Sig = ed25519.Sign(ida.sk, in) // Ed25519 broken, ML-DSA not
	withQ := forged
	withQ.QSig = make([]byte, QSigLen) // ML-DSA broken, Ed25519 not
	mldsa65.SignTo(ida.qk, in, []byte(labelRoomCtx), true, withQ.QSig)
	for _, f := range []RoomMessage{withEd, withQ} {
		if _, err := recv.Open(f); err == nil {
			t.Fatal("message with only one genuine signature accepted")
		}
	}
	// Both genuine: accepted (shows the two checks above failed for the
	// right reason).
	both := withEd
	both.QSig = withQ.QSig
	if got, err := recv.Open(both); err != nil || string(got) != "I am alice" {
		t.Fatalf("message with both signatures: %q %v", got, err)
	}
	// The ML-DSA signature is bound to QuietRoom's context string.
	wrongCtx := m
	wrongCtx.QSig = make([]byte, QSigLen)
	mldsa65.SignTo(ida.qk, roomSigInput("#team", m.KID, m.N, m.CT), nil, true, wrongCtx.QSig)
	if _, err := recv.Open(wrongCtx); err == nil {
		t.Fatal("ML-DSA signature without the context string accepted")
	}
	if got, err := recv.Open(m); err != nil || string(got) != "x" {
		t.Fatalf("genuine message after forgeries: %q %v", got, err)
	}
}

func TestFileStream(t *testing.T) {
	key, _ := NewFileKey()
	data := bytes.Repeat([]byte("0123456789"), PlainChunk/10*2+77)
	size := int64(len(data))
	chunks := int((size + PlainChunk - 1) / PlainChunk)
	if CipherSize(size) != int64(chunks*CipherChunk) {
		t.Fatal("CipherSize mismatch")
	}
	s, _ := NewFileSealer(key)
	var cts [][]byte
	for i := 0; i < chunks; i++ {
		end := (i + 1) * PlainChunk
		if end > len(data) {
			end = len(data)
		}
		ct, err := s.Seal(data[i*PlainChunk:end], i == chunks-1)
		if err != nil || len(ct) != CipherChunk {
			t.Fatalf("seal chunk %d: %v", i, err)
		}
		cts = append(cts, ct)
	}
	open := func(order []int, lastAt int) ([]byte, error) {
		o, _ := NewFileOpener(key)
		var out []byte
		for j, i := range order {
			p, err := o.Open(cts[i], j == lastAt)
			if err != nil {
				return nil, err
			}
			out = append(out, p...)
		}
		return out[:min(len(out), len(data))], nil
	}
	got, err := open([]int{0, 1, 2}, 2)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := open([]int{1, 0, 2}, 2); err == nil {
		t.Fatal("reordered chunks accepted")
	}
	if _, err := open([]int{0, 1}, 1); err == nil {
		t.Fatal("truncated file accepted as complete")
	}
	wrong, _ := NewFileKey()
	o, _ := NewFileOpener(wrong)
	if _, err := o.Open(cts[0], false); err == nil {
		t.Fatal("wrong key decrypted")
	}
}

// A member who was in the room before us gets our key from its start and
// reads what we sent before the keys were swapped; a newcomer's key starts
// now. The start is only offered briefly, then wiped.
func TestRoomStartKey(t *testing.T) {
	ida := mustID(t)
	send, _ := NewSender("#team")
	m0, _ := send.Seal(ida, []byte("hi, just joined"))
	m1, _ := send.Seal(ida, []byte("anyone here?"))

	start, ok := send.StartKey()
	if !ok || start.N != 0 || start.KID != send.Key().KID {
		t.Fatalf("start key %+v %v", start, ok)
	}
	early, _ := NewReceiver("#team", ida.Public(), start)
	for _, m := range []struct {
		msg  RoomMessage
		want string
	}{{m0, "hi, just joined"}, {m1, "anyone here?"}} {
		if got, err := early.Open(m.msg); err != nil || string(got) != m.want {
			t.Fatalf("existing member: %q %v", got, err)
		}
	}

	late, _ := NewReceiver("#team", ida.Public(), send.Key())
	if _, err := late.Open(m0); err == nil {
		t.Fatal("newcomer read a message from before they joined")
	}

	// Gone after StartWindow messages, and wiped.
	for i := 2; i < StartWindow; i++ {
		send.Seal(ida, []byte("x"))
	}
	if _, ok := send.StartKey(); ok {
		t.Fatal("start key still offered after StartWindow messages")
	}
	if send.start != [KeyLen]byte{} {
		t.Fatal("start key not wiped")
	}

	// Gone after StartAge.
	defer func() { now = time.Now }()
	young, _ := NewSender("#team")
	if _, ok := young.StartKey(); !ok {
		t.Fatal("young sender has no start key")
	}
	now = func() time.Time { return time.Now().Add(StartAge + time.Second) }
	if _, ok := young.StartKey(); ok {
		t.Fatal("start key still offered after StartAge")
	}
}
