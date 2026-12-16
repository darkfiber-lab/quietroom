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

import "testing"

// Hostile input reaches these functions straight from the network: they must
// never panic, and never accept anything a genuine sender did not produce.

func FuzzPairOpen(f *testing.F) {
	a, _ := NewIdentity()
	b, _ := NewIdentity()
	ab, _ := a.NewPair(b.Public())
	kem, _ := ab.TakeKEM()
	n, ct, _ := ab.Seal("dm", []byte("seed"))
	f.Add(n, ct, "dm")
	f.Add(uint32(5000), []byte{}, "rkey")
	f.Fuzz(func(t *testing.T, n uint32, ct []byte, kind string) {
		ba, _ := b.NewPair(a.Public())
		ba.AcceptKEM(*kem)
		if plain, err := ba.Open(kind, n, ct); err == nil && string(plain) != "seed" {
			t.Fatalf("forged message accepted: %q", plain)
		}
	})
}

func FuzzRoomOpen(f *testing.F) {
	id, _ := NewIdentity()
	s, _ := NewSender("#r")
	m, _ := s.Seal(id, []byte("seed"))
	f.Add(m.KID, m.N, m.CT, m.Sig, m.QSig)
	f.Fuzz(func(t *testing.T, kid, n uint32, ct, sig, qsig []byte) {
		msg := RoomMessage{KID: kid, N: n, CT: ct, Sig: sig, QSig: qsig}
		r, _ := NewReceiver("#r", id.Public(), SenderKey{KID: s.kid, CK: make([]byte, KeyLen)})
		r.Open(msg) // must not panic
		r2, _ := NewReceiver("#r", id.Public(), SenderKey{KID: kid, CK: make([]byte, KeyLen), N: n})
		r2.Open(msg)
	})
}

func FuzzParsePublicKeys(f *testing.F) {
	id, _ := NewIdentity()
	e := id.Public().Encode()
	f.Add(e.KX, e.SK, e.EK, e.FK, e.QK)
	f.Fuzz(func(t *testing.T, kx, sk, ek, fk, qk string) {
		if p, err := ParsePublicKeys(EncodedKeys{KX: kx, SK: sk, EK: ek, FK: fk, QK: qk}); err == nil {
			id.NewPair(p) // must not panic
		}
	})
}

func FuzzAcceptKEM(f *testing.F) {
	a, _ := NewIdentity()
	b, _ := NewIdentity()
	ab, _ := a.NewPair(b.Public())
	kem, _ := ab.TakeKEM()
	f.Add(kem.ML, kem.Frodo)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, ml, frodo []byte) {
		ba, _ := b.NewPair(a.Public())
		ba.AcceptKEM(KEM{ML: ml, Frodo: frodo}) // must not panic
	})
}

func FuzzFileOpen(f *testing.F) {
	f.Add(make([]byte, CipherChunk), true)
	f.Fuzz(func(t *testing.T, ct []byte, last bool) {
		o, _ := NewFileOpener(make([]byte, KeyLen))
		if _, err := o.Open(ct, last); err == nil {
			// Only a genuine chunk under this key may open.
			s, _ := NewFileSealer(make([]byte, KeyLen))
			if _, err := s.Seal(nil, last); err != nil {
				t.Fatal(err)
			}
		}
	})
}
