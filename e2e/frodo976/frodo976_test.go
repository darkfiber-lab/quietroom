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

package frodo976

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"fmt"
	"testing"
)

// katSHA256 is the SHA-256 of the official known-answer file
// FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp from
// github.com/microsoft/PQCrypto-LWEKE at commit
// a2f9dec8917ccc3464b3378d46b140fa7353320d (the source liboqs 0.16 uses).
// The test regenerates the whole 12.5 MB file and compares its hash.
const katSHA256 = "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"

// drbg is NIST's AES-256 CTR DRBG as used by the KAT generator (rng.c).
type drbg struct{ key, v [32]byte }

func newDRBG(entropy []byte) *drbg {
	d := new(drbg)
	d.update(entropy)
	return d
}

func (d *drbg) block(out []byte) {
	for j := 15; j >= 0; j-- {
		d.v[j]++
		if d.v[j] != 0 {
			break
		}
	}
	c, _ := aes.NewCipher(d.key[:])
	c.Encrypt(out, d.v[:16])
}

func (d *drbg) update(provided []byte) {
	var t [48]byte
	for i := 0; i < 3; i++ {
		d.block(t[16*i:])
	}
	for i := range provided {
		t[i] ^= provided[i]
	}
	copy(d.key[:], t[:32])
	copy(d.v[:16], t[32:])
}

func (d *drbg) read(out []byte) {
	var b [16]byte
	for len(out) > 0 {
		d.block(b[:])
		out = out[copy(out, b[:]):]
	}
	d.update(nil)
}

func TestKAT(t *testing.T) {
	if testing.Short() {
		t.Skip("known-answer test takes a few seconds")
	}
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	outer := newDRBG(entropy[:])
	h := sha256.New()
	fmt.Fprintf(h, "# FrodoKEM-976-SHAKE\n\n")
	for count := 0; count < 100; count++ {
		var seed [48]byte
		outer.read(seed[:])
		g := newDRBG(seed[:])

		var kseed [KeySeedSize]byte
		g.read(kseed[:])
		sk := NewKeyFromSeed(kseed[:])
		var eseed [EncapSeedSize]byte
		g.read(eseed[:])
		ct, ss, err := EncapsulateDerand(sk.PublicKey(), eseed[:])
		if err != nil {
			t.Fatal(err)
		}
		ss2, err := sk.Decapsulate(ct)
		if err != nil || !bytes.Equal(ss, ss2) {
			t.Fatalf("count %d: decapsulation disagrees", count)
		}
		fmt.Fprintf(h, "count = %d\nseed = %X\npk = %X\nsk = %X\nct = %X\nss = %X\n\n",
			count, seed, sk.PublicKey(), sk.Bytes(), ct, ss)
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != katSHA256 {
		t.Fatalf("KAT hash %s, want %s", got, katSHA256)
	}
}

func TestRoundTrip(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	if len(pk) != PublicKeySize || len(sk.Bytes()) != PrivateKeySize {
		t.Fatal("sizes")
	}
	ct, ss, err := Encapsulate(pk)
	if err != nil || len(ct) != CiphertextSize || len(ss) != SharedKeySize {
		t.Fatal("encapsulate", err)
	}
	got, err := sk.Decapsulate(ct)
	if err != nil || !bytes.Equal(got, ss) {
		t.Fatal("round trip failed")
	}
}

// A tampered ciphertext must give a different, unpredictable secret
// (implicit rejection), not an error and not the real one.
func TestImplicitRejection(t *testing.T) {
	sk, _ := GenerateKey()
	ct, ss, _ := Encapsulate(sk.PublicKey())
	for _, pos := range []int{0, lenC1 - 1, lenC1, lenC1 + lenC2 - 1, CiphertextSize - 1} {
		bad := append([]byte{}, ct...)
		bad[pos] ^= 1
		got, err := sk.Decapsulate(bad)
		if err != nil || bytes.Equal(got, ss) {
			t.Fatalf("tampered byte %d accepted", pos)
		}
		again, _ := sk.Decapsulate(bad)
		if !bytes.Equal(got, again) {
			t.Fatal("rejection secret not deterministic")
		}
	}
	other, _ := GenerateKey()
	if got, _ := other.Decapsulate(ct); bytes.Equal(got, ss) {
		t.Fatal("wrong key recovered the secret")
	}
}

func TestLengths(t *testing.T) {
	sk, _ := GenerateKey()
	if _, _, err := Encapsulate(sk.PublicKey()[1:]); err != ErrPublicKey {
		t.Fatal("short public key accepted")
	}
	if _, err := sk.Decapsulate(make([]byte, CiphertextSize-1)); err != ErrCiphertext {
		t.Fatal("short ciphertext accepted")
	}
}

func BenchmarkKeyGen(b *testing.B) {
	for b.Loop() {
		GenerateKey()
	}
}

func BenchmarkEncapsulate(b *testing.B) {
	sk, _ := GenerateKey()
	pk := sk.PublicKey()
	for b.Loop() {
		Encapsulate(pk)
	}
}

func BenchmarkDecapsulate(b *testing.B) {
	sk, _ := GenerateKey()
	ct, _, _ := Encapsulate(sk.PublicKey())
	for b.Loop() {
		sk.Decapsulate(ct)
	}
}
