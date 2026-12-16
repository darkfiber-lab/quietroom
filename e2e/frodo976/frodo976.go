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

// Package frodo976 implements FrodoKEM-976-SHAKE as specified in the
// FrodoKEM ISO preliminary standardization proposal (2023-03-14): the
// salted variant, which is what liboqs ships as "FrodoKEM-976-SHAKE".
//
// It follows the reference implementation (github.com/microsoft/PQCrypto-LWEKE,
// commit a2f9dec, MIT License, Copyright (c) Microsoft Corporation) and is
// checked against its known-answer tests. The matrix A is generated one row
// at a time, so no call needs more than a few hundred KiB of memory.
//
// QuietRoom uses it as the third key agreement of a pairwise channel, next
// to X25519 and ML-KEM-768 (see docs/PROTOCOL6_DESIGN.md).
package frodo976

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

const (
	paramN    = 976
	paramNbar = 8
	logQ      = 16
	extracted = 3 // bits per entry of the encoded message (B)

	lenSec     = 24         // CRYPTO_BYTES: s, k, pkh and the shared secret
	lenSeedA   = 16         // BYTES_SEED_A
	lenSeedSE  = 2 * lenSec // BYTES_SEED_SE
	lenSalt    = 2 * lenSec // BYTES_SALT
	lenMu      = extracted * paramNbar * paramNbar / 8
	lenC1      = logQ * paramN * paramNbar / 8
	lenC2      = logQ * paramNbar * paramNbar / 8
	nTimesNbar = paramN * paramNbar
)

// Sizes in bytes.
const (
	PublicKeySize  = lenSeedA + lenC1                               // 15632
	CiphertextSize = lenC1 + lenC2 + lenSalt                        // 15792
	SharedKeySize  = lenSec                                         // 24
	PrivateKeySize = lenSec + PublicKeySize + 2*nTimesNbar + lenSec // 31296, reference encoding
	KeySeedSize    = lenSec + lenSeedSE + lenSeedA                  // 88: s ‖ seedSE ‖ z
	EncapSeedSize  = lenMu + lenSalt                                // 72: mu ‖ salt
)

// cdf is the noise distribution's table for FrodoKEM-976.
var cdf = [...]uint16{5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767}

var (
	// ErrPublicKey reports a public key of the wrong length.
	ErrPublicKey = errors.New("frodo976: invalid public key")
	// ErrCiphertext reports a ciphertext of the wrong length.
	ErrCiphertext = errors.New("frodo976: invalid ciphertext")
)

// PrivateKey is a FrodoKEM-976 decapsulation key.
type PrivateKey struct {
	s   [lenSec]byte
	pk  [PublicKeySize]byte
	st  [nTimesNbar]uint16 // S transposed (N_BAR x N), as in the reference
	pkh [lenSec]byte
}

// GenerateKey creates a key pair from crypto/rand.
func GenerateKey() (*PrivateKey, error) {
	var seed [KeySeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	sk := NewKeyFromSeed(seed[:])
	clear(seed[:])
	return sk, nil
}

// NewKeyFromSeed derives a key pair from KeySeedSize bytes (s ‖ seedSE ‖ z),
// exactly as the reference does with the same random bytes.
func NewKeyFromSeed(seed []byte) *PrivateKey {
	if len(seed) != KeySeedSize {
		panic("frodo976: bad seed length")
	}
	rs := seed[:lenSec]
	rSE := seed[lenSec : lenSec+lenSeedSE]
	rz := seed[lenSec+lenSeedSE:]

	sk := new(PrivateKey)
	seedA := sk.pk[:lenSeedA]
	shake256(seedA, rz)

	// S ‖ E from SHAKE256(0x5F ‖ seedSE).
	se := make([]uint16, 2*nTimesNbar)
	shakeU16(se, 0x5F, rSE)
	sample(se)
	st, e := se[:nTimesNbar], se[nTimesNbar:]

	// B = A·S + E, with A generated row by row.
	b := make([]uint16, nTimesNbar)
	copy(b, e)
	row := make([]uint16, paramN)
	var rowSeed [2 + lenSeedA]byte
	copy(rowSeed[2:], seedA)
	for i := 0; i < paramN; i++ {
		genRow(row, &rowSeed, i)
		for k := 0; k < paramNbar; k++ {
			var sum uint16
			srow := st[k*paramN : (k+1)*paramN]
			for j, a := range row {
				sum += a * srow[j]
			}
			b[i*paramNbar+k] += sum
		}
	}
	pack(sk.pk[lenSeedA:], b)

	copy(sk.s[:], rs)
	copy(sk.st[:], st)
	shake256(sk.pkh[:], sk.pk[:])
	clear(se)
	return sk
}

// PublicKey returns the encapsulation key.
func (sk *PrivateKey) PublicKey() []byte { return append([]byte{}, sk.pk[:]...) }

// Bytes returns the private key in the reference encoding
// (s ‖ pk ‖ S as little-endian uint16 ‖ pkh). Used by the known-answer tests.
func (sk *PrivateKey) Bytes() []byte {
	out := make([]byte, 0, PrivateKeySize)
	out = append(out, sk.s[:]...)
	out = append(out, sk.pk[:]...)
	for _, v := range sk.st {
		out = binary.LittleEndian.AppendUint16(out, v)
	}
	return append(out, sk.pkh[:]...)
}

// Encapsulate creates a shared secret and its ciphertext for pk.
func Encapsulate(pk []byte) (ct, ss []byte, err error) {
	var seed [EncapSeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	ct, ss, err = EncapsulateDerand(pk, seed[:])
	clear(seed[:])
	return ct, ss, err
}

// EncapsulateDerand is Encapsulate with the random bytes (mu ‖ salt) given.
// Only the known-answer tests should need it.
func EncapsulateDerand(pk, seed []byte) (ct, ss []byte, err error) {
	if len(pk) != PublicKeySize {
		return nil, nil, ErrPublicKey
	}
	if len(seed) != EncapSeedSize {
		panic("frodo976: bad encapsulation seed length")
	}
	mu, salt := seed[:lenMu], seed[lenMu:]

	var pkh [lenSec]byte
	shake256(pkh[:], pk)
	var g2 [lenSeedSE + lenSec]byte // seedSE ‖ k
	shake256(g2[:], pkh[:], mu, salt)

	ct = make([]byte, CiphertextSize)
	encrypt(ct[:lenC1+lenC2], pk, g2[:lenSeedSE], mu)
	copy(ct[lenC1+lenC2:], salt)

	ss = make([]byte, SharedKeySize)
	shake256(ss, ct, g2[lenSeedSE:])
	clear(g2[:])
	return ct, ss, nil
}

// encrypt computes c1 ‖ c2 for the given seedSE and mu (Frodo.PKE.Enc with
// derived randomness) into out.
func encrypt(out, pk, seedSE, mu []byte) {
	seedA := pk[:lenSeedA]

	// S' ‖ E' ‖ E'' from SHAKE256(0x96 ‖ seedSE).
	spe := make([]uint16, 2*nTimesNbar+paramNbar*paramNbar)
	shakeU16(spe, 0x96, seedSE)
	sample(spe)
	sp := spe[:nTimesNbar]
	ep := spe[nTimesNbar : 2*nTimesNbar]
	epp := spe[2*nTimesNbar:]

	// B' = S'·A + E', with A generated row by row: row j of A contributes
	// S'[k][j]·A[j][i] to B'[k][i].
	bp := make([]uint16, nTimesNbar)
	copy(bp, ep)
	row := make([]uint16, paramN)
	var rowSeed [2 + lenSeedA]byte
	copy(rowSeed[2:], seedA)
	for j := 0; j < paramN; j++ {
		genRow(row, &rowSeed, j)
		for k := 0; k < paramNbar; k++ {
			s := sp[k*paramN+j]
			dst := bp[k*paramN : (k+1)*paramN]
			for i, a := range row {
				dst[i] += s * a
			}
		}
	}
	pack(out[:lenC1], bp)

	// V = S'·B + E''; C = V + encode(mu).
	b := make([]uint16, nTimesNbar)
	unpack(b, pk[lenSeedA:])
	var c [paramNbar * paramNbar]uint16
	for k := 0; k < paramNbar; k++ {
		for i := 0; i < paramNbar; i++ {
			v := epp[k*paramNbar+i]
			for j := 0; j < paramN; j++ {
				v += sp[k*paramN+j] * b[j*paramNbar+i]
			}
			c[k*paramNbar+i] = v
		}
	}
	var enc [paramNbar * paramNbar]uint16
	encode(&enc, mu)
	for i := range c {
		c[i] += enc[i]
	}
	pack(out[lenC1:], c[:])

	clear(spe)
}

// Decapsulate recovers the shared secret from a ciphertext. A ciphertext
// that was not made for this key yields an unrelated pseudorandom secret
// (implicit rejection), never an error, so a tampered ciphertext only makes
// the two sides disagree.
func (sk *PrivateKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != CiphertextSize {
		return nil, ErrCiphertext
	}
	salt := ct[lenC1+lenC2:]

	// W = C − B'·S; mu' = decode(W).
	bp := make([]uint16, nTimesNbar)
	unpack(bp, ct[:lenC1])
	var c [paramNbar * paramNbar]uint16
	unpack(c[:], ct[lenC1:lenC1+lenC2])
	var w [paramNbar * paramNbar]uint16
	for i := 0; i < paramNbar; i++ {
		for j := 0; j < paramNbar; j++ {
			var v uint16
			for k := 0; k < paramN; k++ {
				v += bp[i*paramN+k] * sk.st[j*paramN+k]
			}
			w[i*paramNbar+j] = c[i*paramNbar+j] - v
		}
	}
	var mu [lenMu]byte
	decode(&mu, &w)

	// (seedSE' ‖ k') = SHAKE256(pkh ‖ mu' ‖ salt); re-encrypt and compare.
	var g2 [lenSeedSE + lenSec]byte
	shake256(g2[:], sk.pkh[:], mu[:], salt)
	re := make([]byte, lenC1+lenC2)
	encrypt(re, sk.pk[:], g2[:lenSeedSE], mu[:])

	// Comparing the packed encodings equals comparing B' and C mod q
	// (q = 2^16, so packing is a bijection on the reduced values).
	ok := subtle.ConstantTimeCompare(re, ct[:lenC1+lenC2])
	k := g2[lenSeedSE:]
	subtle.ConstantTimeCopy(1-ok, k, sk.s[:])

	ss := make([]byte, SharedKeySize)
	shake256(ss, ct, k)
	clear(g2[:])
	clear(mu[:])
	clear(w[:])
	return ss, nil
}

// ── Helpers ────────────────────────────────────────────────────────

func shake256(out []byte, in ...[]byte) {
	h := sha3.NewSHAKE256()
	for _, b := range in {
		h.Write(b)
	}
	h.Read(out)
}

// shakeU16 fills out with little-endian uint16s from SHAKE256(prefix ‖ seed).
func shakeU16(out []uint16, prefix byte, seed []byte) {
	h := sha3.NewSHAKE256()
	h.Write([]byte{prefix})
	h.Write(seed)
	buf := make([]byte, 2*len(out))
	h.Read(buf)
	for i := range out {
		out[i] = binary.LittleEndian.Uint16(buf[2*i:])
	}
	clear(buf)
}

// genRow sets row to row i of A: SHAKE128(i as uint16 LE ‖ seedA).
func genRow(row []uint16, seed *[2 + lenSeedA]byte, i int) {
	binary.LittleEndian.PutUint16(seed[:2], uint16(i))
	h := sha3.NewSHAKE128()
	h.Write(seed[:])
	var buf [2 * paramN]byte
	h.Read(buf[:])
	for j := range row {
		row[j] = binary.LittleEndian.Uint16(buf[2*j:])
	}
}

// sample maps uniform 16-bit values to the noise distribution in place,
// in constant time (inverse transform sampling over the CDF table).
func sample(s []uint16) {
	for i, v := range s {
		prnd := v >> 1
		sign := v & 1
		var x uint16
		for _, t := range cdf[:len(cdf)-1] {
			x += (t - prnd) >> 15
		}
		s[i] = (-sign ^ x) + sign
	}
}

// pack writes 16-bit values big-endian (the reference packing for logQ = 16).
func pack(out []byte, in []uint16) {
	for i, v := range in {
		binary.BigEndian.PutUint16(out[2*i:], v)
	}
}

func unpack(out []uint16, in []byte) {
	for i := range out {
		out[i] = binary.BigEndian.Uint16(in[2*i:])
	}
}

// encode turns mu (24 bytes) into an 8×8 matrix: each 3 bytes, read
// little-endian, give eight 3-bit values placed in the top bits.
func encode(out *[paramNbar * paramNbar]uint16, mu []byte) {
	pos := 0
	for i := 0; i < paramNbar*paramNbar/8; i++ {
		var t uint64
		for j := 0; j < extracted; j++ {
			t |= uint64(mu[i*extracted+j]) << (8 * j)
		}
		for j := 0; j < 8; j++ {
			out[pos] = uint16(t&(1<<extracted-1)) << (logQ - extracted)
			t >>= extracted
			pos++
		}
	}
}

// decode is the inverse of encode, rounding each entry to the nearest
// multiple of 2^(logQ − B).
func decode(mu *[lenMu]byte, in *[paramNbar * paramNbar]uint16) {
	idx := 0
	for i := 0; i < paramNbar*paramNbar/8; i++ {
		var t uint64
		for j := 0; j < 8; j++ {
			v := (in[idx] + 1<<(logQ-extracted-1)) >> (logQ - extracted)
			t |= uint64(v&(1<<extracted-1)) << (extracted * j)
			idx++
		}
		for j := 0; j < extracted; j++ {
			mu[i*extracted+j] = byte(t >> (8 * j))
		}
	}
}
