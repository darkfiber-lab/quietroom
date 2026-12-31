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

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/darkfiber-lab/quietroom/client"
	"github.com/darkfiber-lab/quietroom/wire"
)

// TestTLSKeys checks that the server certificate and the access key are
// ECDSA P-384: NIST deprecated curves below 384 bits in December 2026.
func TestTLSKeys(t *testing.T) {
	s := start(t)
	a, err := client.LoadAccess(s.AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]any{
		"server certificate": a.ServerCert.PublicKey,
		"access certificate": a.Cert.Leaf.PublicKey,
	} {
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P384() {
			t.Errorf("%s key is %T %v, want ECDSA P-384", name, pub, curveName(k))
		}
	}
	if k, ok := a.Cert.PrivateKey.(*ecdsa.PrivateKey); !ok || k.Curve != elliptic.P384() {
		t.Errorf("access private key is %T, want ECDSA P-384", a.Cert.PrivateKey)
	}
}

func curveName(k *ecdsa.PublicKey) string {
	if k == nil {
		return ""
	}
	return k.Curve.Params().Name
}

// dial completes a TLS handshake with the access file's settings and the
// given key exchanges.
func dial(t *testing.T, accessFile, addr string, groups []tls.CurveID) (tls.ConnectionState, error) {
	t.Helper()
	a, err := client.LoadAccess(accessFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := a.TLSConfig()
	if groups != nil {
		cfg.CurvePreferences = groups
	}
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	c := tls.Client(raw, cfg)
	err = c.Handshake()
	return c.ConnectionState(), err
}

// TestTLSKeyExchange checks what the server negotiates: the Go client gets
// X25519MLKEM768, a client without ML-KEM gets P-384, and X25519 or P-256
// alone are refused.
func TestTLSKeyExchange(t *testing.T) {
	s := start(t)
	p := s.AccessFile

	st, err := dial(t, p, s.Addr, nil)
	if err != nil {
		t.Fatalf("client defaults: %v", err)
	}
	if st.CurveID != tls.X25519MLKEM768 || !wire.PostQuantum(st.CurveID) {
		t.Errorf("client defaults negotiated %v, want X25519MLKEM768", st.CurveID)
	}

	st, err = dial(t, p, s.Addr, []tls.CurveID{tls.SecP384r1MLKEM1024})
	if err != nil || st.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("P-384 hybrid: %v, %v", st.CurveID, err)
	}

	st, err = dial(t, p, s.Addr, []tls.CurveID{tls.CurveP384})
	if err != nil || st.CurveID != tls.CurveP384 {
		t.Errorf("P-384 fallback: %v, %v", st.CurveID, err)
	}

	for _, g := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.SecP256r1MLKEM768, tls.CurveP521} {
		if st, err := dial(t, p, s.Addr, []tls.CurveID{g}); err == nil {
			t.Errorf("%v alone was accepted (negotiated %v)", g, st.CurveID)
		}
	}
	// A client that offers X25519 first still ends up on the hybrid.
	st, err = dial(t, p, s.Addr, []tls.CurveID{tls.X25519, tls.X25519MLKEM768})
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("X25519 then hybrid: %v, %v", st.CurveID, err)
	}

	time.Sleep(200 * time.Millisecond)
	if !s.Running() {
		t.Fatal("server stopped")
	}
	s.CheckOutput(t)
}
