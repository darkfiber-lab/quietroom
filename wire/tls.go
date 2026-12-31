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

package wire

import "crypto/tls"

// TLSGroups are the TLS 1.3 key exchanges server and client accept, in order
// of preference: the post-quantum hybrids first, then P-384 alone for clients
// whose TLS library has no ML-KEM yet (OpenSSL before 3.5). X25519 and P-256
// on their own are not accepted: NIST deprecated elliptic curves below 384
// bits in December 2026.
var TLSGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384}

// PostQuantum reports whether a negotiated key exchange is a hybrid with
// ML-KEM.
func PostQuantum(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}
