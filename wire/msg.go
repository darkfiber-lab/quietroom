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

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Message types (Msg.T).
//
// Client to server:
//
//	hello{v,user,kx,sk}    first message; kx, sk = session public keys
//	chat{room,text}        lobby (room "") and open rooms
//	chat{room,kid,n,ct,sig}  password rooms: end-to-end encrypted
//	dm{to,n,ct}            end-to-end encrypted direct message
//	join{room,vf} leave{room}   vf = room verifier (password rooms)
//	rhello{room,proof}     prove the room password to the other members
//	rkey{to,n,ct}          encrypted room key for one member
//	rooms users members{room} help   (room "lobby" for lobby members)
//	file_offer{ref,to,size,n,ct}   size = encrypted bytes to be sent
//	file_accept{id,bytes}  bytes = initial flow-control window
//	file_credit{id,bytes}  grant more window
//	file_decline{id} file_cancel{id} file_end{id}
//	quit
//
// Server to client:
//
//	welcome{user,v}
//	peer{user,kx,sk}       session keys of a member already online
//	chat{from,room,text,time} chat{from,room,kid,n,ct,sig,time}
//	dm{from,to,n,ct,time}  to the recipient
//	dm{from,to,n,time}     to the sender: delivered
//	joined{user,room,created,locked,kx,sk}   room "" = the chat itself
//	left{user,room}
//	rhello{from,room,proof} rkey{from,n,ct}
//	info{text} error{code,text}
//	file_offer{id,from,size,n,ct}               to the recipient
//	file_offered{ref,id,to,size}                to the sender
//	file_accept{id,bytes} file_credit{id,bytes} to the sender
//	file_decline{id,user} file_cancel{id,text}
//	file_end{id}                                 to the recipient
//	file_done{id}                                to the sender
const (
	THello       = "hello"
	TWelcome     = "welcome"
	TChat        = "chat"
	TDM          = "dm"
	TJoin        = "join"
	TJoined      = "joined"
	TLeave       = "leave"
	TLeft        = "left"
	TRooms       = "rooms"
	TUsers       = "users"
	TMembers     = "members"
	THelp        = "help"
	TInfo        = "info"
	TError       = "error"
	TQuit        = "quit"
	TFileOffer   = "file_offer"
	TFileOffered = "file_offered"
	TFileAccept  = "file_accept"
	TFileCredit  = "file_credit"
	TFileDecline = "file_decline"
	TFileCancel  = "file_cancel"
	TFileEnd     = "file_end"
	TFileDone    = "file_done"
	TPeer        = "peer"
	TRoomHello   = "rhello"
	TRoomKey     = "rkey"
	TKEM         = "kem" // ML-KEM and FrodoKEM ciphertexts opening a pairwise channel (protocol 6)
)

// Error codes (Msg.Code) the client may act on.
const (
	CodeUsernameTaken   = "username_taken"
	CodeInvalidUsername = "invalid_username"
	CodeVersion         = "version"
	CodeProtocol        = "protocol"
	CodeRateLimited     = "rate_limited"
)

// Limits shared by server and clients.
const (
	MaxTextBytes     = 8 * 1024 // chat and DM text
	MaxUsernameLen   = 32
	MaxRoomNameLen   = 32
	MaxFileNameBytes = 255
	MaxPasswordBytes = 256
	// MaxCipherText bounds an encrypted payload field (base64): a padded
	// plaintext of at most 32 KiB plus the authentication tag.
	MaxCipherText = (32*1024 + 16 + 2) / 3 * 4
	MaxKeyField   = 44 // base64 of a 32-byte key
	MaxSigField   = 88 // base64 of a 64-byte signature
	// MaxQSigField is the base64 length of an ML-DSA-65 signature (3309 bytes).
	MaxQSigField = (3309 + 2) / 3 * 4
)

// Flow control for file transfers. The recipient grants credit in bytes; the
// sender never has more than the granted amount in flight.
const (
	InitialWindow = 1 << 20 // granted on accept
	CreditStep    = 256 << 10
	MaxWindow     = 4 << 20 // outstanding credit the server allows per transfer
)

// Msg is a control message. One flat struct keeps the encoding simple for
// every client (Go and Python); unused fields are omitted.
type Msg struct {
	T       string `json:"t"`
	V       int    `json:"v,omitempty"`
	User    string `json:"user,omitempty"`
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Room    string `json:"room,omitempty"`
	Text    string `json:"text,omitempty"`
	Time    string `json:"time,omitempty"`
	Code    string `json:"code,omitempty"`
	Created bool   `json:"created,omitempty"`
	Ref     string `json:"ref,omitempty"`
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Size    int64  `json:"size,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	Locked  bool   `json:"locked,omitempty"` // joined: an end-to-end encrypted room

	// End-to-end encryption (protocol 6), all base64 except the counters.
	KX    string `json:"kx,omitempty"`    // X25519 session key
	SK    string `json:"sk,omitempty"`    // Ed25519 session key
	EK    string `json:"ek,omitempty"`    // ML-KEM-768 session key
	FK    string `json:"fk,omitempty"`    // FrodoKEM-976 session key
	QK    string `json:"qk,omitempty"`    // ML-DSA-65 session key
	N     uint32 `json:"n,omitempty"`     // message counter
	KID   uint32 `json:"kid,omitempty"`   // room sender key ID
	CT    string `json:"ct,omitempty"`    // ciphertext (kem: the ML-KEM one)
	FCT   string `json:"fct,omitempty"`   // kem: the FrodoKEM ciphertext
	Sig   string `json:"sig,omitempty"`   // room message signature (Ed25519)
	QSig  string `json:"qsig,omitempty"`  // room message signature (ML-DSA-65)
	Proof string `json:"proof,omitempty"` // knowledge of the room password
	VF    string `json:"vf,omitempty"`    // room verifier
}

// EncodeMsg builds a control frame.
func EncodeMsg(m Msg) ([]byte, error) {
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return Encode(FrameControl, payload)
}

// DecodeMsg parses a control frame payload.
func DecodeMsg(payload []byte) (Msg, error) {
	var m Msg
	if !utf8.Valid(payload) {
		return m, fmt.Errorf("%w: control message is not UTF-8", ErrFrame)
	}
	if err := json.Unmarshal(payload, &m); err != nil {
		return m, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	if m.T == "" {
		return m, fmt.Errorf("%w: message without type", ErrFrame)
	}
	return m, nil
}

// NewID returns a random transfer ID.
func NewID() ([IDLen]byte, error) {
	var id [IDLen]byte
	_, err := rand.Read(id[:])
	return id, err
}

// IDString encodes a transfer ID for control messages.
func IDString(id [IDLen]byte) string { return hex.EncodeToString(id[:]) }

// ParseID decodes a transfer ID from a control message.
func ParseID(s string) ([IDLen]byte, bool) {
	var id [IDLen]byte
	if len(s) != 2*IDLen {
		return id, false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

// ValidUsername: 1-32 ASCII letters, digits, '_', '-', '.' (no spaces, so
// names work as command arguments). Names are unique regardless of case;
// see UsernameKey. Not only
// spaces, no leading or trailing space.
func ValidUsername(name string) bool {
	if name == "" || len(name) > MaxUsernameLen {
		return false
	}
	for _, ch := range name {
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.'
		if !ok {
			return false
		}
	}
	return true
}

// UsernameKey is the form under which a username is reserved: names that
// differ only in case (alice, Alice) are the same name.
func UsernameKey(name string) string { return strings.ToLower(name) }

// UsernameRules describes valid usernames for error messages.
const UsernameRules = "use 1-32 letters, digits, '_', '-' or '.' (no spaces)"

// hidden reports characters that change how text is displayed without
// being visible: bidirectional controls, which can reorder text (a file
// "invoice\u202Egpj.exe" displays as "invoiceexe.jpg"), and zero-width
// characters that make look-alike strings. Zero-width joiners (U+200C,
// U+200D) are kept in text: emoji sequences and some scripts need them.
func hidden(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E, // LRE, RLE, PDF, LRO, RLO
		r >= 0x2066 && r <= 0x2069,            // LRI, RLI, FSI, PDI
		r == 0x200E, r == 0x200F, r == 0x061C, // LRM, RLM, ALM
		r == 0x200B, r == 0x2060, r == 0xFEFF, r == 0x180E, // zero-width space, word joiner, BOM, MVS
		r >= 0x2061 && r <= 0x2064: // invisible math operators
		return true
	}
	return false
}

// CleanText removes control characters (except newline and tab) and hidden
// characters (see hidden) from chat text.
func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 32 || r == 127 || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError || hidden(r):
			return -1
		}
		return r
	}, s)
}

// ValidRoomName: "#" followed by 1-32 ASCII letters, digits, '_', '-', '.'.
func ValidRoomName(name string) bool {
	if !strings.HasPrefix(name, "#") {
		return false
	}
	rest := name[1:]
	if rest == "" || len(rest) > MaxRoomNameLen {
		return false
	}
	for _, ch := range rest {
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.'
		if !ok {
			return false
		}
	}
	return true
}

// ValidSHA256 checks for 64 lowercase or uppercase hex characters.
func ValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// CleanFileName reduces a file name to a safe base name for display and
// saving: no directories, no control characters, no Unicode format
// characters (bidi controls, zero-width characters), at most 255 bytes. It
// returns "" if nothing usable remains.
func CleanFileName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError || unicode.Is(unicode.Cf, r) || hidden(r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	for len(name) > MaxFileNameBytes {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	if name == "" || name == "." || name == ".." {
		return ""
	}
	return name
}
