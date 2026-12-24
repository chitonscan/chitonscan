package inspect

import (
	"bytes"
	"errors"
	"io"

	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// A binary OpenPGP keyring, such as those under /usr/share/keyrings. Its keys are random-looking by nature, so without
// a name it would be taken for compressed or encrypted data.
const (
	openPGPMIME = "application/x-chitonscan-openpgp"
	// openPGPMax is the most a keyring is, for the two ends of the artefact to hold all of it.
	openPGPMax = 2 * EndsSize
)

// whole is the artefact of size bytes from its two ends, or nil when they do not hold all of it.
func whole(size int64, head, tail []byte) []byte {
	switch {
	case size < 0 || size > int64(len(head)+len(tail)):
		return nil
	case size <= int64(len(head)):
		return head[:size]
	}
	return append(bytes.Clone(head), tail[int64(len(tail))-(size-int64(len(head))):]...)
}

// The packet types of a keyring, by their tags (RFC 9580, section 5).
const (
	tagSignature = 2
	tagPublicKey = 6
	tagUserID    = 13
	tagSubkey    = 14
)

// isOpenPGPKeyring reports that an artefact of size bytes, given by its two ends, is read in whole as OpenPGP packets
// of no types but public keys (and subkeys), user IDs and signatures, the first a public key, with no byte left after
// the last. Each packet's framing is read first, by its tag. A key and a user ID must then parse. A signature must
// parse too, unless the parser reports it unsupported (a hash or a public-key algorithm it does not implement, as in
// the old signatures of Debian's removed keys): the tag says what it is, and its bytes are in the file for clamd. One
// that the two ends do not hold in whole is not recognised.
func isOpenPGPKeyring(size int64, head, tail []byte) (ok bool) {
	// A malformed packet is an error, but the parser reads untrusted bytes: whatever it does, this is not a keyring.
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	// A packet header has bit 7 set; the loop does the rest. This only spares reading what cannot be one.
	if size > openPGPMax || len(head) == 0 || head[0]&0x80 == 0 {
		return false
	}
	data := whole(size, head, tail)
	if data == nil {
		return false
	}
	r := packet.NewOpaqueReader(bytes.NewReader(data))
	for first := true; ; first = false {
		op, err := r.Next()
		if errors.Is(err, io.EOF) {
			return !first
		}
		if err != nil {
			return false
		}
		switch {
		case first && op.Tag != tagPublicKey:
			return false
		case op.Tag != tagPublicKey && op.Tag != tagSubkey && op.Tag != tagUserID && op.Tag != tagSignature:
			return false
		}
		if _, err := op.Parse(); err != nil {
			var unsupported pgperrors.UnsupportedError
			if op.Tag != tagSignature || !errors.As(err, &unsupported) {
				return false
			}
		}
	}
}
