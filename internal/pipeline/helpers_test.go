package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
)

// digest is the SHA-256 of b in hexadecimal, as a result reports it.
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
