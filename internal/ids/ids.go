// Package ids creates opaque, cryptographically random identifiers.
package ids

import (
	"crypto/rand"
	"encoding/hex"
)

// New returns prefix + "_" + 12 random bytes as lowercase hex.
func New(prefix string) string {
	return prefix + "_" + Hex(12)
}

// Hex returns n random bytes as lowercase hex.
func Hex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is unrecoverable for security-sensitive IDs.
		panic("ids: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
