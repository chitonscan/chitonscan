package inspect

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// noiseReader is an endless reader of bytes of no format, so that the keys made from it are the same in every run.
type noiseReader struct{ sum [sha256.Size]byte }

func (r *noiseReader) Read(p []byte) (int, error) {
	for n := 0; n < len(p); {
		r.sum = sha256.Sum256(r.sum[:])
		n += copy(p[n:], r.sum[:])
	}
	return len(p), nil
}

func newEntity(t *testing.T, name string) *openpgp.Entity {
	t.Helper()
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Rand: &noiseReader{sha256.Sum256([]byte(name))},
		Time: func() time.Time { return time.Unix(1700000000, 0) }}
	e, err := openpgp.NewEntity(name, "", name+"@example.org", config)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// parts are the packets of a key as gpg exports it, each serialised alone.
type parts struct{ key, userID, signature, subkey, subkeySignature []byte }

func partsOf(t *testing.T, name string) parts {
	t.Helper()
	e := newEntity(t, name)
	var p parts
	write := func(into *[]byte, f func(w *bytes.Buffer) error) {
		var b bytes.Buffer
		if err := f(&b); err != nil {
			t.Fatal(err)
		}
		*into = b.Bytes()
	}
	write(&p.key, func(w *bytes.Buffer) error { return e.PrimaryKey.Serialize(w) })
	for _, id := range e.Identities {
		write(&p.userID, func(w *bytes.Buffer) error { return id.UserId.Serialize(w) })
		write(&p.signature, func(w *bytes.Buffer) error { return id.SelfSignature.Serialize(w) })
	}
	write(&p.subkey, func(w *bytes.Buffer) error { return e.Subkeys[0].PublicKey.Serialize(w) })
	write(&p.subkeySignature, func(w *bytes.Buffer) error { return e.Subkeys[0].Sig.Serialize(w) })
	return p
}

func (p parts) key1() []byte {
	return slices.Concat(p.key, p.userID, p.signature, p.subkey, p.subkeySignature)
}

// packetOf is a packet of the tag, with its header in the new format.
func packetOf(tag byte, contents []byte) []byte {
	n := len(contents)
	var h []byte
	switch {
	case n < 192:
		h = []byte{0xc0 | tag, byte(n)}
	case n < 8384:
		h = []byte{0xc0 | tag, byte((n-192)>>8) + 192, byte(n - 192)} //nolint:gosec // a length the case gives
	default:
		h = []byte{0xc0 | tag, 0xff, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)} //nolint:gosec // a length the case gives
	}
	return append(h, contents...)
}

// contentsOf is the body of a serialised packet, after its header.
func contentsOf(b []byte) []byte {
	switch {
	case b[1] < 192:
		return b[2:]
	case b[1] < 224:
		return b[3:]
	}
	return b[6:]
}

// withByte is the packet with the byte of its body at i set.
func withByte(b []byte, i int, v byte) []byte {
	out := bytes.Clone(b)
	contentsOf(out)[i] = v
	return out
}

// named is what magic says of the file, given its ends as the pipeline gives them.
func named(file []byte) string {
	head := file[:min(len(file), EndsSize)]
	return magicType(detectMagic(int64(len(file)), head, file[max(0, len(file)-EndsSize):]))
}

// A keyring is named by being read in whole as OpenPGP packets of four types, the first a public key, with nothing after
// them.
func TestDetectOpenPGPKeyring(t *testing.T) {
	a, b, c := partsOf(t, "one"), partsOf(t, "two"), partsOf(t, "three")
	one := a.key1()
	ring := slices.Concat(one, b.key1(), c.key1())
	secret := func() []byte {
		var w bytes.Buffer
		if err := newEntity(t, "secret").SerializePrivate(&w, nil); err != nil {
			t.Fatal(err)
		}
		return w.Bytes()
	}()

	// A signature that go-crypto does not implement the hash of, or the algorithm of, is a signature by its tag. The
	// version, the type, the algorithm and the hash are the first four bytes of a version 4 signature's body.
	md5sig := withByte(a.signature, 3, 1)
	oddAlgorithm := withByte(a.signature, 2, 99)
	cutSignature := packetOf(2, contentsOf(a.signature)[:20])
	oddKey := withByte(a.key, 5, 99) // the algorithm of a version 4 key follows its version and its time
	userAttribute := packetOf(17, []byte{1, 2, 3, 4})
	marker := packetOf(10, []byte("PGP"))

	// The most that the two ends hold is 128 KiB, and a key of that size ends on a boundary.
	filled := func(size int) []byte {
		pad := size - len(one) - 6
		return slices.Concat(one, packetOf(tagUserID, bytes.Repeat([]byte("n"), pad)))
	}
	exact := filled(openPGPMax)

	for _, tc := range []struct {
		name string
		file []byte
		want string
	}{
		{"a key", one, "openpgp"},
		{"three keys", ring, "openpgp"},
		{"a key without a subkey", slices.Concat(a.key, a.userID, a.signature), "openpgp"},
		{"exactly 128 KiB", exact, "openpgp"},
		{"128 KiB and a byte", append(bytes.Clone(exact), 0), ""},
		{"128 KiB whose first 128 KiB ends on a packet", slices.Concat(exact, one), ""},
		{"128 KiB and a whole key more, in three", slices.Concat(exact, b.key, b.userID, b.signature), ""},

		{"a signature of an unsupported hash", slices.Concat(a.key, a.userID, md5sig, a.subkey, a.subkeySignature), "openpgp"},
		{"a signature of an unsupported algorithm", slices.Concat(a.key, a.userID, oddAlgorithm), "openpgp"},
		{"a signature cut short", slices.Concat(a.key, a.userID, cutSignature), ""},
		{"a key of an unsupported algorithm", slices.Concat(oddKey, a.userID, a.signature), ""},
		{"a subkey of an unsupported algorithm", slices.Concat(a.key, a.userID, a.signature, withByte(a.subkey, 5, 99)), ""},
		{"a user attribute", slices.Concat(a.key, a.userID, userAttribute, a.signature), ""},
		{"a marker packet", slices.Concat(marker, one), ""},
		{"the secret key", secret, ""},
		{"a public key and a secret one", slices.Concat(one, secret), ""},

		{"a user ID alone", a.userID, ""},
		{"a signature alone", a.signature, ""},
		{"a signature of an unsupported hash alone", md5sig, ""},
		{"a subkey alone", a.subkey, ""},
		{"a user ID, then a key", slices.Concat(a.userID, one), ""},
		{"a signature, then a key", slices.Concat(a.signature, one), ""},
		{"a subkey, then a key", slices.Concat(a.subkey, one), ""},

		{"a byte after the last packet", append(bytes.Clone(one), 0), ""},
		{"random bytes after the last packet", append(bytes.Clone(ring), randomBytes(300)...), ""},
		{"a zip after the last packet", append(bytes.Clone(ring), zipOf(t, "f.txt")...), ""},
		{"a key cut short", one[:len(one)-1], ""},
		{"a key cut in its first packet", one[:20], ""},
		{"a header of a key and random bytes", append([]byte{a.key[0], 0x7f}, randomBytes(2000)...), ""},
		{"random bytes", randomBytes(5000), ""},

		// Known limit: what the packets hold is not looked at, so a keyring can carry any bytes in a user ID.
		{"a user ID of random bytes", slices.Concat(a.key, packetOf(tagUserID, randomBytes(4000)), a.signature), "openpgp"},
	} {
		if got := named(tc.file); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if isOpenPGPKeyring(1, []byte{0x99}, []byte{0x99}) || isOpenPGPKeyring(0, nil, nil) {
		t.Error("a byte, or nothing")
	}
	if len(exact) != openPGPMax || len(exact) <= EndsSize {
		t.Fatalf("the largest keyring is %d bytes", len(exact))
	}
}
