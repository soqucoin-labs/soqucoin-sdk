package otherchain

import (
	"errors"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Key is a secp256k1 private key of the other chain: the claim key or the
// refund key of a contract. The caller makes it and keeps it; the package
// holds it only for the length of a call and writes it nowhere. The curve
// code is github.com/decred/dcrd/dcrec/secp256k1/v4, under the ISC licence,
// whose notice is in that module.
type Key struct {
	priv *secp256k1.PrivateKey
}

// NewKey returns the key whose 32-byte big-endian scalar is b. It refuses
// any other length, zero, and a value at or above the order of the curve,
// which would name the same key as a smaller one.
func NewKey(b []byte) (Key, error) {
	if len(b) != 32 {
		return Key{}, errors.New("otherchain: a key is 32 bytes")
	}
	var s secp256k1.ModNScalar
	defer s.Zero() // NewPrivateKey copies it; this stack copy is the package's
	if overflow := s.SetByteSlice(b); overflow || s.IsZero() {
		return Key{}, errors.New("otherchain: a key is between 1 and the order of the curve, less one")
	}
	return Key{priv: secp256k1.NewPrivateKey(&s)}, nil
}

// PublicKey returns the 33-byte compressed public key, or nil for a Key that
// did not come from NewKey.
func (k Key) PublicKey() []byte {
	if k.priv == nil {
		return nil
	}
	return k.priv.PubKey().SerializeCompressed()
}

// KeyHash returns the HASH160 of the compressed public key, the form a
// contract names the key in.
func (k Key) KeyHash() [20]byte {
	return hash160(k.PublicKey())
}

// Sign returns a signature of digest as a pay-to-script-hash spend carries
// it: DER, then the hash type SIGHASH_ALL in one byte. The signature is
// deterministic (RFC 6979) and its S is in the lower half of the order, the
// only form the nodes relay (SCRIPT_VERIFY_LOW_S). A Key that did not come
// from NewKey signs nothing and returns nil.
func (k Key) Sign(digest [32]byte) []byte {
	if k.priv == nil {
		return nil
	}
	return append(ecdsa.Sign(k.priv, digest[:]).Serialize(), sigHashAll)
}
