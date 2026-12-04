package otherchain

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// curveOrder is N, the order of secp256k1.
const curveOrder = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"

// rfc6979Vectors are two RFC 6979 cases of the curve module's own table
// (dcrec/secp256k1/v4 v4.4.1, ecdsa/signature_test.go lines 301-308 and
// 341-348, checked there against Sage): the key, the digest, and the R and S
// of the signature.
var rfc6979Vectors = []struct{ key, hash, r, s string }{
	{
		"0000000000000000000000000000000000000000000000000000000000000001",
		"c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7",
		"c6c4137b0e5fbfc88ae3f293d7e80c8566c43ae20340075d44f75b009c943d09",
		"00ba213513572e35943d5acdd17215561b03f11663192a7252196cc8b2a99560",
	},
	{
		"0000000000000000000000000000000000000000000000000000000000000002",
		"dc063eba3c8d52a159e725c1a161506f6cb6b53478ad5ef3f08d534efa871d9f",
		"122663fd29e41a132d3c8329cf05d61ebcca9351074cc277dcd868faba58d87d",
		"353a44f2d949c04981e4e4d9c1f93a9e0644e63a5eaa188288c5ad68fd288d40",
	},
}

func TestSignIsDeterministicDERWithTheHashType(t *testing.T) {
	for _, v := range rfc6979Vectors {
		k, err := NewKey(mustHex(t, v.key))
		if err != nil {
			t.Fatal(err)
		}
		var digest [32]byte
		copy(digest[:], mustHex(t, v.hash))
		sig := k.Sign(digest)
		if sig[len(sig)-1] != sigHashAll {
			t.Fatalf("the last byte is %#x, want SIGHASH_ALL", sig[len(sig)-1])
		}
		// Strict DER as BIP 66 reads it: minimal integers, no padding.
		r := strings.TrimLeft(v.r, "0")
		s := strings.TrimLeft(v.s, "0")
		der := func(x string) string {
			b := mustHex(t, x)
			if b[0]&0x80 != 0 {
				b = append([]byte{0}, b...)
			}
			return hex.EncodeToString(append([]byte{0x02, byte(len(b))}, b...))
		}
		body := der(r) + der(s)
		want := "30" + hex.EncodeToString([]byte{byte(len(body) / 2)}) + body + "01"
		if got := hex.EncodeToString(sig); got != want {
			t.Fatalf("key %s: got %s, want %s", v.key[60:], got, want)
		}
	}
}

func TestSignGivesLowSThatVerifies(t *testing.T) {
	k, err := NewKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := secp256k1.ParsePubKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		digest := doubleSHA256([]byte{byte(i)})
		raw := k.Sign(digest)
		sig, err := ecdsa.ParseDERSignature(raw[:len(raw)-1])
		if err != nil {
			t.Fatal(err)
		}
		if s := sig.S(); s.IsOverHalfOrder() {
			t.Fatalf("digest %d: S is in the upper half", i)
		}
		if !sig.Verify(digest[:], pub) {
			t.Fatalf("digest %d: the signature does not verify", i)
		}
	}
}

func TestPublicKeyIsCompressedAndKeyHashIsItsHash160(t *testing.T) {
	k, err := NewKey(mustHex(t, rfc6979Vectors[0].key))
	if err != nil {
		t.Fatal(err)
	}
	// The generator point G, compressed.
	const g = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	if got := hex.EncodeToString(k.PublicKey()); got != g {
		t.Fatalf("public key of 1: %s", got)
	}
	// HASH160 of G compressed, the key hash of the well-known address of
	// private key 1.
	if got := k.KeyHash(); hex.EncodeToString(got[:]) != "751e76e8199196d454941c45d1b3a323f1433bd6" {
		t.Fatalf("key hash of 1: %x", got)
	}
}

func TestNewKeyRefusesWhatIsNotAKey(t *testing.T) {
	n := mustHex(t, curveOrder)
	nMinus1 := append([]byte{}, n...)
	nMinus1[31]--
	for name, b := range map[string][]byte{
		"31 bytes":  append(make([]byte, 30), 1),
		"33 bytes":  append(make([]byte, 32), 1),
		"nil":       nil,
		"zero":      make([]byte, 32),
		"the order": n,
		"above it":  bytes.Repeat([]byte{0xff}, 32),
	} {
		if _, err := NewKey(b); err == nil {
			t.Errorf("%s: a key", name)
		}
	}
	if _, err := NewKey(nMinus1); err != nil {
		t.Errorf("the order less one: %v", err)
	}
}

func TestAZeroKeySignsNothing(t *testing.T) {
	var k Key
	if k.PublicKey() != nil || k.Sign([32]byte{}) != nil {
		t.Fatal("a Key that did not come from NewKey gave a public key or a signature")
	}
}
