package otherchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

// testPush is a direct push of up to 75 bytes, written here by hand so the
// fixtures do not depend on the package's own script code.
func testPush(data []byte) []byte {
	return append([]byte{byte(len(data))}, data...)
}

// testClaimScriptSig is the scriptSig of a claim: a signature, a public key,
// the secret, the branch selector and the contract. The signature and the key
// are filler of the right lengths; nothing here verifies them.
func testClaimScriptSig(secretPush, selector, contract []byte) []byte {
	sig := bytes.Repeat([]byte{0x30}, 72)
	key := bytes.Repeat([]byte{0x02}, 33)
	var s []byte
	s = append(s, testPush(sig)...)
	s = append(s, testPush(key)...)
	s = append(s, secretPush...)
	s = append(s, selector...)
	s = append(s, 0x4c, byte(len(contract))) // OP_PUSHDATA1
	return append(s, contract...)
}

func testVectorScript(t *testing.T) []byte {
	t.Helper()
	return mustHex(t, loadVectors(t).Contract.Script)
}

// The initiator picks a secret longer than 32 bytes and publishes its hash.
// A contract without the size check opens for it; the contract of this
// package does not. Handing such a value to the caller as the secret would
// send it to claim with something its own contract refuses, so an item that
// hashes to the secret hash and is not 32 bytes long is refused by name.
func TestSecretRefusesAPreimageOfAnotherLength(t *testing.T) {
	contract := testVectorScript(t)
	for _, n := range []int{31, 33, 64} {
		long := bytes.Repeat([]byte{0xab}, n)
		hash := sha256.Sum256(long)

		scriptSig := testClaimScriptSig(testPush(long), []byte{0x51}, contract)
		if got, err := SecretFromScriptSig(scriptSig, hash); !errors.Is(err, ErrSecretLength) {
			t.Errorf("scriptSig, %d bytes: got %x, %v; want ErrSecretLength", n, got, err)
		}

		witness := [][]byte{bytes.Repeat([]byte{0x30}, 72), bytes.Repeat([]byte{0x02}, 33), long, {0x01}, contract}
		if got, err := SecretFromWitness(witness, hash); !errors.Is(err, ErrSecretLength) {
			t.Errorf("witness, %d bytes: got %x, %v; want ErrSecretLength", n, got, err)
		}
	}
}

// A spend that does not carry the secret yields no secret: a refund, a claim
// of a contract with another hash, an empty input.
func TestSecretRefusesASpendWithoutIt(t *testing.T) {
	v := loadVectors(t)
	contract := mustHex(t, v.Contract.Script)
	var hash [32]byte
	copy(hash[:], mustHex(t, v.Contract.SecretHash))

	other := bytes.Repeat([]byte{0x11}, 32)
	sig := bytes.Repeat([]byte{0x30}, 72)
	key := bytes.Repeat([]byte{0x02}, 33)

	refund := append(append(testPush(sig), testPush(key)...), 0x00, 0x4c, byte(len(contract)))
	refund = append(refund, contract...)

	scriptSigs := map[string][]byte{
		"a refund":                    refund,
		"a claim with another secret": testClaimScriptSig(testPush(other), []byte{0x51}, contract),
		"an empty scriptSig":          nil,
	}
	for name, scriptSig := range scriptSigs {
		if got, err := SecretFromScriptSig(scriptSig, hash); !errors.Is(err, ErrNoSecret) {
			t.Errorf("%s: got %x, %v; want ErrNoSecret", name, got, err)
		}
	}

	witnesses := map[string][][]byte{
		"a refund":                    {sig, key, {}, contract},
		"a claim with another secret": {sig, key, other, {0x01}, contract},
		"an empty witness":            nil,
	}
	for name, witness := range witnesses {
		if got, err := SecretFromWitness(witness, hash); !errors.Is(err, ErrNoSecret) {
			t.Errorf("%s: got %x, %v; want ErrNoSecret", name, got, err)
		}
	}
}

// The scriptSig of the claim the reference tool printed, and the secret it
// printed for it.
func TestSecretFromTheReferenceClaim(t *testing.T) {
	v := loadVectors(t)
	secret := mustHex(t, v.Contract.Secret)
	var hash [32]byte
	copy(hash[:], mustHex(t, v.Contract.SecretHash))
	if sum := sha256.Sum256(secret); sum != hash {
		t.Fatalf("the vector's secret hashes to %x", sum)
	}

	got, err := SecretFromScriptSig(mustHex(t, v.ReferenceFirstForm.ClaimScriptSig), hash)
	if err != nil {
		t.Fatalf("SecretFromScriptSig: %v", err)
	}
	if !bytes.Equal(got[:], secret) {
		t.Fatalf("secret %x, want %x", got, secret)
	}
}

// On a chain without SegWit anyone can re-encode a claim's scriptSig before
// it confirms: another true value for the selector, a longer push opcode for
// the secret, an extra item in front. The secret is still found, because it
// is recognised by its hash and its length alone.
func TestSecretSurvivesReencoding(t *testing.T) {
	v := loadVectors(t)
	contract := mustHex(t, v.Contract.Script)
	secret := mustHex(t, v.Contract.Secret)
	var hash [32]byte
	copy(hash[:], mustHex(t, v.Contract.SecretHash))

	pushdata2 := append([]byte{0x4d, 0, 0}, secret...)
	binary.LittleEndian.PutUint16(pushdata2[1:], uint16(len(secret)))
	pushdata4 := append([]byte{0x4e, 0, 0, 0, 0}, secret...)
	binary.LittleEndian.PutUint32(pushdata4[1:], uint32(len(secret)))

	honest := testClaimScriptSig(testPush(secret), []byte{0x51}, contract)
	cases := map[string][]byte{
		"the honest form":            honest,
		"selector OP_2":              testClaimScriptSig(testPush(secret), []byte{0x52}, contract),
		"selector pushed as 2 bytes": testClaimScriptSig(testPush(secret), []byte{0x02, 0x01, 0x01}, contract),
		"secret under OP_PUSHDATA1":  testClaimScriptSig(append([]byte{0x4c, 32}, secret...), []byte{0x51}, contract),
		"secret under OP_PUSHDATA2":  testClaimScriptSig(pushdata2, []byte{0x51}, contract),
		"secret under OP_PUSHDATA4":  testClaimScriptSig(pushdata4, []byte{0x51}, contract),
		"an extra item in front":     append(testPush(bytes.Repeat([]byte{0x77}, 32)), honest...),
		"an opcode in front":         append([]byte{0x4f, 0x61}, honest...),
		"cut short after the secret": honest[:1+72+1+33+1+32+2],
		// A one-byte push whose data byte reads as a push opcode if the
		// push is passed over: OP_PUSHDATA4, OP_PUSHDATA2, a 32-byte push.
		"a one-byte push of 0x4e in front": append([]byte{0x01, 0x4e}, honest...),
		"a one-byte push of 0x4d in front": append([]byte{0x01, 0x4d}, honest...),
		"a one-byte push of 0x20 in front": append([]byte{0x01, 0x20}, honest...),
	}
	for name, scriptSig := range cases {
		got, err := SecretFromScriptSig(scriptSig, hash)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(got[:], secret) {
			t.Errorf("%s: secret %x, want %x", name, got, secret)
		}
	}

	sig := bytes.Repeat([]byte{0x30}, 72)
	key := bytes.Repeat([]byte{0x02}, 33)
	for name, witness := range map[string][][]byte{
		"the honest form":        {sig, key, secret, {0x01}, contract},
		"an extra item in front": {bytes.Repeat([]byte{0x77}, 32), sig, key, secret, {0x01}, contract},
	} {
		got, err := SecretFromWitness(witness, hash)
		if err != nil {
			t.Errorf("witness, %s: %v", name, err)
			continue
		}
		if !bytes.Equal(got[:], secret) {
			t.Errorf("witness, %s: secret %x, want %x", name, got, secret)
		}
	}
}

// A scriptSig that ends inside a push before the secret was seen is reported
// as malformed, and never as a spend without the secret: the two mean
// different things to the caller.
func TestSecretFromScriptSigReportsATruncatedScript(t *testing.T) {
	v := loadVectors(t)
	contract := mustHex(t, v.Contract.Script)
	secret := mustHex(t, v.Contract.Secret)
	var hash [32]byte
	copy(hash[:], mustHex(t, v.Contract.SecretHash))
	honest := testClaimScriptSig(testPush(secret), []byte{0x51}, contract)

	cases := map[string][]byte{
		"inside the signature":            honest[:40],
		"inside the secret":               honest[:1+72+1+33+1+31],
		"a push length with no data":      {0x20},
		"OP_PUSHDATA1 with no length":     {0x4c},
		"OP_PUSHDATA2 with half a length": {0x4d, 0x20},
		"OP_PUSHDATA4 past the end":       {0x4e, 0xff, 0xff, 0xff, 0xff, 0x01},
	}
	for name, scriptSig := range cases {
		got, err := SecretFromScriptSig(scriptSig, hash)
		if !errors.Is(err, ErrMalformedScript) {
			t.Errorf("%s: got %x, %v; want ErrMalformedScript", name, got, err)
		}
	}
}

// The opcodes that push a small number put an item on the stack as a data
// push does. A preimage pushed that way is read as the same item a witness
// would carry, so both forms report the same error for it.
func TestSecretReadsSmallNumberPushesAsItems(t *testing.T) {
	ops := map[byte][]byte{0x00: {}, 0x4f: {0x81}}
	for n := byte(1); n <= 16; n++ {
		ops[0x50+n] = []byte{n}
	}
	for op, item := range ops {
		hash := sha256.Sum256(item)
		if _, err := SecretFromScriptSig([]byte{op}, hash); !errors.Is(err, ErrSecretLength) {
			t.Errorf("opcode %#x in a scriptSig: got %v, want ErrSecretLength", op, err)
		}
		if _, err := SecretFromWitness([][]byte{item}, hash); !errors.Is(err, ErrSecretLength) {
			t.Errorf("item %x in a witness: got %v, want ErrSecretLength", item, err)
		}
	}
}

// A scriptSig that ends inside a push after the secret still yields the
// secret: it proves itself by its hash, whatever follows it.
func TestSecretFromScriptSigReadsTheSecretBeforeACut(t *testing.T) {
	v := loadVectors(t)
	contract := mustHex(t, v.Contract.Script)
	secret := mustHex(t, v.Contract.Secret)
	var hash [32]byte
	copy(hash[:], mustHex(t, v.Contract.SecretHash))
	honest := testClaimScriptSig(testPush(secret), []byte{0x51}, contract)

	got, err := SecretFromScriptSig(honest[:len(honest)-10], hash)
	if err != nil || !bytes.Equal(got[:], secret) {
		t.Fatalf("got %x, %v; want the secret and no error", got, err)
	}
}
