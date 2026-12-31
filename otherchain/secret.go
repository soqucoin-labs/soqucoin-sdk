package otherchain

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	// ErrNoSecret reports a spend that carries no preimage of the secret
	// hash: a refund that does not push the secret as its selector, or a
	// spend of something else.
	ErrNoSecret = errors.New("otherchain: the spend does not carry the secret")
	// ErrSecretLength reports a spend that carries a preimage of the secret
	// hash that is not 32 bytes long. The contract of this package cannot be
	// claimed with it.
	ErrSecretLength = errors.New("otherchain: a preimage of the secret hash is not 32 bytes long")
	// ErrMalformedScript reports a scriptSig that ends inside a push.
	ErrMalformedScript = errors.New("otherchain: the scriptSig ends inside a push")
	// ErrNoBranch reports a scriptSig that names neither key of the contract
	// at the place where its script reads one. No spend of the contract that
	// a node holds is such a scriptSig.
	ErrNoBranch = errors.New("otherchain: the scriptSig names neither key of the contract where the script reads one")
)

// NewSecret returns a fresh 32-byte secret from the system's random source,
// for Initiate. Store it before calling Initiate.
func NewSecret() [32]byte {
	var secret [32]byte
	_, _ = rand.Read(secret[:]) // never fails since Go 1.24; go.mod requires 1.26
	return secret
}

// SecretFromScriptSig returns the secret a claim revealed in its scriptSig,
// the form a pay-to-script-hash spend takes. scriptSig is that of the input
// which spends the contract.
//
// The secret is the pushed item of exactly 32 bytes whose SHA-256 is
// secretHash, wherever it stands among the pushes and however it was pushed.
// A scriptSig that is cut short yields the secret if the secret came before
// the cut, and ErrMalformedScript otherwise.
func SecretFromScriptSig(scriptSig []byte, secretHash [32]byte) ([32]byte, error) {
	pushes, parseErr := pushedData(scriptSig)
	secret, err := secretAmong(pushes, secretHash)
	if err != nil && parseErr != nil {
		return secret, parseErr
	}
	return secret, err
}

// SecretFromWitness returns the secret a claim revealed in its witness, the
// form a pay-to-witness-script-hash spend takes. witness is the stack of the
// input which spends the contract. The rule is that of SecretFromScriptSig.
func SecretFromWitness(witness [][]byte, secretHash [32]byte) ([32]byte, error) {
	return secretAmong(witness, secretHash)
}

// secretAmong holds the rule for both forms: the first item that is 32 bytes
// long and hashes to secretHash is the secret. An item that hashes to it at
// another length is reported as ErrSecretLength when no item qualifies.
func secretAmong(items [][]byte, secretHash [32]byte) ([32]byte, error) {
	var secret [32]byte
	err := ErrNoSecret
	for _, item := range items {
		if sha256.Sum256(item) != secretHash {
			continue
		}
		if len(item) == secretSize {
			copy(secret[:], item)
			return secret, nil
		}
		err = ErrSecretLength
	}
	return secret, err
}

// pushedData returns the item every push in a script puts on the stack, in
// order: the data of a data push, the empty item of OP_0, and the one-byte
// number of OP_1NEGATE and of OP_1 to OP_16, as a witness would carry them.
// Other opcodes are passed over. When the script ends inside a push it
// returns the pushes before that point and ErrMalformedScript.
func pushedData(script []byte) ([][]byte, error) {
	var pushes [][]byte
	for i := 0; i < len(script); {
		at := i
		op := script[i]
		i++

		var size uint64
		switch {
		case op == op0:
			pushes = append(pushes, []byte{})
			continue
		case op == op1Negate:
			pushes = append(pushes, []byte{0x81})
			continue
		case op >= op1 && op <= op16:
			pushes = append(pushes, []byte{op - op1 + 1})
			continue
		case op >= 1 && op < opPushData1:
			size = uint64(op)
		case op >= opPushData1 && op <= opPushData4:
			width := 1 << (op - opPushData1) // 1, 2 or 4 bytes of length
			if len(script)-i < width {
				return pushes, fmt.Errorf("%w: the length of the push at byte %d", ErrMalformedScript, at)
			}
			var length [4]byte
			copy(length[:], script[i:i+width])
			size = uint64(binary.LittleEndian.Uint32(length[:]))
			i += width
		default:
			continue
		}

		if uint64(len(script)-i) < size {
			return pushes, fmt.Errorf("%w: the data of the push at byte %d", ErrMalformedScript, at)
		}
		pushes = append(pushes, script[i:i+int(size)])
		i += int(size)
	}
	return pushes, nil
}

// RefundFromScriptSig reports which branch of the contract c a spend with
// this scriptSig took: true for the refund, false for the claim. The branch
// is read from the key, at the place where the script reads one: the
// scriptSig ends in the selector and the contract, the key of a refund is the
// push under the selector, and the key of a claim the push under the secret,
// which stands there in a claim and nowhere else decides. A key is a push of
// 33 or 65 bytes whose HASH160 is c.RefundKeyHash for a refund and
// c.ClaimKeyHash for a claim, so a secret, which is 32 bytes, is never read
// as one. Neither the number of pushes nor the selector is read, and a secret
// elsewhere says nothing: no signature covers a scriptSig, and a block takes
// a refund with the secret pushed under its signature. A scriptSig that
// names neither key gives ErrNoBranch, and one that ends inside a push
// ErrMalformedScript.
func RefundFromScriptSig(scriptSig []byte, c Contract) (bool, error) {
	items, err := pushedData(scriptSig)
	if err != nil {
		return false, err
	}
	names := func(at int, hash [20]byte) bool {
		return at >= 0 && (len(items[at]) == 33 || len(items[at]) == 65) && hash160(items[at]) == hash
	}
	under := len(items) - 3 // the push under the selector
	switch {
	case names(under, c.RefundKeyHash):
		return true, nil
	case names(under-1, c.ClaimKeyHash) && len(items[under]) == secretSize && sha256.Sum256(items[under]) == c.SecretHash:
		return false, nil
	}
	return false, ErrNoBranch
}

// claimBranch reports whether a spend of contract with this scriptSig takes
// the contract's claim branch. The item pushed just before the contract is
// the one the script reads first, as OP_IF reads it: true when a byte of it
// is not zero, 0x80 in the last place apart. A node holds a spend of the
// claim branch only with the secret and a signature of the claim key over
// its outputs, and a spend of the other branch only with a signature of the
// refund key. A push of the secret does not tell the two apart: a secret
// that reads as false, 32 zero bytes or 31 and 0x80, can stand as the
// selector of a refund.
func claimBranch(scriptSig, contract []byte) (bool, error) {
	items, err := pushedData(scriptSig)
	if err != nil {
		return false, err
	}
	if len(items) < 2 || !bytes.Equal(items[len(items)-1], contract) {
		return false, errors.New("otherchain: the spend's scriptSig does not end in a selector and the contract")
	}
	selector := items[len(items)-2]
	for i, b := range selector {
		if b != 0 {
			return i != len(selector)-1 || b != 0x80, nil
		}
	}
	return false, nil
}
