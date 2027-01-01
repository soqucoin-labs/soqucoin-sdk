package otherchain

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

var (
	// ErrWrongSecret reports a secret that is not 32 bytes long or does not
	// hash to the contract's secret hash.
	ErrWrongSecret = errors.New("otherchain: not the 32-byte secret of the contract's secret hash")
	// ErrClaimForm reports a transaction that is not a claim of the lock in
	// the form BuildClaim or BuildClaimAhead writes.
	ErrClaimForm = errors.New("otherchain: not a claim of this lock in the form this package writes")
)

// BuildClaimAhead is BuildClaim before the secret is known: the claim signed
// and finished but for the secret, in whose place the scriptSig has one OP_0:
//
//	<signature> <public key> OP_0 OP_1 <contract>
//
// No signature covers a scriptSig, so AddSecret completes the claim without
// the key. The identifier changes then. Until then no node accepts the
// transaction.
//
// The fee is measured with the secret in place, so the finished claim pays
// what BuildClaim's pays at the same rate. The refusals are those of
// BuildClaim, the secret's apart. What is returned was checked as AddSecret
// checks it.
//
// Whoever holds the copy and learns the secret can send the claim. It pays
// payTo and nothing else, at the fee it was signed with. For copies at several
// fees, call it once for each.
func BuildClaimAhead(p Params, l Lock, k Key, payTo []byte, feePerKB int64) (*Tx, error) {
	// The bytes of the secret are not read, and the signature covers none of
	// them: 32 zero bytes hold its place while the fee is measured.
	place := append(pushData(make([]byte, secretSize)), op1)
	tx, err := buildSpend(p, l, k, l.Contract.ClaimKeyHash, place, 0, claimSequence, payTo, feePerKB)
	if err != nil {
		return nil, err
	}
	return withSecret(tx, l, make([]byte, secretSize), nil)
}

// AddSecret returns the finished claim of a copy that BuildClaimAhead made for
// l. The copy itself is not changed.
//
// A secret that is not 32 bytes or does not hash to the contract's secret hash
// is refused with ErrWrongSecret, and a lock to a time with ErrNotHeight. Any
// other fault of l is the error of the contract or of the outpoint. A fault of
// the copy is ErrClaimForm: a copy of another form or of another contract, one that spends
// another output, one that holds a secret already, one that has not exactly
// one output of 1 base unit or more and no more than l's value, and one whose
// signature is not the claim key's over the transaction and l's contract, in
// strict DER with the lower S and the hash type SIGHASH_ALL.
//
// The destination and the fee are not judged: they are in the output, and the
// signature fixes them. The signature does not cover the value of the output
// spent, so a wrong l.Value is refused only when the claim pays more.
func AddSecret(ahead *Tx, l Lock, secret []byte) (*Tx, error) {
	if len(secret) != secretSize || sha256.Sum256(secret) != l.Contract.SecretHash {
		return nil, ErrWrongSecret
	}
	if err := verifyClaim(ahead, l, nil); err != nil {
		return nil, err
	}
	return withSecret(ahead, l, nil, secret)
}

// withSecret returns a new claim of l that is tx with the item to where tx has
// the item from, checked by verifyClaim. An empty item is OP_0.
func withSecret(tx *Tx, l Lock, from, to []byte) (*Tx, error) {
	contract, err := l.Contract.Script()
	if err != nil {
		return nil, err
	}
	end := append(secretBranch(from), pushData(contract)...)
	head, found := bytes.CutSuffix(tx.Inputs[0].ScriptSig, end)
	if !found {
		return nil, fmt.Errorf("%w: the scriptSig does not end in the secret's place, OP_1 and the contract", ErrClaimForm)
	}
	in, out := tx.Inputs[0], tx.Outputs[0]
	in.ScriptSig = append(append(bytes.Clone(head), secretBranch(to)...), pushData(contract)...)
	out.Script = bytes.Clone(out.Script)
	claim := &Tx{Version: tx.Version, Inputs: []TxIn{in}, Outputs: []TxOut{out}, LockTime: tx.LockTime}
	if err := verifyClaim(claim, l, to); err != nil {
		return nil, err
	}
	return claim, nil
}

// secretBranch is what stands between the public key and the contract in a
// claim: the push of the secret, or OP_0 when there is none, and OP_1.
func secretBranch(secret []byte) []byte {
	if len(secret) == 0 {
		return []byte{op0, op1}
	}
	return append(pushData(secret), op1)
}

// verifyClaim checks that tx is a claim of l in the one form this package
// writes, with secret in its place, or with OP_0 there when secret is empty.
// The caller has checked the secret's hash. The parts are read from the
// scriptSig, put together again and compared, so no other encoding passes.
func verifyClaim(tx *Tx, l Lock, secret []byte) error {
	if l.Contract.LockUnit != Height {
		return ErrNotHeight
	}
	contract, err := l.Contract.Script()
	if err != nil {
		return err
	}
	if tx == nil || len(tx.Inputs) != 1 || len(tx.Outputs) != 1 {
		return fmt.Errorf("%w: want one input and one output", ErrClaimForm)
	}
	in, paid := tx.Inputs[0], tx.Outputs[0].Value
	want, err := txidBytes(l.OutPoint.TxID)
	if err != nil {
		return err
	}
	if got, err := txidBytes(in.Prev.TxID); err != nil || got != want || in.Prev.Index != l.OutPoint.Index {
		return fmt.Errorf("%w: the input does not spend the lock's output", ErrClaimForm)
	}
	if tx.Version != spendVersion || tx.LockTime != 0 || in.Sequence != claimSequence {
		return fmt.Errorf("%w: version %d, lock time %d and sequence %#x, want %d, 0 and %#x",
			ErrClaimForm, tx.Version, tx.LockTime, in.Sequence, spendVersion, uint32(claimSequence))
	}
	if paid < 1 || paid > l.Value {
		return fmt.Errorf("%w: the output pays %d of the %d spent", ErrClaimForm, paid, l.Value)
	}

	items, err := pushedData(in.ScriptSig)
	if err != nil || len(items) != 5 {
		return fmt.Errorf("%w: the scriptSig is not five pushes", ErrClaimForm)
	}
	sig, pub := items[0], items[1]
	if len(sig) < 2 || len(sig) > sigSlot || len(pub) != secp256k1.PubKeyBytesLenCompressed {
		return fmt.Errorf("%w: a signature item of %d bytes and a key of %d", ErrClaimForm, len(sig), len(pub))
	}
	if !bytes.Equal(in.ScriptSig, scriptSig(sig, pub, secretBranch(secret), contract)) {
		return fmt.Errorf("%w: the scriptSig is not the signature, the key, the secret's place, OP_1 and the contract", ErrClaimForm)
	}
	if hash160(pub) != l.Contract.ClaimKeyHash {
		return fmt.Errorf("%w: the key is not the contract's claim key", ErrClaimForm)
	}
	der, hashType := sig[:len(sig)-1], sig[len(sig)-1]
	if hashType != sigHashAll {
		return fmt.Errorf("%w: hash type %#02x", ErrClaimForm, hashType)
	}
	key, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrClaimForm, err)
	}
	signature, err := ecdsa.ParseDERSignature(der)
	// Serialize writes the one encoding the nodes relay, with the lower S.
	if err != nil || !bytes.Equal(signature.Serialize(), der) {
		return fmt.Errorf("%w: the signature is not strict DER with the lower S", ErrClaimForm)
	}
	digest, err := SignatureHash(tx, 0, contract)
	if err != nil {
		return err
	}
	if !signature.Verify(digest[:], key) {
		return fmt.Errorf("%w: the signature does not cover this transaction and contract", ErrClaimForm)
	}
	return nil
}
