package otherchain

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
)

// The sequences of the two spends. The claim's is one below final: it
// does not signal replacement (BIP 125), and with a lock time of zero the
// claim is final at any height. The refund's is two below final: its lock
// time binds, so CHECKLOCKTIMEVERIFY passes, and it signals replacement.
const (
	claimSequence  = 0xfffffffe
	refundSequence = 0xfffffffd
	spendVersion   = 2
)

// sigSlot is the length a signature is given when a spend's size is
// measured for its fee: the longest DER signature, 72 bytes, and the hash
// type byte. A low-S signature is at most 71 bytes before the hash type.
const sigSlot = 73

// leg holds what differs by chain on the spending side.
type leg struct {
	// depth is the confirmations the audit requires.
	depth int64
	// floor is the least a spend may pay out: the relay's dust or
	// low-output limit for a key-hash output, rounded up.
	floor int64
	// minRate and maxRate bound the node's fee estimate, in base units per
	// 1,000 bytes: one below minRate pays minRate, one above maxRate is
	// refused (feeRate).
	minRate, maxRate int64
}

var legs = map[Chain]leg{
	Bitcoin:  {depth: 6, floor: 546, minRate: 1, maxRate: 1_000_000},
	Litecoin: {depth: 12, floor: 5_460, minRate: 1, maxRate: 1_000_000},
	Dogecoin: {depth: 60, floor: 1_000_000, minRate: 1_000_000, maxRate: 100_000_000},
}

// MinDepth returns the confirmations Audit requires of a funding output on
// the chain: 6 on Bitcoin, 12 on Litecoin and 60 on Dogecoin. For a chain the
// package does not know no depth is enough.
func MinDepth(chain Chain) int64 {
	if l, ok := legs[chain]; ok {
		return l.depth
	}
	return math.MaxInt64
}

// Lock is a funded contract: its fields, the output that pays to it, and
// that output's value in the chain's base unit. Audit returns one read from
// a node; a spend is built from it.
type Lock struct {
	Contract Contract
	OutPoint OutPoint
	Value    int64
	// Tip is the node's tip when Audit read the output, or when Initiate or
	// Participate funded it. A spend does not read it. For the pair check of
	// a swap that starts on this chain, pass it as lockpair.Lock.Tip with
	// the time Audit returned.
	Tip int64
}

// BuildClaim returns the claim of l, signed by k: version 2, lock time 0, the
// input's sequence 0xfffffffe, and the scriptSig
//
//	<signature> <public key> <secret> OP_1 <contract>
//
// with one output to payTo of l's value less the fee. The fee is feePerKB for
// each 1,000 bytes of the spend, measured with a 73-byte signature, and
// rounded up. It refuses a secret whose SHA-256 is not the contract's hash, a
// key whose HASH160 is not the contract's claim key hash, and a fee that
// leaves less than the chain's floor (546 base units on Bitcoin, 5,460 on
// Litecoin, 1,000,000 on Dogecoin).
//
// A claim is valid from the funding's confirmation until the output is
// spent, also after the lock height, when the funder may refund first.
//
// On Dogecoin a claim pays at least 1,000,000 base units per 1,000 bytes.
// Dogecoin Core 1.14.9 relays a spend from 100,000, but its block template
// takes a spend by fee only from 1,000,000; below that a spend enters a
// block only through the priority area, which a block producer may run
// without. A claim does not signal replacement (BIP 125). Dogecoin Core
// 1.14.9 replaces only a spend that signals, and Litecoin Core 0.21.5.8
// replaces no spend, so on those two chains a claim that waits is not
// raised by sending it again at a higher rate, only by a spend of its
// output; Raise sends one. Bitcoin Core 32.1 replaces it all the same, so
// Raise signs it again there.
func BuildClaim(p Params, l Lock, secret [32]byte, k Key, payTo []byte, feePerKB int64) (*Tx, error) {
	if sha256.Sum256(secret[:]) != l.Contract.SecretHash {
		return nil, errors.New("otherchain: the secret does not hash to the contract's secret hash")
	}
	branch := append(pushData(secret[:]), op1)
	return buildSpend(p, l, k, l.Contract.ClaimKeyHash, branch, 0, claimSequence, payTo, feePerKB)
}

// BuildRefund returns the refund of l, signed by k: version 2, the contract's
// lock height as the lock time, the input's sequence 0xfffffffd, and the
// scriptSig
//
//	<signature> <public key> OP_0 <contract>
//
// with one output to payTo, the fee as BuildClaim's. It refuses a key whose
// HASH160 is not the contract's refund key hash. A node accepts the refund
// once its tip has reached the lock height; build it when it is to be sent,
// from the outpoint Audit read, since a funding transaction can change its
// identifier before it confirms.
func BuildRefund(p Params, l Lock, k Key, payTo []byte, feePerKB int64) (*Tx, error) {
	return buildSpend(p, l, k, l.Contract.RefundKeyHash, []byte{op0}, l.Contract.LockTime, refundSequence, payTo, feePerKB)
}

// buildSpend holds every check and step the two spends share. branch is the
// scriptSig between the public key and the contract.
func buildSpend(p Params, l Lock, k Key, keyHash [20]byte, branch []byte, lockTime, sequence uint32, payTo []byte, feePerKB int64) (*Tx, error) {
	rule, ok := legs[p.chain]
	if !ok {
		return nil, errors.New("otherchain: the parameters did not come from ParamsFor")
	}
	if l.Contract.LockUnit != Height {
		return nil, ErrNotHeight
	}
	contract, err := l.Contract.Script()
	if err != nil {
		return nil, err
	}
	if k.priv == nil {
		return nil, errors.New("otherchain: the key did not come from NewKey")
	}
	if k.KeyHash() != keyHash {
		return nil, errors.New("otherchain: the key is not the one this branch of the contract names")
	}
	if len(payTo) == 0 {
		return nil, errors.New("otherchain: the spend pays to no script")
	}
	if p.witnessHRP == "" && isWitnessProgram(payTo) {
		return nil, fmt.Errorf("otherchain: %s has no witness outputs, so anyone could spend this one", p.chain)
	}
	if unenforcedWitness(payTo) {
		return nil, fmt.Errorf("otherchain: no node of %s enforces a witness program of this version and length, so anyone could spend it", p.chain)
	}
	if isWitnessProgram(payTo) && payTo[0] == op0 && len(payTo) != 22 && len(payTo) != 34 {
		return nil, errors.New("otherchain: a version 0 witness program is 20 or 32 bytes; no spend of this one is valid")
	}
	if feePerKB <= 0 {
		return nil, fmt.Errorf("otherchain: fee rate %d per 1,000 bytes is not positive", feePerKB)
	}

	pub := k.PublicKey()
	tx := &Tx{
		Version:  spendVersion,
		Inputs:   []TxIn{{Prev: l.OutPoint, Sequence: sequence}},
		Outputs:  []TxOut{{Script: payTo}},
		LockTime: lockTime,
	}
	tx.Inputs[0].ScriptSig = scriptSig(make([]byte, sigSlot), pub, branch, contract)
	raw, err := tx.Bytes()
	if err != nil {
		return nil, err
	}
	size := int64(len(raw))
	if feePerKB > (math.MaxInt64-999)/size {
		return nil, fmt.Errorf("otherchain: fee rate %d per 1,000 bytes is too high", feePerKB)
	}
	fee := (size*feePerKB + 999) / 1000
	if l.Value < fee || l.Value-fee < rule.floor {
		return nil, fmt.Errorf("otherchain: a value of %d less a fee of %d is below the floor of %d", l.Value, fee, rule.floor)
	}
	tx.Outputs[0].Value = l.Value - fee

	digest, err := SignatureHash(tx, 0, contract)
	if err != nil {
		return nil, err
	}
	tx.Inputs[0].ScriptSig = scriptSig(k.Sign(digest), pub, branch, contract)
	return tx, nil
}

// isWitnessProgram reports the output form of BIP 141: a version opcode,
// OP_0 or OP_1 to OP_16, then one push of 2 to 40 bytes and nothing else.
func isWitnessProgram(script []byte) bool {
	if len(script) < 4 || len(script) > 42 {
		return false
	}
	if script[0] != op0 && (script[0] < op1 || script[0] > op16) {
		return false
	}
	return int(script[1]) == len(script)-2
}

// unenforcedWitness reports a witness program of version 2 to 16, or of
// version 1 and other than 32 bytes. No release of the three chains enforces
// one, so any miner can spend it. A version is taken once its chain enforces
// it, by a change here and a regtest case on a release that does.
func unenforcedWitness(script []byte) bool {
	return isWitnessProgram(script) && (script[0] > op1 || (script[0] == op1 && len(script) != 34))
}

func scriptSig(sig, pub, branch, contract []byte) []byte {
	var s bytes.Buffer
	s.Write(pushData(sig))
	s.Write(pushData(pub))
	s.Write(branch)
	s.Write(pushData(contract))
	return s.Bytes()
}

// pushData is the minimal push of 2 to 255 bytes: the length byte below 76
// bytes, OP_PUSHDATA1 above. The pushes of a spend are a signature, a public
// key, a secret and a contract, which are all in that range.
func pushData(b []byte) []byte {
	if len(b) < opPushData1 {
		return append([]byte{byte(len(b))}, b...)
	}
	return append([]byte{opPushData1, byte(len(b))}, b...)
}
