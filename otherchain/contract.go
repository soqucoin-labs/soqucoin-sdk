// Package otherchain builds the other chain's leg of a cross-chain swap: a
// hashed time-lock contract in Bitcoin script, for Bitcoin, Litecoin and
// Dogecoin.
//
// The contract pays the claimant for the 32-byte secret behind a SHA-256 hash
// and a signature, and pays the funder back for a signature once an absolute
// lock time has passed. Its script is byte-identical to the one the atomic
// swap tools of the Decred project build for the same inputs
// (decred/atomicswap, cmd/btcatomicswap, read at commit fdc473d). Those tools
// are under the ISC licence, whose notice is in LICENSE.decred-atomicswap in
// this directory.
//
// The package gives the contract script, the output script that pays to it,
// the address of that output on each network, and the secret read from a
// spend that claimed it. It builds and signs the two spends, the claim and
// the refund, as legacy transactions with SIGHASH_ALL, and it drives the six
// operations of the swap tools against a node's RPC: Initiate, Participate,
// Audit, Redeem, Refund and ExtractSecret, and Raise, which raises a waiting
// claim, and RedeemPublicSecret, which claims with a secret that is already
// public. Each asks the node first which
// chain it is on, and refuses a node of another chain or network than its
// Params and one that is not synchronised. Funding is from the wallet of the
// caller's own node. The keys are the caller's; the package keeps none.
//
// Only the pay-to-script-hash form is spent in this release, on all three
// chains. The witness form is not built. A waiting claim is raised with
// Raise. On Bitcoin and Dogecoin a waiting refund is raised by a second
// Refund at a higher rate, which a refund's sequence allows; Litecoin Core
// 0.21.5.8 replaces no spend, so there a waiting refund is not raised.
//
// An address string does not name its chain: Bitcoin testnet and regtest,
// Dogecoin testnet and regtest, and the two Litecoin test networks share
// script-hash version bytes, so one contract has the same P2SH address on
// several of them. A caller keeps the chain and network with the address.
package otherchain

import "fmt"

// Script opcodes the package writes or reads.
const (
	op0                   = 0x00
	opPushData1           = 0x4c
	opPushData2           = 0x4d
	opPushData4           = 0x4e
	op1Negate             = 0x4f
	op1                   = 0x51
	op16                  = 0x60
	opIf                  = 0x63
	opElse                = 0x67
	opEndIf               = 0x68
	opDrop                = 0x75
	opDup                 = 0x76
	opSize                = 0x82
	opEqual               = 0x87
	opEqualVerify         = 0x88
	opSHA256              = 0xa8
	opHash160             = 0xa9
	opCheckSig            = 0xac
	opCheckSigVerify      = 0xad
	opCheckMultiSig       = 0xae
	opCheckMultiSigVerify = 0xaf
	opCheckLockTimeVerify = 0xb1
)

// secretSize is the length of the secret, which the contract checks before it
// hashes. A contract on each chain of a swap holds the secret to the same
// length, so a secret that opens one opens the other.
const secretSize = 32

// lockTimeThreshold divides the two meanings of a lock time. Bitcoin,
// Litecoin and Dogecoin read a value below it as a block height and a value
// at or above it as a UNIX time (LOCKTIME_THRESHOLD in each node's
// src/script/script.h: Bitcoin Core v32.1 line 48, Litecoin Core v0.21.5.8
// line 52, Dogecoin Core v1.14.9 line 35).
const lockTimeThreshold = 500_000_000

// LockUnit says how a contract's lock time is read. The number in the script
// does not carry its unit, so the caller states it. The zero value is not a
// unit.
type LockUnit int

const (
	// Height is a block height, from 1 to 499,999,999.
	Height LockUnit = iota + 1
	// UnixTime is a time in seconds since 1970, 500,000,000 or later.
	UnixTime
)

// Contract holds the fields of one lock.
type Contract struct {
	// SecretHash is the SHA-256 of the 32-byte secret.
	SecretHash [32]byte
	// ClaimKeyHash is the HASH160 of the public key that claims with the
	// secret.
	ClaimKeyHash [20]byte
	// RefundKeyHash is the HASH160 of the funder's public key, which takes
	// the output back after the lock time.
	RefundKeyHash [20]byte
	// LockTime is the height or the time from which the refund is valid.
	LockTime uint32
	// LockUnit states which of the two LockTime is.
	LockUnit LockUnit
}

// Script returns the contract script:
//
//	OP_IF
//	  OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <SecretHash> OP_EQUALVERIFY
//	  OP_DUP OP_HASH160 <ClaimKeyHash>
//	OP_ELSE
//	  <LockTime> OP_CHECKLOCKTIMEVERIFY OP_DROP
//	  OP_DUP OP_HASH160 <RefundKeyHash>
//	OP_ENDIF
//	OP_EQUALVERIFY OP_CHECKSIG
//
// It refuses a lock time of zero, a Height at or above 500,000,000, a
// UnixTime below it, and a contract whose LockUnit is neither.
func (c Contract) Script() ([]byte, error) {
	switch c.LockUnit {
	case Height:
		if c.LockTime == 0 || c.LockTime >= lockTimeThreshold {
			return nil, fmt.Errorf("otherchain: lock height %d is outside 1 to %d", c.LockTime, lockTimeThreshold-1)
		}
	case UnixTime:
		if c.LockTime < lockTimeThreshold {
			return nil, fmt.Errorf("otherchain: lock time %d is below %d, where a chain reads it as a block height", c.LockTime, lockTimeThreshold)
		}
	default:
		return nil, fmt.Errorf("otherchain: lock unit %d is neither Height nor UnixTime", c.LockUnit)
	}

	s := make([]byte, 0, 98)
	s = append(s, opIf, opSize, 1, secretSize, opEqualVerify, opSHA256, 32)
	s = append(s, c.SecretHash[:]...)
	s = append(s, opEqualVerify, opDup, opHash160, 20)
	s = append(s, c.ClaimKeyHash[:]...)
	s = append(s, opElse)
	s = append(s, pushNumber(c.LockTime)...)
	s = append(s, opCheckLockTimeVerify, opDrop, opDup, opHash160, 20)
	s = append(s, c.RefundKeyHash[:]...)
	s = append(s, opEndIf, opEqualVerify, opCheckSig)
	return s, nil
}

// pushNumber is the minimal push of a positive script number: the opcodes
// OP_1 to OP_16 for 1 to 16, otherwise a length byte and the value in
// little-endian order with no leading zero bytes, plus one zero byte when the
// top bit of the last byte is set, since that bit is the sign.
func pushNumber(n uint32) []byte {
	if n >= 1 && n <= 16 {
		return []byte{op1 - 1 + byte(n)}
	}
	le := []byte{byte(n)}
	for v := n >> 8; v > 0; v >>= 8 {
		le = append(le, byte(v))
	}
	if le[len(le)-1]&0x80 != 0 {
		le = append(le, 0)
	}
	return append([]byte{byte(len(le))}, le...)
}
