package otherchain

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The layout of the contract, for slicing in the tests below: 40 bytes up to
// and including the OP_EQUALVERIFY after the secret hash, then OP_DUP
// OP_HASH160 and the claim key hash, OP_ELSE at offset 63, the lock time push
// from offset 64, and 28 bytes after it.
const (
	testSecretHashAt = 7
	testClaimHashAt  = 43
	testLockPushAt   = 64
	testTailLen      = 28
)

// A height that is read as a time, or a time that is read as a height, moves
// the refund by years. The number in the script says nothing about its kind,
// so the builder must refuse a value on the wrong side of the threshold, a
// lock of zero, and a lock whose kind was never stated.
func TestContractRefusesLockUnitConfusion(t *testing.T) {
	base := vectorContract(t, loadVectors(t))
	cases := []struct {
		name string
		lock uint32
		unit LockUnit
	}{
		{"a time passed as a height", 1505568983, Height},
		{"the threshold passed as a height", 500000000, Height},
		{"a height passed as a time", 900000, UnixTime},
		{"one below the threshold passed as a time", 499999999, UnixTime},
		{"a height of zero", 0, Height},
		{"a time of zero", 0, UnixTime},
		{"no unit, a height value", 900000, 0},
		{"no unit, a time value", 1505568983, 0},
		{"an unknown unit", 900000, LockUnit(3)},
	}
	for _, tc := range cases {
		c := base
		c.LockTime, c.LockUnit = tc.lock, tc.unit
		if script, err := c.Script(); err == nil {
			t.Errorf("%s: built %x, want a refusal", tc.name, script)
		}
	}

	accepted := []struct {
		lock uint32
		unit LockUnit
	}{
		{1, Height}, {499999999, Height}, {500000000, UnixTime}, {4294967295, UnixTime},
	}
	for _, tc := range accepted {
		c := base
		c.LockTime, c.LockUnit = tc.lock, tc.unit
		if _, err := c.Script(); err != nil {
			t.Errorf("lock %d unit %d refused: %v", tc.lock, tc.unit, err)
		}
	}
}

// The contract is the reference's, byte for byte, for the same inputs.
func TestContractMatchesReferenceBytes(t *testing.T) {
	v := loadVectors(t)
	got, err := vectorContract(t, v).Script()
	if err != nil {
		t.Fatalf("Script: %v", err)
	}
	want := mustHex(t, v.Contract.Script)
	if !bytes.Equal(got, want) {
		t.Fatalf("contract\n got %x\nwant %x", got, want)
	}
	if len(got) != 97 {
		t.Fatalf("contract is %d bytes, want 97", len(got))
	}

	// Everything after the hash check equals what the reference tool printed
	// for the same key hashes and lock time.
	printed := mustHex(t, v.ReferenceFirstForm.Script)
	if !bytes.Equal(got[40:], printed[24:]) {
		t.Fatalf("tail\n got %x\nwant %x", got[40:], printed[24:])
	}
}

// Each field sits in its own branch. Exchanging the two key hashes gives the
// claim to the funder and the refund to the counterparty.
func TestContractFieldsLandInTheirBranch(t *testing.T) {
	c := vectorContract(t, loadVectors(t))
	script, err := c.Script()
	if err != nil {
		t.Fatalf("Script: %v", err)
	}
	if got := script[testSecretHashAt : testSecretHashAt+32]; !bytes.Equal(got, c.SecretHash[:]) {
		t.Errorf("secret hash at %d is %x", testSecretHashAt, got)
	}
	if got := script[testClaimHashAt : testClaimHashAt+20]; !bytes.Equal(got, c.ClaimKeyHash[:]) {
		t.Errorf("claim key hash at %d is %x", testClaimHashAt, got)
	}
	refundAt := len(script) - 3 - 20
	if got := script[refundAt : refundAt+20]; !bytes.Equal(got, c.RefundKeyHash[:]) {
		t.Errorf("refund key hash at %d is %x", refundAt, got)
	}

	swapped := c
	swapped.ClaimKeyHash, swapped.RefundKeyHash = c.RefundKeyHash, c.ClaimKeyHash
	other, err := swapped.Script()
	if err != nil {
		t.Fatalf("Script: %v", err)
	}
	if bytes.Equal(script, other) {
		t.Fatal("exchanging the key hashes left the contract unchanged")
	}
}

// The lock time is pushed as the reference's script builder pushes a number:
// an opcode for 1 to 16, otherwise the shortest little-endian form, with a
// zero byte added when the top bit of the last byte is set.
func TestContractLockTimePush(t *testing.T) {
	base := vectorContract(t, loadVectors(t))
	cases := []struct {
		lock uint32
		unit LockUnit
		push string
	}{
		{1, Height, "51"},
		{16, Height, "60"},
		{17, Height, "0111"},
		{127, Height, "017f"},
		{128, Height, "028000"},
		{255, Height, "02ff00"},
		{32767, Height, "02ff7f"},
		{32768, Height, "03008000"},
		{900000, Height, "03a0bb0d"},
		{8388607, Height, "03ffff7f"},
		{8388608, Height, "0400008000"},
		{499999999, Height, "04ff64cd1d"},
		{500000000, UnixTime, "040065cd1d"},
		{1505568983, UnixTime, "04d728bd59"},
		{2147483647, UnixTime, "04ffffff7f"},
		{2147483648, UnixTime, "050000008000"},
		{4294967295, UnixTime, "05ffffffff00"},
	}
	for _, tc := range cases {
		c := base
		c.LockTime, c.LockUnit = tc.lock, tc.unit
		script, err := c.Script()
		if err != nil {
			t.Errorf("lock %d: %v", tc.lock, err)
			continue
		}
		got := hex.EncodeToString(script[testLockPushAt : len(script)-testTailLen])
		if got != tc.push {
			t.Errorf("lock %d: push %s, want %s", tc.lock, got, tc.push)
		}
	}
}
