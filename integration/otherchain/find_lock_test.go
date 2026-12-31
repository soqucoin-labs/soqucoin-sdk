//go:build integration

package otherchain_test

import (
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// findLock: a contract's lock is found by its script, with no outpoint
// given. The attack comes first: before the funding, a block's coinbase pays
// the script, and a transaction pays it less than the amount. The lock found
// is the funding Participate made; the coinbase output, the lower value and
// a second funding are the others; and Audit takes the outpoint found. On
// Dogecoin's regtest the coinbase output holds more than the amount, so the
// rule that passes a coinbase output over is the node's there; on the other
// two the subsidy is below the amount at this height. With the funding's
// block invalidated the funding is not found, and it is found again, in the
// same block, once the block is back.
func (c *caseRun) findLock(t *testing.T) {
	r := c.r.on(t)
	_, hash := newSecret()
	const amount, less = 3 * caseAmount, 2 * caseAmount
	from := r.height()
	contract := otherchain.Contract{SecretHash: hash, ClaimKeyHash: c.claimKey.KeyHash(), RefundKeyHash: c.refundKey.KeyHash(),
		LockTime: uint32(from + 2*c.depth + 40), LockUnit: otherchain.Height}
	addr, err := contract.Address(r.p, otherchain.P2SH)
	if err != nil {
		t.Fatal(err)
	}
	var mined []string
	r.unmarshal(r.call("generatetoaddress", 1, addr), &mined)
	var low, second string
	r.unmarshal(r.call("sendtoaddress", addr, less/caseAmount), &low)
	r.mine(1)
	lock, err := otherchain.Participate(c.ctx, r.rpc, r.p, hash, contract.ClaimKeyHash, contract.RefundKeyHash, amount, contract.LockTime, farInitiator(), nil)
	if err != nil || lock.Contract != contract {
		t.Fatalf("Participate: %+v, %v", lock, err)
	}
	r.mine(1)
	at, in := r.height(), r.blockOf(lock.OutPoint.TxID)
	r.unmarshal(r.call("sendtoaddress", addr, amount/caseAmount), &second)
	r.mine(1)

	find := func(from int64) (otherchain.Found, []otherchain.Found, error) {
		return otherchain.FindLock(c.ctx, r.rpc, r.p, contract, amount, from)
	}
	found, others, err := find(from - c.depth)
	if err != nil {
		t.Fatalf("FindLock: %v", err)
	}
	// Each output comes with its transaction's bytes as the node serves
	// them by the identifier, in the witness form where it has one.
	served := func(txid string) (raw string) {
		r.unmarshal(r.call("getrawtransaction", txid), &raw)
		return raw
	}
	if want := (otherchain.Found{OutPoint: lock.OutPoint, Value: amount, Height: at, Block: in, Raw: served(lock.OutPoint.TxID)}); found != want || found.Raw == "" {
		t.Fatalf("the lock is %+v, want %+v", found, want)
	}
	for _, o := range others {
		if o.Raw == "" || o.Raw != served(o.OutPoint.TxID) {
			t.Errorf("the output %+v does not come with the bytes the node serves for it", o.OutPoint)
		}
	}
	if len(others) != 3 || others[0].Block != mined[0] || others[0].Height != at-2 ||
		others[1].OutPoint.TxID != low || others[1].Value != less || others[1].Height != at-1 ||
		others[2].OutPoint.TxID != second || others[2].Value != amount || others[2].Height != at+1 {
		t.Fatalf("the others are %+v; want the coinbase output of %s, %s and %s", others, mined[0], low, second)
	}
	if c.chain == otherchain.Dogecoin && others[0].Value < amount {
		t.Errorf("the coinbase output holds %d, below the amount: the case no longer shows a coinbase output passed over", others[0].Value)
	}
	if found, others, err := find(at + 1); err != nil || found.OutPoint.TxID != second || len(others) != 0 {
		t.Errorf("a start one block above the funding: got %+v, %+v and %v; want the second funding alone", found, others, err)
	}
	if _, _, err := find(at + 2); !errors.Is(err, otherchain.ErrNoLock) {
		t.Errorf("a start above every payment: got %v, want ErrNoLock", err)
	}

	r.call("invalidateblock", in)
	if got, _, err := find(from - c.depth); !errors.Is(err, c.whileInvalidated(otherchain.ErrNoLock)) || got != (otherchain.Found{}) {
		t.Errorf("with the funding's block invalidated: got %+v and %v, want %v", got, err, c.whileInvalidated(otherchain.ErrNoLock))
	}
	r.call("reconsiderblock", in)
	if again, _, err := find(from - c.depth); err != nil || again != found {
		t.Errorf("with the block back: got %+v and %v, want %+v", again, err, found)
	}

	r.mine(c.depth)
	if audited, err := otherchain.Audit(c.ctx, r.rpc, r.p, contract, amount, found.OutPoint, 1); err != nil || audited.OutPoint != found.OutPoint || audited.Value != found.Value {
		t.Errorf("Audit of the outpoint found: %+v, %v", audited, err)
	}
}
