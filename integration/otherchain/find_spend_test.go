//go:build integration

package otherchain_test

import (
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// findSpend: the spend of a lock is read by its outpoint, with no identifier
// of the spend given. The readers take the node's printing of a transaction
// (getrawtransaction, verbose; getblock at verbosity 2), which this case
// shows the three nodes give. A claim is read from the mempool, beside an
// entry that spends something else, and from its block. With the claim's
// block invalidated the claim waits again and its secret is read from the
// mempool, on Dogecoin from a node that then reports itself behind; with the
// block back the claim is found in the same block. A refund is a spend with
// no secret, waiting and mined.
func (c *caseRun) findSpend(t *testing.T) {
	r := c.r.on(t)
	secret, lock := c.claimable(r)
	from := r.height() - r.confs(lock.OutPoint.TxID) + 1
	seen := &otherchain.Seen{}
	find := func(l otherchain.Lock, from int64) (otherchain.Spent, error) {
		return otherchain.FindSpend(c.ctx, r.rpc, r.p, l, from)
	}
	waiting := func(l otherchain.Lock) (otherchain.Spent, error) {
		return otherchain.WaitingSpend(c.ctx, r.rpc, r.p, l, seen)
	}

	var addr string
	r.unmarshal(r.call("getnewaddress"), &addr)
	r.call("sendtoaddress", addr, 1)
	if got, err := find(lock, from); !errors.Is(err, otherchain.ErrNoSpend) || got != (otherchain.Spent{}) {
		t.Fatalf("FindSpend of an unspent lock: got %+v and %v, want ErrNoSpend", got, err)
	}
	if got, err := waiting(lock); !errors.Is(err, otherchain.ErrNoSpend) || got != (otherchain.Spent{}) {
		t.Fatalf("WaitingSpend of an unspent lock: got %+v and %v, want ErrNoSpend", got, err)
	}

	id, err := otherchain.Redeem(c.ctx, r.rpc, r.p, lock, secret, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	inMempool := otherchain.Spent{TxID: id, Secret: secret}
	if got, err := waiting(lock); err != nil || got != inMempool {
		t.Fatalf("WaitingSpend with the claim in the mempool: got %+v and %v, want %+v", got, err, inMempool)
	}
	if got, err := find(lock, from); !errors.Is(err, otherchain.ErrNoSpend) || got != (otherchain.Spent{}) {
		t.Errorf("FindSpend with the claim in the mempool: got %+v and %v, want ErrNoSpend", got, err)
	}
	r.mine(1)
	at, in := r.height(), r.blockOf(id)
	mined := otherchain.Spent{TxID: id, Height: at, Block: in, Secret: secret}
	if got, err := find(lock, from); err != nil || got != mined {
		t.Fatalf("FindSpend with the claim in a block: got %+v and %v, want %+v", got, err, mined)
	}
	if got, err := find(lock, at+1); !errors.Is(err, otherchain.ErrSpent) || got != (otherchain.Spent{}) {
		t.Errorf("FindSpend from above the claim's block: got %+v and %v, want ErrSpent", got, err)
	}
	if got, err := waiting(lock); !errors.Is(err, otherchain.ErrSpent) || got != (otherchain.Spent{}) {
		t.Errorf("WaitingSpend with the claim in a block: got %+v and %v, want ErrSpent", got, err)
	}

	r.call("invalidateblock", in)
	if got, err := waiting(lock); err != nil || got != inMempool {
		t.Errorf("WaitingSpend with the claim's block invalidated: got %+v and %v, want %+v", got, err, inMempool)
	}
	if got, err := find(lock, from); !errors.Is(err, c.whileInvalidated(otherchain.ErrNoSpend)) || got != (otherchain.Spent{}) {
		t.Errorf("FindSpend with the claim's block invalidated: got %+v and %v, want %v", got, err, c.whileInvalidated(otherchain.ErrNoSpend))
	}
	r.call("reconsiderblock", in)
	if got, err := find(lock, from); err != nil || got != mined {
		t.Errorf("FindSpend with the block back: got %+v and %v, want %+v", got, err, mined)
	}

	refunded := c.refundable(r, caseAmount)
	from = r.height() - r.confs(refunded.OutPoint.TxID) + 1
	rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, refunded, c.refundKey, payTo(t, c.refundKey), c.rate, nil)
	if err != nil {
		t.Fatalf("Refund: %v", err)
	}
	if got, err := waiting(refunded); !errors.Is(err, otherchain.ErrNoSecret) || got != (otherchain.Spent{TxID: rid, Refund: true}) {
		t.Errorf("WaitingSpend with the refund in the mempool: got %+v and %v, want the spend with ErrNoSecret", got, err)
	}
	r.mine(1)
	want := otherchain.Spent{TxID: rid, Height: r.height(), Block: r.blockOf(rid), Refund: true}
	if got, err := find(refunded, from); !errors.Is(err, otherchain.ErrNoSecret) || got != want {
		t.Errorf("FindSpend with the refund in a block: got %+v and %v, want %+v with ErrNoSecret", got, err, want)
	}
}
