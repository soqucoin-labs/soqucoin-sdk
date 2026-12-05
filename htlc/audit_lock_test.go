// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"errors"
	"testing"
)

// TestAuditRefusesToBeAskedForNoBlocksBeforeTheLockHeight audits a funding
// at the depth when the node's tip has reached the contract's lock height.
// From that tip on the funder's refund is final in the next block, and the
// party that audits is about to lock its own coin, or to claim, on the
// answer. Asked for 0 blocks before the lock height, or fewer, Audit refuses
// with ErrLockTooNear before the node is asked.
func TestAuditRefusesToBeAskedForNoBlocksBeforeTheLockHeight(t *testing.T) {
	for _, blocksToLock := range []int64{0, -1} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
		got, err := Audit(context.Background(), b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, blocksToLock)
		if !errors.Is(err, ErrLockTooNear) || b.node.calls != 0 || !none(got.Output) {
			t.Errorf("%d blocks asked at a tip equal to the lock height: got %+v and %v after %d node calls, want ErrLockTooNear before the node", blocksToLock, got, err, b.node.calls)
		}
	}
}

// Audit keeps the blocks it is asked for before the lock height: one block
// asked passes one block below it and is refused at it.
func TestAuditKeepsOneBlockAskedBeforeTheLockHeight(t *testing.T) {
	for _, c := range []struct {
		tip  int64
		want error
	}{{testLockHeight - 1, nil}, {testLockHeight, ErrLockTooNear}, {testLockHeight + 1, ErrLockTooNear}} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = c.tip, c.tip
		if _, err := Audit(context.Background(), b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); !errors.Is(err, c.want) {
			t.Errorf("one block asked at tip %d, lock height %d: got %v, want %v", c.tip, testLockHeight, err, c.want)
		}
	}
}
