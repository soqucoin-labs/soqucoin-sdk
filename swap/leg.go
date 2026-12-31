// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"errors"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

var (
	// ErrOtherChain is a leg's refusal of a tip or a contract that is not of
	// the leg's own chain and network, and of a node that is of another.
	ErrOtherChain = errors.New("swap: the leg is of another chain or network")
	// ErrFundingWaits is the refusal of Leg.Fund while its node holds, in no
	// block yet, a transaction that pays the lock's script.
	ErrFundingWaits = errors.New("swap: a transaction that pays the lock's script waits at the node")
)

// DefaultLimit is the time a leg of the SDK gives one call when its settings
// name none.
const DefaultLimit = time.Minute

// timed is a leg that ends every call in its own time, as the contract of Leg
// asks: limit, and no more than half of what the pass has left, so that after
// calls a node did not answer the pass can still send to the other node. The
// time bounds the node's answers; a signer and a note run to their own end.
type timed struct {
	leg   Leg
	limit time.Duration
}

// within returns the context of one call.
func (t timed) within(ctx context.Context) (context.Context, context.CancelFunc) {
	limit := t.limit
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)/2)
	}
	return context.WithTimeout(ctx, limit)
}

func (t timed) Tip(ctx context.Context, of Side) (Tip, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Tip(ctx, of)
}

func (t timed) KeyHash(ctx context.Context) ([]byte, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.KeyHash(ctx)
}

func (t timed) Find(ctx context.Context, c Contract, from int64) ([]Found, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Find(ctx, c, from)
}

func (t timed) Holds(ctx context.Context, txid string, index uint32) (bool, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Holds(ctx, txid, index)
}

func (t timed) Audit(ctx context.Context, c Contract, at Found, toLock int64) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Audit(ctx, c, at, toLock)
}

func (t timed) Fund(ctx context.Context, c Contract, pair *lockpair.Lock, read Tip, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Fund(ctx, c, pair, read, note)
}

func (t timed) Send(ctx context.Context, rawHex string) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Send(ctx, rawHex)
}

func (t timed) Claim(ctx context.Context, c Contract, at Found, secret [32]byte, inclusion int64, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Claim(ctx, c, at, secret, inclusion, note)
}

func (t timed) ClaimPublic(ctx context.Context, c Contract, at Found, secret [32]byte, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.ClaimPublic(ctx, c, at, secret, note)
}

func (t timed) Raise(ctx context.Context, c Contract, at Found, waiting string, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Raise(ctx, c, at, waiting, note)
}

func (t timed) Refund(ctx context.Context, c Contract, at Found, last string, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Refund(ctx, c, at, last, note)
}

func (t timed) Spend(ctx context.Context, c Contract, at Found) (Spent, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Spend(ctx, c, at)
}
