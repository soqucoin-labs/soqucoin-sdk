// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// silent is a leg whose node never answers: every call waits until its
// context ends.
type silent struct{}

func wait(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (silent) Tip(ctx context.Context, _ Side) (Tip, error)                   { return Tip{}, wait(ctx) }
func (silent) KeyHash(ctx context.Context) ([]byte, error)                    { return nil, wait(ctx) }
func (silent) Find(ctx context.Context, _ Contract, _ int64) ([]Found, error) { return nil, wait(ctx) }
func (silent) Holds(ctx context.Context, _ string, _ uint32) (bool, error)    { return false, wait(ctx) }
func (silent) Audit(ctx context.Context, _ Contract, _ Found, _ int64) error  { return wait(ctx) }
func (silent) Send(ctx context.Context, _ string) error                       { return wait(ctx) }
func (silent) Spend(ctx context.Context, _ Contract, _ Found) (Spent, error) {
	return Spent{}, wait(ctx)
}
func (silent) Fund(ctx context.Context, _ Contract, _ *lockpair.Lock, _ Tip, _ Note) error {
	return wait(ctx)
}
func (silent) Claim(ctx context.Context, _ Contract, _ Found, _ [32]byte, _ int64, _ Note) error {
	return wait(ctx)
}
func (silent) ClaimPublic(ctx context.Context, _ Contract, _ Found, _ [32]byte, _ Note) error {
	return wait(ctx)
}
func (silent) Raise(ctx context.Context, _ Contract, _ Found, _ string, _ Note) error {
	return wait(ctx)
}
func (silent) Refund(ctx context.Context, _ Contract, _ Found, _ string, _ Note) error {
	return wait(ctx)
}

// inTime is a scripted leg held to its context as a leg over a node is: it
// reads no tip and sends nothing once the time of the pass is over.
type inTime struct{ timely }

func (l inTime) Send(ctx context.Context, rawHex string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.Leg.Send(ctx, rawHex)
}

func (l inTime) Refund(ctx context.Context, c Contract, at Found, last string, note Note) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.Leg.Refund(ctx, c, at, last, note)
}

// passTime is the time of a pass in the cells below, and legTime the time a
// leg gives one call. A leg without a time of its own waits passTime.
const (
	passTime = 2 * time.Second
	legTime  = 20 * time.Millisecond
)

func TestALegEndsEveryCallInItsOwnTime(t *testing.T) {
	leg := timed{leg: silent{}, limit: legTime}
	var c Contract
	note := func(string, uint32, string) error { return nil }
	calls := map[string]func(ctx context.Context) error{
		"Tip":         func(ctx context.Context) error { _, err := leg.Tip(ctx, Side{}); return err },
		"KeyHash":     func(ctx context.Context) error { _, err := leg.KeyHash(ctx); return err },
		"Find":        func(ctx context.Context) error { _, err := leg.Find(ctx, c, 0); return err },
		"Holds":       func(ctx context.Context) error { _, err := leg.Holds(ctx, "", 0); return err },
		"Audit":       func(ctx context.Context) error { return leg.Audit(ctx, c, Found{}, 0) },
		"Fund":        func(ctx context.Context) error { return leg.Fund(ctx, c, nil, Tip{}, note) },
		"Send":        func(ctx context.Context) error { return leg.Send(ctx, "") },
		"Claim":       func(ctx context.Context) error { return leg.Claim(ctx, c, Found{}, [32]byte{}, 0, note) },
		"ClaimPublic": func(ctx context.Context) error { return leg.ClaimPublic(ctx, c, Found{}, [32]byte{}, note) },
		"Raise":       func(ctx context.Context) error { return leg.Raise(ctx, c, Found{}, "", note) },
		"Refund":      func(ctx context.Context) error { return leg.Refund(ctx, c, Found{}, "", note) },
		"Spend":       func(ctx context.Context) error { _, err := leg.Spend(ctx, c, Found{}); return err },
	}
	for name, call := range calls {
		start := time.Now()
		if err := call(context.Background()); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > passTime/2 {
			t.Errorf("%s of a node that never answers: %v after %v", name, err, time.Since(start))
		}
	}
	// A call has no more than half of what the pass has left, whatever the
	// leg's own time: after any number of calls the pass has time for a send.
	slow := timed{leg: silent{}, limit: time.Hour}
	ctx, cancel := context.WithTimeout(context.Background(), passTime/2)
	defer cancel()
	for range 2 {
		if _, err := slow.Tip(ctx, Side{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Tip: %v", err)
		}
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("two calls a node never answered left the pass no time: %v", err)
	}
}

// The responder's refund of lock R stands behind its read of lock I. A node I
// that never answers ends that read in the leg's time, and the refund goes.
func TestANodeIThatNeverAnswersHoldsNoRefundOfLockRBack(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	_, lockR := b.locked()
	b.r.tip = b.terms.Responder.LockHeight
	b.m.I.Leg, b.m.R.Leg = timed{leg: silent{}, limit: legTime}, inTime{timely{b.m.R.Leg}}
	ctx, cancel := context.WithTimeout(context.Background(), passTime)
	defer cancel()
	state, err := b.m.Step(ctx, b.id)
	if s, spent := b.r.spends[outpoint(lockR)]; err != nil || state != StateRefunding || !spent || s.Secret != nil {
		t.Fatalf("state %q, %v; lock R is not refunded (chain R was sent %v)", state, err, b.r.events)
	}
}

// The initiator's public claim of lock R stands behind node I's tip. A node I
// that never answers ends that read in half of what the pass has left, and
// the claim a node dropped goes again.
func TestANodeIThatNeverAnswersHoldsNoPublicClaimOfLockRBack(t *testing.T) {
	b, lock := atClaim(t, soqForLitecoin)
	b.r.evict(lock) // node R holds the claim no more
	b.m.I.Leg, b.m.R.Leg = timed{leg: silent{}, limit: time.Hour}, inTime{timely{b.m.R.Leg}}
	ctx, cancel := context.WithTimeout(context.Background(), passTime/2)
	defer cancel()
	state, err := b.m.Step(ctx, b.id)
	if s, spent := b.r.spends[outpoint(lock)]; !errors.Is(err, context.DeadlineExceeded) || !spent || s.Secret == nil {
		t.Fatalf("state %q, %v; lock R is not claimed again (chain R was sent %v)", state, err, b.r.events)
	}
}
