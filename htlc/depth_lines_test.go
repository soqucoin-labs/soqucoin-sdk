// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// A party that names no value lines waits 288 confirmations for any amount:
// the depth the node itself enforces (types.MaxReorgDepth). A funding below
// it is refused by Audit and by Claim before anything is signed, whatever the
// amount.
func TestTermsWithNoLinesWait288ConfirmationsForEveryAmount(t *testing.T) {
	for _, amount := range []int64{MinAmount, types.ShorsPerSOQ, 100 * types.ShorsPerSOQ, 5_000 * types.ShorsPerSOQ} {
		b := newBench(t)
		b.terms = Terms{Params: b.p, Amount: amount}
		for name := range b.node.info.ActivationHeights {
			b.node.info.ActivationHeights[name] = 0
		}
		b.node.out.Value = amount
		b.node.out.Confirmations = types.MaxReorgDepth - 1
		ctx := context.Background()
		if _, err := Audit(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); !errors.Is(err, ErrShallow) {
			t.Errorf("Audit of %d shors at 287 confirmations with no lines: got %v, want ErrShallow", amount, err)
		}
		if _, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}, 1, b.keep); !errors.Is(err, ErrShallow) {
			t.Errorf("Claim of %d shors at 287 confirmations with no lines: got %v, want ErrShallow", amount, err)
		}
		b.quiet(t, "a claim below 288 confirmations")
	}
}

// An amount above the party's second line waits 288 confirmations, one at or
// below a line waits that line's count, and lines Terms does not take are
// refused before the node is asked.
func TestTermsWaitTheCountOfTheirValueLine(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name            string
		amount          int64
		line30, line120 int64
		depth           int64 // the confirmations that pass; one fewer is refused
	}{
		{"above the second line", testLine120 + 1, testLine30, testLine120, types.MaxReorgDepth},
		{"above the only line", testLine30 + 1, testLine30, 0, types.MaxReorgDepth},
		{"at the second line", testLine120, testLine30, testLine120, 120},
		{"at the first line", testLine30, testLine30, testLine120, 30},
	} {
		b := newBench(t)
		b.terms = Terms{Params: b.p, Amount: c.amount, Line30: c.line30, Line120: c.line120}
		for name := range b.node.info.ActivationHeights {
			b.node.info.ActivationHeights[name] = 0
		}
		b.node.out.Value = c.amount
		b.node.out.Confirmations = c.depth - 1
		if _, err := Audit(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); !errors.Is(err, ErrShallow) {
			t.Errorf("%s: Audit at %d confirmations: got %v, want ErrShallow", c.name, c.depth-1, err)
		}
		b.node.out.Confirmations = c.depth
		if _, err := Audit(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); err != nil {
			t.Errorf("%s: Audit at %d confirmations: %v", c.name, c.depth, err)
		}
		b.terms.Depth = c.depth - 1
		if _, err := Audit(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); !errors.Is(err, ErrDepth) {
			t.Errorf("%s: a depth of %d asked: got %v, want ErrDepth", c.name, c.depth-1, err)
		}
	}

	for name, lines := range map[string][2]int64{
		"a negative first line":               {-1, testLine120},
		"a negative second line":              {testLine30, -1},
		"a first line above the second":       {testLine120 + 1, testLine120},
		"a negative first line and no second": {-1, 0},
	} {
		b := newBench(t)
		b.terms.Line30, b.terms.Line120 = lines[0], lines[1]
		if _, err := Audit(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); !errors.Is(err, ErrDepth) || b.node.calls != 0 {
			t.Errorf("%s: got %v after %d calls to the node, want ErrDepth before the node is asked", name, err, b.node.calls)
		}
	}
}
