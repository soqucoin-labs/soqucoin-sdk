//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Phase D's lost leg, between two nodes: a payee whose secret is already
// public, refused by Claim inside its margin, sends with ClaimPublicSecret and
// the claim is mined: inside the margin, and past the lock height while the
// output is unspent.
func TestAPayeeWithAPublicSecretClaimsInsideTheMarginAndPastTheLockHeight(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	for i, c := range []struct {
		name string
		past int64 // blocks past the lock height at the claim; negative inside it
	}{
		{"inside the margin", -5},
		{"past the lock height", 2},
	} {
		secret := sha256.Sum256([]byte("a public secret, " + c.name))
		lock := s.sender.height() + 40
		terms := s.terms(secret, lock)
		funded := s.fund(terms, s.coins[i], wait)
		if at := s.peer.height(); at < lock+c.past {
			s.peer.mine(s.hot, int(lock+c.past-at))
		}
		s.level(t)

		spend := htlc.Spend{PayToAddress: s.hot, FeeRate: types.RecommendedFeeRate}
		if _, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret, spend, htlc.DefaultInclusion, nil); !errors.Is(err, htlc.ErrLockTooNear) {
			t.Fatalf("%s: Claim got %v, want htlc.ErrLockTooNear", c.name, err)
		}
		claim, err := htlc.ClaimPublicSecret(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret, spend, nil)
		if err != nil {
			t.Fatalf("%s: ClaimPublicSecret at tip %d, lock height %d: %v", c.name, s.sender.height(), lock, err)
		}
		s.reachesAndIsMined(c.name+": the claim of a public secret", claim, wait)
	}
}
