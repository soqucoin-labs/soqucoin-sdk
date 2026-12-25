//go:build integration

package otherchain_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// signingNode is the regtest node with a step run inside the wallet's
// signing call, before the wallet is asked, and a count of the fundings sent
// through it.
type signingNode struct {
	r         *regtest
	inSigning func()
	sent      int
}

func (s *signingNode) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	switch method {
	case "signrawtransactionwithwallet", "signrawtransaction":
		if s.inSigning != nil {
			s.inSigning()
		}
	case "sendrawtransaction":
		s.sent++
	}
	return s.r.rpc.Call(ctx, method, params...)
}

// recorded is what the record of these cases writes to its file.
type recorded struct {
	At  otherchain.OutPoint `json:"at"`
	Raw string              `json:"raw"`
}

// TestFundingsReadTheTipAgainAndRecordBeforeTheySend, on each chain and in
// both roles.
//
// The attack: the lock height is MinDepth + 1 blocks above the tip, the least
// a funding is taken at, and one block is mined inside the wallet's signing
// call. A funding sent then has MinDepth confirmations at the lock height,
// where no audit passes it. The funding is refused, the node was sent
// nothing, and its mempool is empty.
//
// The record: a process that stops inside its record has sent nothing; what
// is on disk is the outpoint and the bytes of a funding the node takes, and
// that outpoint passes Audit as the contract. A record that returns sees an
// empty mempool, and the funding is in it afterwards.
func TestFundingsReadTheTipAgainAndRecordBeforeTheySend(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			r := start(t, chain)
			ctx := context.Background()
			r.mineTo(cltvHeight + 100)
			claimKey, refundKey := key(t, 1), key(t, 2)
			depth := otherchain.MinDepth(chain)
			const amount = 10_000_000_000
			secret := otherchain.NewSecret()
			roles := map[string]func(otherchain.Node, uint32, otherchain.Record) (otherchain.Lock, error){
				"Initiate": func(n otherchain.Node, lockAt uint32, record otherchain.Record) (otherchain.Lock, error) {
					return otherchain.Initiate(ctx, n, r.p, secret, claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, record)
				},
				"Participate": func(n otherchain.Node, lockAt uint32, record otherchain.Record) (otherchain.Lock, error) {
					return otherchain.Participate(ctx, n, r.p, sha256.Sum256(secret[:]), claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, farInitiator(), record)
				},
			}
			for name, fund := range roles {
				path := filepath.Join(t.TempDir(), "funding")
				toFile := func(then func(otherchain.OutPoint)) otherchain.Record {
					return func(at otherchain.OutPoint, rawHex string) error {
						b, err := json.Marshal(recorded{at, rawHex})
						if err != nil {
							return err
						}
						if err := os.WriteFile(path, b, 0o600); err != nil {
							return err
						}
						then(at)
						return nil
					}
				}
				fromFile := func() recorded {
					var k recorded
					b, err := os.ReadFile(path)
					if err == nil {
						err = json.Unmarshal(b, &k)
					}
					if err != nil {
						t.Fatalf("%s: the record on disk: %v", name, err)
					}
					return k
				}

				// The attack.
				n := &signingNode{r: r, inSigning: func() { r.mine(1) }}
				lockAt := uint32(r.height() + depth + 1)
				l, err := fund(n, lockAt, toFile(func(otherchain.OutPoint) {}))
				if !errors.Is(err, otherchain.ErrLockTooNear) || l != (otherchain.Lock{}) || n.sent != 0 {
					t.Fatalf("%s, a block mined while the wallet signed: got %+v, %v with %d sent, want ErrLockTooNear and nothing sent", name, l, err, n.sent)
				}
				if pool := r.mempool(); len(pool) != 0 {
					t.Fatalf("%s: the mempool holds %v after the refusal, want nothing", name, pool)
				}
				var out json.RawMessage
				refusedAt := fromFile().At
				if err := json.Unmarshal(r.call("gettxout", refusedAt.TxID, refusedAt.Index, true), &out); err != nil || string(out) != "null" {
					t.Fatalf("%s: the node holds the refused funding's output %+v: %s (%v)", name, refusedAt, out, err)
				}

				// A stop inside the record.
				n = &signingNode{r: r}
				lockAt = uint32(r.height() + 2*depth + 40)
				func() {
					defer func() { _ = recover() }()
					_, _ = fund(n, lockAt, toFile(func(otherchain.OutPoint) { panic("the process stops with the funding recorded") }))
				}()
				k := fromFile()
				if n.sent != 0 || len(r.mempool()) != 0 || k.At == refusedAt {
					t.Fatalf("%s, a stop inside the record: %d sent, mempool %v, record %+v; want a new record and nothing sent", name, n.sent, r.mempool(), k.At)
				}
				var id string
				if err := json.Unmarshal(r.call("sendrawtransaction", k.Raw), &id); err != nil || id != k.At.TxID {
					t.Fatalf("%s: the node names the recorded bytes %s, the record %s (%v)", name, id, k.At.TxID, err)
				}
				r.mine(depth)
				want := otherchain.Contract{SecretHash: sha256.Sum256(secret[:]), ClaimKeyHash: claimKey.KeyHash(), RefundKeyHash: refundKey.KeyHash(), LockTime: lockAt, LockUnit: otherchain.Height}
				if _, err := otherchain.Audit(ctx, r.rpc, r.p, want, amount, k.At, 1); err != nil {
					t.Fatalf("%s: the audit of the recorded outpoint %+v: %v", name, k.At, err)
				}

				// A record that returns.
				n = &signingNode{r: r}
				lockAt = uint32(r.height() + 2*depth + 40)
				before := -1
				l, err = fund(n, lockAt, toFile(func(otherchain.OutPoint) { before = len(r.mempool()) }))
				if err != nil || before != 0 || n.sent != 1 {
					t.Fatalf("%s: got %v, a mempool of %d inside the record and %d sent; want the funding sent after the record", name, err, before, n.sent)
				}
				if pool := r.mempool(); fromFile().At != l.OutPoint || len(pool) != 1 || pool[0] != l.OutPoint.TxID {
					t.Fatalf("%s: the record holds %+v, the Lock names %+v and the mempool holds %v", name, fromFile().At, l.OutPoint, pool)
				}
				r.mine(1)
			}
		})
	}
}
