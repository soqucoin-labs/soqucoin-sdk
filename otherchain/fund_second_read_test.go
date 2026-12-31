package otherchain

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// bothRoles funds the fixture's contract with 1,000 base units as the party
// that funds first, by the secret and by its hash, and as the party that
// funds second.
func bothRoles(f fixture) map[string]func(Node, Record) (Lock, error) {
	ctx, c := context.Background(), f.lock.Contract
	return map[string]func(Node, Record) (Lock, error){
		"InitiateByHash": func(n Node, record Record) (Lock, error) {
			return InitiateByHash(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, record)
		},
		"Initiate": func(n Node, record Record) (Lock, error) {
			return Initiate(ctx, n, f.p, f.secret, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, record)
		},
		"Participate": func(n Node, record Record) (Lock, error) {
			return Participate(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, farInitiator(), record)
		},
	}
}

// whileSigning runs change inside the wallet's signing call, before its
// answer, under either method name.
func whileSigning(n *fakeNode, change func()) {
	sign := n.answers["signrawtransactionwithwallet"]
	slow := func(p []interface{}) (interface{}, error) {
		change()
		return sign(p)
	}
	n.answers["signrawtransactionwithwallet"], n.answers["signrawtransaction"] = slow, slow
}

func signMethod(chain Chain) string {
	if chain == Dogecoin {
		return "signrawtransaction"
	}
	return "signrawtransactionwithwallet"
}

// The attack. The tip leaves MinDepth + 1 blocks before the
// lock height when the funding is asked for, the least that passes, and one
// block arrives while the wallet signs. A funding sent then reaches MinDepth
// confirmations at the lock height: no audit at the depth passes, and the
// funder pays two fees and waits for the lock height to refund. Both
// fundings read the tip again once the wallet has signed and send nothing.
func TestFundingsRefuseATipThatMovedWhileTheWalletSigned(t *testing.T) {
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain) // lock height 1,500
		lock, depth := int64(f.lock.Contract.LockTime), MinDepth(chain)
		read := "getblockchaininfo getblockhash"
		for name, fund := range bothRoles(f) {
			n := walletAt(t, f, lock-depth-1)
			whileSigning(n, func() { onChain(n, regtestAt(f, lock-depth)) })
			l, err := fund(n, nil)
			if want := read + " createrawtransaction fundrawtransaction " + signMethod(chain) + " " + read; !errors.Is(err, ErrLockTooNear) || l != (Lock{}) || strings.Join(n.calls, " ") != want {
				t.Errorf("%s %s, a block while the wallet signed: got %+v, %v after %v, want ErrLockTooNear after the second read and nothing sent", chain, name, l, err, n.calls)
			}

			// A block that leaves the margin whole does not stop the funding,
			// and the Lock names the tip of the second read.
			n = walletAt(t, f, lock-depth-2)
			whileSigning(n, func() { onChain(n, regtestAt(f, lock-depth-1)) })
			if l, err := fund(n, nil); err != nil || l.Tip != lock-depth-1 || !called(n, "sendrawtransaction") {
				t.Errorf("%s %s, a block that leaves MinDepth + 1: got tip %d, %v after %v, want the funding sent at tip %d", chain, name, l.Tip, err, n.calls, lock-depth-1)
			}
		}
	}
}

// A node that answers the second read with a lower tip, in initial block
// download, on another chain or not at all gives no ground to send on. A
// margin checked against a lower height passes when the real tip is inside
// it.
func TestFundingsRefuseASecondReadTheyCannotUse(t *testing.T) {
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		older := regtestAt(f, 99)
		syncing := regtestAt(f, 100)
		syncing.ibd = "true"
		elsewhere := regtestAt(f, 100)
		elsewhere.genesis = bitcoinMainGenesis
		for name, fund := range bothRoles(f) {
			for what, c := range map[string]struct {
				second nodeState
				want   error
			}{
				"a tip one block lower":            {older, ErrTipMoved},
				"a node in initial block download": {syncing, ErrNodeSyncing},
				"a node of another chain":          {elsewhere, ErrWrongChain},
			} {
				n := walletAt(t, f, 100)
				whileSigning(n, func() { onChain(n, c.second) })
				if l, err := fund(n, nil); !errors.Is(err, c.want) || l != (Lock{}) || called(n, "sendrawtransaction") {
					t.Errorf("%s %s, %s at the second read: got %+v, %v after %v, want %v and nothing sent", chain, name, what, l, err, n.calls, c.want)
				}
			}
			n := walletAt(t, f, 100)
			whileSigning(n, func() {
				n.answers["getblockchaininfo"] = func([]interface{}) (interface{}, error) { return nil, errors.New("timeout") }
			})
			if l, err := fund(n, nil); err == nil || l != (Lock{}) || called(n, "sendrawtransaction") {
				t.Errorf("%s %s, no answer to the second read: got %+v, %v after %v, want an error and nothing sent", chain, name, l, err, n.calls)
			}
		}
	}
}

// The pair is checked a second time with the tip of the second read. One
// second of the pair's margin is left when the funding is asked for and the
// wallet takes two to sign, which alone refuses the pair
// (TestParticipateChecksThePairAgainAfterTheWalletSigned). Here a Bitcoin
// block arrives in those two seconds: the participant's lock ends one block
// sooner, which takes 600 * 1.5 = 900 seconds from the time the initiator
// can hold the secret back, so the pair holds and the funding is sent.
func TestParticipateChecksThePairAtTheSecondTip(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	n := walletAt(t, f, int64(c.LockTime)-200)
	whileSigning(n, func() {
		time.Sleep(2 * time.Second)
		onChain(n, regtestAt(f, int64(c.LockTime)-199))
	})
	// SOQ 5,000 blocks against Bitcoin 200 leaves 980 seconds.
	initiator := soqInitiator(5_000, time.Now().Add(-978*time.Second))
	l, err := Participate(context.Background(), n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, initiator, nil)
	if err != nil || l.Tip != int64(c.LockTime)-199 || !called(n, "sendrawtransaction") {
		t.Errorf("got tip %d, %v after %v, want the funding sent: the pair holds at the second tip", l.Tip, err, n.calls)
	}
	if errors.Is(err, lockpair.ErrPair) {
		t.Error("the pair was checked with the tip of the first read")
	}
}

// kept is what a record wrote to its file.
type kept struct {
	At  OutPoint `json:"at"`
	Raw string   `json:"raw"`
}

// fileRecord writes each funding it is handed to path, as a caller's record
// does, and then runs after.
func fileRecord(t *testing.T, path string, after func()) Record {
	t.Helper()
	return func(at OutPoint, rawHex string) error {
		b, err := json.Marshal(kept{at, rawHex})
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return err
		}
		if after != nil {
			after()
		}
		return nil
	}
}

func readRecord(t *testing.T, path string) (kept, bool) {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return kept{}, false
	}
	var k kept
	if err == nil {
		err = json.Unmarshal(b, &k)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k, true
}

// The record has the outpoint and the bytes before the node has either: the
// node of this test takes a funding only when the file on disk names it. The
// record is handed the funding once, after the signature and before the
// second read, and the Lock returned names the same outpoint.
func TestFundingsHandTheRecordTheOutpointBeforeTheySend(t *testing.T) {
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		script, err := f.lock.Contract.OutputScript(f.p, P2SH)
		if err != nil {
			t.Fatal(err)
		}
		for name, fund := range bothRoles(f) {
			path := filepath.Join(t.TempDir(), "funding")
			n := walletAt(t, f, 100)
			sent := ""
			n.answers["sendrawtransaction"] = func(p []interface{}) (interface{}, error) {
				id, err := echoID(p)
				if k, ok := readRecord(t, path); !ok || k.At.TxID != id || k.Raw != p[0] {
					t.Errorf("%s %s: the node was sent %v and the record on disk holds %+v", chain, name, id, k)
				}
				sent = p[0].(string)
				return id, err
			}
			var before []string
			l, err := fund(n, fileRecord(t, path, func() { before = append(before, strings.Join(n.calls, " ")) }))
			if err != nil || sent == "" {
				t.Fatalf("%s %s: %v after %v", chain, name, err, n.calls)
			}
			if want := "getblockchaininfo getblockhash createrawtransaction fundrawtransaction " + signMethod(chain); len(before) != 1 || before[0] != want {
				t.Errorf("%s %s: the record ran after %v, want once after %q", chain, name, before, want)
			}
			k, _ := readRecord(t, path)
			tx, err := parseHex(k.Raw)
			if err != nil {
				t.Fatal(err)
			}
			if k.At != l.OutPoint || k.Raw != sent || string(tx.Outputs[k.At.Index].Script) != string(script) {
				t.Errorf("%s %s: the record holds %+v, the Lock names %+v", chain, name, k.At, l.OutPoint)
			}
		}
	}
}

// A process that stops once the record has returned has sent nothing, and
// what it finds on disk afterwards is the outpoint of the funding the wallet
// signed and its bytes: enough to ask a node for the output and to send the
// funding.
func TestAStopAfterTheRecordLeavesTheOutpointOnDisk(t *testing.T) {
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		for name, fund := range bothRoles(f) {
			path := filepath.Join(t.TempDir(), "funding")
			n := walletAt(t, f, 100)
			func() {
				defer func() { _ = recover() }()
				_, _ = fund(n, fileRecord(t, path, func() { panic("the process stops with the funding recorded") }))
			}()
			k, ok := readRecord(t, path)
			if !ok || called(n, "sendrawtransaction") {
				t.Fatalf("%s %s: a record on disk %v, calls %v; want the record and nothing sent", chain, name, ok, n.calls)
			}
			tx, err := parseHex(k.Raw)
			if err != nil {
				t.Fatal(err)
			}
			id, err := tx.ID()
			if err != nil || k.At.TxID != id || tx.Outputs[k.At.Index].Value != 1_000 {
				t.Errorf("%s %s: the record names %+v for a funding with the identifier %s (%v)", chain, name, k.At, id, err)
			}
		}
	}
}

// A record that returns an error stops the broadcast, and the caller is
// told with ErrRecord and the record's own error. A record that returns
// late is followed by the second read, so a block that arrived while it
// wrote is seen: the recorded funding is not sent.
func TestFundingsSendNothingTheRecordDidNotTake(t *testing.T) {
	full := errors.New("disk full")
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		lock, depth := int64(f.lock.Contract.LockTime), MinDepth(chain)
		for name, fund := range bothRoles(f) {
			n := walletAt(t, f, 100)
			l, err := fund(n, func(OutPoint, string) error { return full })
			if !errors.Is(err, ErrRecord) || !errors.Is(err, full) || l != (Lock{}) || n.calls[len(n.calls)-1] != signMethod(chain) {
				t.Errorf("%s %s, a record that fails: got %+v, %v after %v, want ErrRecord and no call after the signature", chain, name, l, err, n.calls)
			}

			n = walletAt(t, f, lock-depth-1)
			recorded := 0
			l, err = fund(n, func(OutPoint, string) error {
				recorded++
				onChain(n, regtestAt(f, lock-depth))
				return nil
			})
			if !errors.Is(err, ErrLockTooNear) || l != (Lock{}) || recorded != 1 || called(n, "sendrawtransaction") {
				t.Errorf("%s %s, a block while the record wrote: got %+v, %v after %v, want ErrLockTooNear and nothing sent", chain, name, l, err, n.calls)
			}
		}
	}
}
