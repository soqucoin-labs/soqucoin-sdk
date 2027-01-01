// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// A leg's answers are held to the chain. The first four tests give the leg
// over package otherchain a node whose answer is not true of it: a block that
// left the chain, a node that is behind, another network or chain, and a send
// the node took and reported lost.

var ocChains = []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin}

func TestAnOtherchainSpendWithTheSecretNamesNoBlockThatLeftTheChain(t *testing.T) {
	for _, chain := range ocChains {
		w := newOcWorld(t, chain, LockI)
		w.node.index = true // on Dogecoin a block is identifiers, one call each
		lock := w.locked(otherchain.MinDepth(chain))
		claim := w.claimed(lock)
		w.node.mine(1)
		at := w.node.tip()
		s, err := w.leg.Spend(bg, w.funder, lock)
		if err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret || s.Height != at || s.Block != w.node.blocks[at].hash {
			t.Fatalf("%s: the claim in block %d: %+v, %v", chain, at, s, err)
		}
		// The block leaves the chain while the spend is read from it. On
		// Dogecoin, where a node serves no transaction of a block it left,
		// it leaves once the block was read.
		w.node.read = func(height int64) {
			if height != at {
				return
			}
			w.node.read = nil
			if chain == otherchain.Dogecoin {
				w.node.hook["getblockchaininfo"] = func() { w.node.replace(at) }
			} else {
				w.node.replace(at)
			}
		}
		s, err = w.leg.Spend(bg, w.funder, lock)
		if err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret {
			t.Fatalf("%s: a secret a block showed is the secret, whatever became of the block: %+v, %v", chain, s, err)
		}
		if s.Height != 0 || s.Block != "" {
			t.Fatalf("%s: the spend is reported in block %d (%s), which the chain no longer holds", chain, s.Height, s.Block)
		}
	}
}

func TestAnOtherchainNodeThatIsBehindNamesNoBlockAndGivesNoNegativeAnswer(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin} {
		behind := func(prepare func(w *ocWorld, lock Found)) (*ocWorld, Found) {
			w := newOcWorld(t, chain, LockI)
			lock := w.locked(otherchain.MinDepth(chain))
			prepare(w, lock)
			w.node.behind = 3
			return w, lock
		}
		w, lock := behind(func(w *ocWorld, lock Found) { w.claimed(lock); w.node.mine(1) })
		if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.Secret == nil || *s.Secret != w.secret || s.Height != 0 || s.Block != "" {
			t.Errorf("%s: a claim in a block of a node that is behind: %+v, %v; want the secret and no block", chain, s, err)
		}
		w, lock = behind(func(w *ocWorld, lock Found) { w.claimed(lock) })
		if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.Secret == nil || *s.Secret != w.secret || s.Height != 0 || s.Block != "" {
			t.Errorf("%s: a claim that waits at a node that is behind: %+v, %v; want the secret", chain, s, err)
		}
		for name, prepare := range map[string]func(w *ocWorld, lock Found){
			"a refund in a block": func(w *ocWorld, lock Found) { w.refunded(lock); w.node.mine(1) },
			"a refund that waits": func(w *ocWorld, lock Found) { w.refunded(lock) },
			"an unspent output":   func(*ocWorld, Found) {},
		} {
			w, lock := behind(prepare)
			if s, err := w.leg.Spend(bg, w.claimer, lock); !errors.Is(err, otherchain.ErrNodeSyncing) || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
				t.Errorf("%s: %s on a node that is behind: %+v, %v; want no answer about the chain", chain, name, s, err)
			}
		}
		if tip, err := w.leg.Tip(bg, w.side()); !errors.Is(err, otherchain.ErrNodeSyncing) || tip != (Tip{}) {
			t.Errorf("%s: the tip of a node that is behind: %+v, %v", chain, tip, err)
		}
		w.node.behind, w.node.ibd = 0, true
		if tip, err := w.leg.Tip(bg, w.side()); !errors.Is(err, otherchain.ErrNodeSyncing) || tip != (Tip{}) {
			t.Errorf("%s: the tip of a node in its first download: %+v, %v", chain, tip, err)
		}
		w.node.behind, w.node.ibd = 3, false
		unfunded := w.funder
		unfunded.Terms.Initiator.LockHeight++ // a contract nothing funds
		if found, err := w.leg.Find(bg, unfunded, 0); !errors.Is(err, otherchain.ErrNodeSyncing) || errors.Is(err, ErrNoLock) || found != nil {
			t.Errorf("%s: a search of a node that is behind: %v, %v; want no ErrNoLock", chain, found, err)
		}
	}
}

// ocEveryCall asks the leg for each thing it does with a contract, and
// returns the errors by the call's name.
func ocEveryCall(w *ocWorld, c Contract, lock Found, read Tip) map[string]error {
	_, findErr := w.leg.Find(bg, c, ocTip-10)
	_, spendErr := w.leg.Spend(bg, c, lock)
	return map[string]error{
		"Find": findErr, "Spend": spendErr,
		"Audit":       w.leg.Audit(bg, c, lock, 1),
		"Fund":        w.leg.Fund(bg, c, nil, read, w.note),
		"Claim":       w.leg.Claim(bg, c, lock, w.secret, 10, w.note),
		"ClaimPublic": w.leg.ClaimPublic(bg, c, lock, w.secret, w.note),
		"Raise":       w.leg.Raise(bg, c, lock, lock.TxID, w.note),
		"Refund":      w.leg.Refund(bg, c, lock, "", w.note),
	}
}

func TestAnOtherchainLegRefusesALockAndANodeOfAnotherNetwork(t *testing.T) {
	w := newOcWorld(t, otherchain.Bitcoin, LockI)
	lock := w.locked(6)
	read := w.tip()
	asked := func() (n int) {
		for _, count := range w.node.asks {
			n += count
		}
		return n
	}
	before, noted := asked(), len(w.notes)
	for _, side := range []Side{
		{Chain: lockpair.Bitcoin, Network: strings.Repeat("0f", 32)},
		{Chain: lockpair.Litecoin, Network: w.set.Genesis},
		{Chain: lockpair.Soqucoin, Network: w.set.Genesis},
	} {
		if tip, err := w.leg.Tip(bg, side); !errors.Is(err, ErrOtherChain) || tip != (Tip{}) {
			t.Errorf("the tip of %s on %.8s: %+v, %v", side.Chain, side.Network, tip, err)
		}
	}
	elsewhere, named := w.claimer, w.claimer
	elsewhere.Terms.Initiator.Network = strings.Repeat("0f", 32)
	named.Terms.Initiator.Chain = lockpair.Litecoin
	for name, c := range map[string]Contract{
		"lock I named as Litecoin's":    named,
		"lock R, on Soqucoin":           {Terms: w.terms, Lock: LockR, Key: w.claimer.Key},
		"lock I of another network":     elsewhere,
		"a contract that names no lock": {Terms: w.terms, Key: w.claimer.Key},
	} {
		for call, err := range ocEveryCall(w, c, lock, read) {
			if !errors.Is(err, ErrOtherChain) {
				t.Errorf("%s of %s: %v, want ErrOtherChain", call, name, err)
			}
		}
	}
	if asked() != before || len(w.notes) != noted {
		t.Errorf("a refused tip or contract asked the node %d times and noted %d transactions", asked()-before, len(w.notes)-noted)
	}

	// One set of parameters accepts testnet3, testnet4 and signet, and a
	// script is the same bytes on each. A leg of testnet3 whose node is of
	// testnet4 or signet finds, audits, funds and spends nothing, holds
	// nothing and sends it nothing, and so does a leg of Bitcoin whose node is
	// Litecoin's.
	params, err := otherchain.ParamsFor(otherchain.Bitcoin, otherchain.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	hashes := params.GenesisHashes() // testnet3, testnet4, signet
	for name, node := range map[string]*ocNode{
		"a node of testnet4": newOcNode(t, otherchain.Bitcoin, "testnet4", hashes[1]),
		"a node of signet":   newOcNode(t, otherchain.Bitcoin, "signet", hashes[2]),
		"a node of Litecoin": newOcNode(t, otherchain.Litecoin, "test", "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0"),
	} {
		w := newOcWorld(t, otherchain.Bitcoin, LockI)
		w.set.Network, w.set.Genesis, w.set.Node, w.node = otherchain.Testnet, hashes[0], node, node
		if w.leg, err = w.set.Leg(); err != nil {
			t.Fatal(err)
		}
		for _, c := range []*Contract{&w.funder, &w.claimer} {
			c.Terms.Initiator.Network = hashes[0]
		}
		// The node holds a funding of the script at its depth, and its claim.
		funding := w.pays(ocAmount)
		node.mine(6)
		at := Found{TxID: funding.id, Value: ocAmount, Height: ocTip + 1, Block: node.blocks[ocTip+1].hash, Raw: funding.raw}
		side := w.funder.Terms.Initiator.Side
		if tip, err := w.leg.Tip(bg, side); !errors.Is(err, ErrOtherChain) || tip != (Tip{}) {
			t.Errorf("the tip of %s behind a leg of testnet3: %+v, %v", name, tip, err)
		}
		read := Tip{Height: node.tip(), Hash: node.best()}
		for call, err := range ocEveryCall(w, w.claimer, at, read) {
			if !errors.Is(err, ErrOtherChain) {
				t.Errorf("%s on %s behind a leg of testnet3: %v, want ErrOtherChain", call, name, err)
			}
		}
		if err := w.leg.Send(bg, funding.raw); !errors.Is(err, ErrOtherChain) || !errors.Is(err, ErrUnsent) {
			t.Errorf("Send to %s behind a leg of testnet3: %v, want ErrOtherChain and ErrUnsent", name, err)
		}
		if held, err := w.leg.Holds(bg, funding.id, 0); !errors.Is(err, ErrOtherChain) || held {
			t.Errorf("Holds on %s behind a leg of testnet3: %v, %v; want ErrOtherChain", name, held, err)
		}
		if len(w.notes) != 0 || len(node.sent) != 0 || node.asks["sendrawtransaction"] != 0 || node.asks["createrawtransaction"] != 0 {
			t.Errorf("%s: %d transactions noted, %d sent, the wallet asked %d times", name, len(w.notes), len(node.sent), node.asks["createrawtransaction"])
		}
	}
}

func TestAnOtherchainSendThatReachedANodeIsNeverReportedUnsent(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin} {
		for _, answer := range []error{
			errors.New("the reply did not come back"),
			ocRefusal(rpc.CodeVerifyRejected, "the node refused it after a peer was sent it"),
		} {
			w := newOcWorld(t, chain, LockI)
			reached := func(call string, err error) {
				t.Helper()
				if len(w.node.sent) == 0 || len(w.notes) == 0 {
					t.Fatalf("%s on %s reached no node: %v", call, chain, err)
				}
				sent := w.node.sent[len(w.node.sent)-1]
				if err == nil || errors.Is(err, ErrUnsent) || sent != w.last() {
					t.Fatalf("%s on %s, with the node answering %q for a transaction it took: %v; the node holds %.8s", call, chain, answer, err, sent)
				}
			}
			w.node.taken = answer
			reached("Fund", w.leg.Fund(bg, w.funder, nil, w.tip(), w.note))
			w.node.taken = nil
			w.node.mine(otherchain.MinDepth(chain))
			found, err := w.leg.Find(bg, w.funder, ocTip-10)
			if err != nil {
				t.Fatal(err)
			}
			w.node.taken = answer
			reached("Claim", w.leg.Claim(bg, w.claimer, found[0], w.secret, 10, w.note))
			claim := w.raws[w.last()]
			w.node.pool = nil // the node dropped the claim, and takes it again
			if err := w.leg.Send(bg, claim); err == nil || errors.Is(err, ErrUnsent) || len(w.node.pool) != 1 {
				t.Fatalf("Send on %s, with the node answering %q for bytes it took: %v", chain, answer, err)
			}
			w.node.pool = nil
			reached("ClaimPublic", w.leg.ClaimPublic(bg, w.claimer, found[0], w.secret, w.note))
			w.node.taken = nil
			if chain == otherchain.Litecoin { // a child of the claim that waits
				w.node.rate, w.node.taken = "0.00004000", answer
				reached("Raise", w.leg.Raise(bg, w.claimer, found[0], w.last(), w.note))
			}
			w.node.pool = nil
			w.node.mine(ocLock - w.node.tip())
			w.node.taken = answer
			reached("Refund", w.leg.Refund(bg, w.funder, found[0], "", w.note))
		}
	}
}

// The tests below hold what the leg hands on to package otherchain and back.

func TestTheOtherchainLegFindsTheLockThenTheOtherOutputsOfTheAmount(t *testing.T) {
	for _, chain := range ocChains {
		w := newOcWorld(t, chain, LockI)
		w.node.index = true
		low := w.pays(ocAmount - 1) // a lower value placed first is passed over
		w.node.reward = []otherchain.TxOut{{Value: 3 * ocAmount, Script: w.script()}}
		w.node.mine(1) // a block producer pays the script before the lock is funded
		first, second := w.pays(ocAmount), w.pays(ocAmount+5)
		w.node.mine(1)
		w.node.reward = []otherchain.TxOut{{Value: 2 * ocAmount, Script: w.script()}} // a block producer pays the script
		w.node.mine(1)
		w.pays(ocAmount) // one that waits is in no block
		found, err := w.leg.Find(bg, w.claimer, ocTip-10)
		if err != nil || len(found) != 4 {
			t.Fatalf("%s: %+v, %v; want the lock and three others", chain, found, err)
		}
		for i, want := range []struct {
			id     string
			value  int64
			height int64
		}{{first.id, ocAmount, ocTip + 2}, {w.node.blocks[ocTip+1].txs[0].id, 3 * ocAmount, ocTip + 1}, {second.id, ocAmount + 5, ocTip + 2},
			{w.node.blocks[ocTip+3].txs[0].id, 2 * ocAmount, ocTip + 3}} {
			got := found[i]
			if got.TxID != want.id || got.Value != want.value || got.Height != want.height || got.Block != w.node.blocks[want.height].hash {
				t.Errorf("%s: output %d is %+v, want %.8s with %d in block %d", chain, i, got, want.id, want.value, want.height)
			}
			if held, _, _ := w.node.transaction(got.TxID); got.Raw != held.raw || got.Raw == "" {
				t.Errorf("%s: output %d carries %.16s as its bytes, the node holds %.16s", chain, i, got.Raw, held.raw)
			}
		}
		for _, f := range found {
			if f.TxID == low.id {
				t.Errorf("%s: an output below the amount is among the outputs found", chain)
			}
		}
		// A node that prints a transaction without its bytes gives no output a
		// note could hold.
		w.node.bare = true
		if found, err := w.leg.Find(bg, w.claimer, ocTip-10); !errors.Is(err, ErrLeg) || found != nil {
			t.Errorf("%s: outputs printed with no bytes: %+v, %v; want ErrLeg", chain, found, err)
		}
		w.node.bare = false
		unfunded := w.claimer
		unfunded.Terms.Initiator.LockHeight++
		if found, err := w.leg.Find(bg, unfunded, ocTip-10); !errors.Is(err, ErrNoLock) || found != nil {
			t.Errorf("%s: a contract nothing funds: %+v, %v; want ErrNoLock", chain, found, err)
		}
	}
}

func TestTheOtherchainLegHoldsAnOutputAndAuditsAsItsPackage(t *testing.T) {
	w := newOcWorld(t, otherchain.Bitcoin, LockI)
	holds := func(want bool, when string, lock Found) {
		t.Helper()
		if held, err := w.leg.Holds(bg, lock.TxID, lock.Index); err != nil || held != want {
			t.Fatalf("Holds %s: %v, %v; want %v", when, held, err, want)
		}
	}
	if err := w.leg.Fund(bg, w.funder, nil, w.tip(), w.note); err != nil {
		t.Fatal(err)
	}
	waiting := Found{TxID: w.last(), Index: w.indexes[w.last()]}
	holds(true, "of a funding that waits", waiting)
	holds(false, "of another output of it", Found{TxID: waiting.TxID, Index: 7})
	if err := w.leg.Audit(bg, w.claimer, waiting, 1); !errors.Is(err, otherchain.ErrShallow) {
		t.Errorf("the audit of a funding in no block: %v, want ErrShallow", err)
	}
	w.node.mine(5)
	found, err := w.leg.Find(bg, w.claimer, ocTip-10)
	if err != nil {
		t.Fatal(err)
	}
	lock := found[0]
	holds(true, "of a funding in a block", lock)
	if err := w.leg.Audit(bg, w.claimer, lock, 1); !errors.Is(err, otherchain.ErrShallow) {
		t.Errorf("the audit one block below the depth: %v, want ErrShallow", err)
	}
	w.node.mine(1)
	left := ocLock - w.node.tip()
	if err := w.leg.Audit(bg, w.claimer, lock, left); err != nil {
		t.Errorf("the audit at the depth with %d blocks left, asked for %d: %v", left, left, err)
	}
	if err := w.leg.Audit(bg, w.claimer, lock, left+1); !errors.Is(err, otherchain.ErrLockTooNear) {
		t.Errorf("the audit asked for one block more than is left: %v, want ErrLockTooNear", err)
	}
	more := w.claimer
	more.Terms.Initiator.Amount++
	if err := w.leg.Audit(bg, more, lock, 1); !errors.Is(err, otherchain.ErrWrongScript) && !errors.Is(err, otherchain.ErrAmount) {
		t.Errorf("the audit under terms of a base unit more: %v", err)
	}
	w.claimed(lock)
	holds(false, "once a claim waits", lock)
	if err := w.leg.Audit(bg, w.claimer, lock, 1); !errors.Is(err, otherchain.ErrSpent) {
		t.Errorf("the audit of an output a waiting claim spends: %v, want ErrSpent", err)
	}
	if hash, err := w.leg.KeyHash(bg); !errors.Is(err, ErrLeg) || hash != nil {
		t.Errorf("the key hash of a leg whose key is the record's: %x, %v", hash, err)
	}
}

func TestTheOtherchainLegWantsItsSettings(t *testing.T) {
	w := newOcWorld(t, otherchain.Litecoin, LockI)
	for name, edit := range map[string]func(*Otherchain){
		"no node":                           func(o *Otherchain) { o.Node = nil },
		"a chain the package does not know": func(o *Otherchain) { o.Chain = "soqucoin" },
		"no network":                        func(o *Otherchain) { o.Network = "" },
		"the genesis hash of Bitcoin":       func(o *Otherchain) { o.Genesis = bitcoinRegtest },
		"no genesis hash":                   func(o *Otherchain) { o.Genesis = "" },
		"a negative rate":                   func(o *Otherchain) { o.FeePerKB = -1 },
		"a negative limit":                  func(o *Otherchain) { o.Limit = -1 },
	} {
		set := w.set
		edit(&set)
		if leg, err := set.Leg(); !errors.Is(err, ErrSettings) || leg != nil {
			t.Errorf("settings with %s: %v, %v; want ErrSettings", name, leg, err)
		}
	}
	leg, err := w.set.Leg()
	if err != nil || leg.(timed).limit != DefaultLimit {
		t.Fatalf("settings with no limit: %+v, %v; want the default", leg, err)
	}
	// A lock height or a key hash the package's types would read as another
	// value is refused before it is converted.
	for name, edit := range map[string]func(*Lock){
		"a lock height of zero":         func(l *Lock) { l.LockHeight = 0 },
		"a lock height above 32 bits":   func(l *Lock) { l.LockHeight = 1<<32 + ocLock },
		"a claim key hash of 32 bytes":  func(l *Lock) { l.ClaimKeyHash = fill(1, 32) },
		"a refund key hash of 19 bytes": func(l *Lock) { l.RefundKeyHash = fill(1, 19) },
		"a refund key hash of 32 bytes": func(l *Lock) { l.RefundKeyHash = fill(1, 32) },
	} {
		c := w.claimer
		edit(&c.Terms.Initiator)
		if err := leg.Audit(bg, c, Found{TxID: strings.Repeat("ab", 32)}, 1); !errors.Is(err, ErrLeg) {
			t.Errorf("a contract with %s: %v, want ErrLeg", name, err)
		}
	}
	keyless := w.claimer
	keyless.Key = nil
	at := Found{TxID: strings.Repeat("ab", 32)}
	for call, err := range map[string]error{
		"Claim":       leg.Claim(bg, keyless, at, w.secret, 10, w.note),
		"ClaimPublic": leg.ClaimPublic(bg, keyless, at, w.secret, w.note),
		"Raise":       leg.Raise(bg, keyless, at, at.TxID, w.note),
		"Refund":      leg.Refund(bg, keyless, at, "", w.note),
	} {
		if !errors.Is(err, ErrLeg) || !errors.Is(err, ErrUnsent) {
			t.Errorf("%s with no key in the contract: %v, want ErrLeg and ErrUnsent", call, err)
		}
	}
	if fmt.Sprint(len(w.node.sent), len(w.notes)) != "0 0" {
		t.Errorf("refused contracts sent %d transactions and noted %d", len(w.node.sent), len(w.notes))
	}
}

func TestTheOtherchainLegFundsWithTheNoteFirstAndByTheLocksRole(t *testing.T) {
	for _, chain := range ocChains {
		for _, which := range []Which{LockI, LockR} {
			w := newOcWorld(t, chain, which)
			w.inNote = func() {
				if len(w.node.sent) != 0 {
					t.Errorf("%s: the funding reached the node before the note held it", chain)
				}
			}
			if err := w.leg.Fund(bg, w.funder, w.pair(), w.tip(), w.note); err != nil || len(w.notes) != 1 || len(w.node.sent) != 1 {
				t.Fatalf("%s, lock %d: Fund: %v; noted %d, sent %d", chain, which, err, len(w.notes), len(w.node.sent))
			}
			id := w.last()
			held, _, _ := w.node.transaction(id)
			if id != w.node.sent[0] || held == nil || held.raw != w.raws[id] || w.indexes[id] != 1 {
				t.Fatalf("%s: the note holds %.8s at index %d, the node %v", chain, id, w.indexes[id], w.node.sent)
			}
			if out := held.tx.Outputs[1]; out.Value != ocAmount || string(out.Script) != string(w.script()) {
				t.Errorf("%s: the funding pays %d to %x, want the amount to the lock's script", chain, out.Value, out.Script)
			}
			// The role is the contract's. Lock R with no lock I, and lock I
			// with one, ask the wallet for nothing.
			w = newOcWorld(t, chain, which)
			wrong := (&ocWorld{funder: Contract{Lock: 3 - which}}).pair()
			if err := w.leg.Fund(bg, w.funder, wrong, w.tip(), w.note); !errors.Is(err, ErrLeg) || !errors.Is(err, ErrUnsent) || w.node.asks["listsinceblock"]+w.node.asks["createrawtransaction"] != 0 {
				t.Errorf("%s: a funding of lock %d with the pair of the other role: %v", chain, which, err)
			}
		}
	}
	w := newOcWorld(t, otherchain.Bitcoin, LockR)
	pair := w.pair()
	pair.LockHeight = pair.Tip + 150 // lock I ends before lock R
	if err := w.leg.Fund(bg, w.funder, pair, w.tip(), w.note); !errors.Is(err, lockpair.ErrPair) || !errors.Is(err, ErrUnsent) || w.node.asks["createrawtransaction"] != 0 {
		t.Errorf("Fund under a pair that does not hold: %v", err)
	}
	// A lock nearer its height than the depth and a block is funded by no one.
	w = newOcWorld(t, otherchain.Bitcoin, LockI)
	w.node.mine(ocLock - 6 - w.node.tip())
	if err := w.leg.Fund(bg, w.funder, nil, w.tip(), w.note); !errors.Is(err, otherchain.ErrLockTooNear) || !errors.Is(err, ErrUnsent) || len(w.notes) != 0 {
		t.Errorf("Fund with the depth and no block left before the lock height: %v", err)
	}
}

func TestTheOtherchainLegFundsNothingWhileAFundingWaits(t *testing.T) {
	filled := func(w *ocWorld, entries int) {
		for ; entries > 0; entries-- {
			w.node.coins++
			w.node.pool = append(w.node.pool, w.node.made(&otherchain.Tx{Version: 2, Outputs: []otherchain.TxOut{{Value: 1, Script: []byte{0x51}}},
				Inputs: []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: fmt.Sprintf("%064x", 0xf0000+w.node.coins)}, Sequence: 0xffffffff}}}))
		}
	}
	own := func(w *ocWorld) {
		if err := w.leg.Fund(bg, w.funder, w.pair(), w.tip(), w.note); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name    string
		prepare func(w *ocWorld)
		waits   bool
	}{
		{"a transaction of another wallet that pays the script waits in the mempool", func(w *ocWorld) { w.pays(ocAmount) }, true},
		{"one that pays the script a single base unit waits", func(w *ocWorld) { w.pays(1) }, true},
		{"the wallet's own funding waits in the mempool", own, true},
		{"the wallet holds a funding that the mempool dropped", func(w *ocWorld) { own(w); w.node.pool = nil }, true},
		{"the mempool holds more entries than are read", func(w *ocWorld) { filled(w, mempoolRead+1) }, true},
		{"the mempool lists an entry the node serves no more", func(w *ocWorld) { w.node.ghosts = []string{strings.Repeat("ab", 32)} }, false},
		{"the wallet gives no answer", func(w *ocWorld) { w.node.fail["listsinceblock"] = errScripted }, false},
		{"the mempool gives no answer", func(w *ocWorld) { w.node.fail["getrawmempool"] = errScripted }, false},
	}
	for _, chain := range ocChains {
		for _, which := range []Which{LockI, LockR} {
			for _, c := range cases {
				if c.name == "the mempool holds more entries than are read" && chain != otherchain.Litecoin {
					continue // 5,001 entries once
				}
				w := newOcWorld(t, chain, which)
				c.prepare(w)
				built, sent, noted := w.node.asks["createrawtransaction"], len(w.node.sent), len(w.notes)
				err := w.leg.Fund(bg, w.funder, w.pair(), w.tip(), w.note)
				if err == nil || !errors.Is(err, ErrUnsent) || errors.Is(err, ErrFundingWaits) != c.waits {
					t.Errorf("%s, lock %d: Fund while %s: %v", chain, which, c.name, err)
				}
				if w.node.asks["createrawtransaction"] != built || len(w.node.sent) != sent || len(w.notes) != noted {
					t.Errorf("%s, lock %d: while %s the wallet built a transaction, or one was noted or sent", chain, which, c.name)
				}
			}
		}
	}
	// A mempool of as many entries as are read, none of which pays the
	// script, holds no funding back.
	w := newOcWorld(t, otherchain.Litecoin, LockI)
	filled(w, mempoolRead)
	if err := w.leg.Fund(bg, w.funder, nil, w.tip(), w.note); err != nil || len(w.node.sent) != 1 {
		t.Errorf("Fund beside %d entries that pay other scripts: %v", mempoolRead, err)
	}
}

func TestTheOtherchainLegFundsNothingOnceABlockFollowedTheSearch(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(w *ocWorld, read *Tip)
		moved   bool
	}{
		// The cell of the window: a funding that waited at the machine's
		// search is in a block by the time the leg reads what waits.
		{"a funding of another wallet is mined as the mempool is asked", func(w *ocWorld, _ *Tip) {
			w.pays(ocAmount)
			w.node.hook["getrawmempool"] = func() { w.node.mine(1) }
		}, true},
		{"it is mined as the wallet is asked", func(w *ocWorld, _ *Tip) {
			w.pays(ocAmount)
			w.node.hook["listsinceblock"] = func() { w.node.mine(1) }
		}, true},
		{"another block stands at the height of the search", func(w *ocWorld, _ *Tip) { w.node.replace(w.node.tip()) }, true},
		{"the tip handed over is of the block before", func(w *ocWorld, read *Tip) { w.node.mine(1) }, true},
		{"the tip handed over has no hash", func(w *ocWorld, read *Tip) { read.Hash = "" }, true},
		{"the tip has no hash and the node gives none either", func(w *ocWorld, read *Tip) { read.Hash, w.node.nohash = "", true }, true},
		{"the node gives no hash", func(w *ocWorld, _ *Tip) { w.node.nohash = true }, true},
		{"the node gives no answer for its tip", func(w *ocWorld, _ *Tip) { w.node.fail["getbestblockhash"] = errScripted }, false},
	}
	for _, chain := range ocChains {
		for _, which := range []Which{LockI, LockR} {
			for _, c := range cases {
				w := newOcWorld(t, chain, which)
				read := w.tip()
				c.prepare(w, &read)
				err := w.leg.Fund(bg, w.funder, w.pair(), read, w.note)
				if err == nil || !errors.Is(err, ErrUnsent) || errors.Is(err, otherchain.ErrTipMoved) != c.moved {
					t.Errorf("%s, lock %d: Fund when %s: %v", chain, which, c.name, err)
				}
				if w.node.asks["createrawtransaction"] != 0 || len(w.node.sent) != 0 || len(w.notes) != 0 {
					t.Errorf("%s, lock %d: when %s the wallet built a second funding", chain, which, c.name)
				}
				if read.Hash == "" && w.node.asks["listsinceblock"] != 0 {
					t.Errorf("%s, lock %d: when %s the wallet was asked what it holds since no block", chain, which, c.name)
				}
			}
			// The wallet's own funding that a block took before the wallet was
			// asked is listed there: it has fewer confirmations than the tip
			// of the search.
			w := newOcWorld(t, chain, which)
			read := w.tip()
			if err := w.leg.Fund(bg, w.funder, w.pair(), read, w.note); err != nil {
				t.Fatal(err)
			}
			w.node.mine(1)
			w.node.fail["getbestblockhash"] = errors.New("the tip is not reached")
			if err := w.leg.Fund(bg, w.funder, w.pair(), read, w.note); !errors.Is(err, ErrFundingWaits) || !errors.Is(err, ErrUnsent) {
				t.Errorf("%s, lock %d: Fund with the wallet's funding one block deep: %v", chain, which, err)
			}
			// A block that comes once the wallet, the mempool and the tip were
			// read is of no account: all three were read on one chain.
			w = newOcWorld(t, chain, which)
			w.node.hook["createrawtransaction"] = func() { w.node.mine(1) }
			if err := w.leg.Fund(bg, w.funder, w.pair(), w.tip(), w.note); err != nil || len(w.node.sent) != 1 {
				t.Errorf("%s, lock %d: Fund with a block after the reads: %v", chain, which, err)
			}
		}
	}
}

func TestTheOtherchainLegSendsBytesANodeHoldsWithNoError(t *testing.T) {
	w := newOcWorld(t, otherchain.Litecoin, LockI)
	lock := w.locked(12)
	asked := func() int { return w.node.asks["sendrawtransaction"] }
	send := func(what, raw string) {
		t.Helper()
		before, held := asked(), len(w.node.pool)
		if err := w.leg.Send(bg, raw); err != nil || asked() != before+1 || len(w.node.pool) != held {
			t.Fatalf("Send of %s: %v; the node was asked %d times and its mempool grew by %d", what, err, asked()-before, len(w.node.pool)-held)
		}
	}
	send("a funding in a block with its output unspent", w.raws[lock.TxID])
	claim := w.raws[w.claimed(lock)]
	send("a claim that waits", claim)
	w.node.mine(1)
	send("a claim in a block with its output unspent", claim)
	// A raise spends the claim's one output: in a block with every output
	// spent, a node serves the claim only from a transaction index.
	spent := w.node.parsed(claim)
	w.node.pool = append(w.node.pool, w.node.made(&otherchain.Tx{Version: 2, Outputs: []otherchain.TxOut{{Value: 1, Script: []byte{0x51}}},
		Inputs: []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: spent.id}, ScriptSig: []byte{1, 0x51}, Sequence: 0xffffffff}}}))
	w.node.mine(1)
	var refusal *rpc.Error
	if err := w.leg.Send(bg, claim); !errors.As(err, &refusal) || refusal.Code != rpc.CodeVerifyError || errors.Is(err, ErrUnsent) {
		t.Errorf("Send of a claim with every output spent, to a node with no index: %v; want the node's refusal", err)
	}
	w.node.index = true
	send("a claim with every output spent that the node serves from a block", claim)
	// Bytes whose inputs another transaction spent are served from no block.
	w.node.mine(ocLock - w.node.tip())
	params, l, key, payTo := w.spendOf(w.funder, lock)
	late, err := otherchain.BuildRefund(params, l, key, payTo, 2_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.leg.Send(bg, w.node.made(late).raw); !errors.As(err, &refusal) || errors.Is(err, ErrUnsent) {
		t.Errorf("Send of a refund of an output a block spent: %v; want the node's refusal", err)
	}
	// What is no transaction is not sent.
	before := asked()
	for _, raw := range []string{"", "zz", "00", claim[:len(claim)-2]} {
		if err := w.leg.Send(bg, raw); !errors.Is(err, ErrUnsent) || asked() != before {
			t.Errorf("Send of %.12q: %v, want ErrUnsent and no call of the node", raw, err)
		}
	}
	// A node that names another transaction for the bytes it took.
	w = newOcWorld(t, otherchain.Bitcoin, LockI)
	w.inNote = func() { w.node.alias = strings.Repeat("cd", 32) }
	w.noteErr = errScripted
	_ = w.leg.Fund(bg, w.funder, nil, w.tip(), func(_ string, _ uint32, raw string) error { w.raws["funding"] = raw; return w.note("", 0, raw) })
	if err := w.leg.Send(bg, w.raws["funding"]); !errors.Is(err, ErrLeg) || errors.Is(err, ErrUnsent) || len(w.node.pool) != 1 {
		t.Errorf("Send to a node that answers with another identifier: %v", err)
	}
}

func TestTheOtherchainLegClaimsInsideItsMarginAndAfterTheNoteToo(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin} {
		depth, inclusion := otherchain.MinDepth(chain), lockpair.MinInclusion(lockpair.Chain(chain))
		w := newOcWorld(t, chain, LockI)
		lock := w.locked(depth)
		w.node.mine(ocLock - (depth + inclusion) - w.node.tip()) // the last tip the margin allows
		noted := len(w.notes)
		// The inclusion is the caller's: a block more of it is not left here.
		if err := w.leg.Claim(bg, w.claimer, lock, w.secret, inclusion+1, w.note); !errors.Is(err, otherchain.ErrLockTooNear) || !errors.Is(err, ErrUnsent) || len(w.notes) != noted {
			t.Fatalf("%s: a claim that asks for a block more than is left: %v", chain, err)
		}
		// A block arrives while the note runs: the claim is in the record and
		// goes to no node.
		w.inNote = func() { w.node.mine(1) }
		err := w.leg.Claim(bg, w.claimer, lock, w.secret, inclusion, w.note)
		if !errors.Is(err, otherchain.ErrLockTooNear) || !errors.Is(err, ErrUnsent) || len(w.notes) != noted+1 || w.node.asks["sendrawtransaction"] != 1 {
			t.Fatalf("%s: a claim with a block inside its note: %v; noted %d, broadcasts asked %d", chain, err, len(w.notes)-noted, w.node.asks["sendrawtransaction"]-1)
		}
		if signed := w.raws[w.last()]; !strings.Contains(signed, fmt.Sprintf("%x", w.secret)) || w.indexes[w.last()] != 0 {
			t.Errorf("%s: the note of the claim holds no secret, or an index of %d", chain, w.indexes[w.last()])
		}
		// Inside the margin nothing is signed: the first read refuses.
		if err := w.leg.Claim(bg, w.claimer, lock, w.secret, inclusion, w.note); !errors.Is(err, otherchain.ErrLockTooNear) || !errors.Is(err, ErrUnsent) || len(w.notes) != noted+1 {
			t.Errorf("%s: a claim inside the margin: %v; noted %d", chain, err, len(w.notes)-noted)
		}
		// With a secret a chain shows, the claim goes there and at the height.
		for _, left := range []int64{depth + inclusion - 1, 0} {
			w.node.pool = nil // the claim before reached no block
			w.node.mine(ocLock - left - w.node.tip())
			if err := w.leg.ClaimPublic(bg, w.claimer, lock, w.secret, w.note); err != nil || len(w.node.pool) != 1 || w.node.pool[0].id != w.last() {
				t.Errorf("%s: a public claim %d blocks before the lock height: %v", chain, left, err)
			}
		}
		if out := w.node.pool[0].tx.Outputs; len(out) != 1 || fmt.Sprintf("%x", out[0].Script) != fmt.Sprintf("76a914%x88ac", w.claimer.Terms.Initiator.ClaimKeyHash) {
			t.Errorf("%s: the claim pays %x, want the key-hash script of the claim key", chain, out[0].Script)
		}
	}
	// A note that refuses, and a call whose time is over inside its note,
	// send nothing and say so.
	for name, inNote := range map[string]func(w *ocWorld, cancel func()){
		"a note that refuses":                  func(w *ocWorld, _ func()) { w.noteErr = errScripted },
		"a call that ends while its note runs": func(_ *ocWorld, cancel func()) { cancel() },
	} {
		w := newOcWorld(t, otherchain.Bitcoin, LockI)
		lock := w.locked(6)
		ctx, cancel := context.WithCancel(bg)
		w.inNote = func() { inNote(w, cancel) }
		if err := w.leg.Claim(ctx, w.claimer, lock, w.secret, 3, w.note); !errors.Is(err, ErrUnsent) || len(w.node.sent) != 1 {
			t.Errorf("a claim with %s: %v; the node took %d transactions after the funding", name, err, len(w.node.sent)-1)
		}
		cancel()
	}
}

func TestTheOtherchainLegRaisesTheClaimByItsNewestTransaction(t *testing.T) {
	// The node's estimate, as a multiple of the rate the leg claims at.
	estimate := func(w *ocWorld, times int64) { w.node.rate = string(ocCoins(times * w.set.FeePerKB)) }
	unraised := func(w *ocWorld, lock Found, waiting, when string, want error) {
		t.Helper()
		sent, noted := len(w.node.sent), len(w.notes)
		err := w.leg.Raise(bg, w.claimer, lock, waiting, w.note)
		if !errors.Is(err, ErrUnsent) || (want != nil && !errors.Is(err, want)) || len(w.node.sent) != sent || len(w.notes) != noted {
			t.Fatalf("%s: a raise %s: %v, want %v and nothing noted or sent", w.set.Chain, when, err, want)
		}
	}
	// A raise pays the node's estimate and not the leg's own rate, which the
	// claim pays already. On Litecoin and Dogecoin it is a child that spends
	// the transaction named as waiting, and the next spends that child.
	for _, chain := range []otherchain.Chain{otherchain.Litecoin, otherchain.Dogecoin} {
		w := newOcWorld(t, chain, LockI)
		lock := w.locked(otherchain.MinDepth(chain))
		newest := w.claimed(lock)
		unraised(w, lock, newest, "at a node that gives no estimate", otherchain.ErrEstimate)
		estimate(w, 1)
		unraised(w, lock, newest, "at the rate the claim pays", otherchain.ErrRaised)
		for round := int64(1); round <= 2; round++ {
			estimate(w, 2*round)
			if err := w.leg.Raise(bg, w.claimer, lock, newest, w.note); err != nil {
				t.Fatalf("%s: raise %d: %v", chain, round, err)
			}
			child, height, _ := w.node.transaction(w.last())
			if child == nil || height != 0 || len(child.tx.Inputs) != 1 || child.tx.Inputs[0].Prev != (otherchain.OutPoint{TxID: newest}) || child.raw != w.raws[child.id] {
				t.Fatalf("%s: raise %d does not spend %.8s, the transaction named as waiting", chain, round, newest)
			}
			newest = child.id
		}
		estimate(w, 8)
		unraised(w, lock, lock.TxID, "of the funding", nil)
		w.node.pool = nil
		unraised(w, lock, newest, "of a transaction the node dropped", otherchain.ErrNotWaiting)
	}
	// On Bitcoin the claim is signed again and takes the place of the one before.
	w := newOcWorld(t, otherchain.Bitcoin, LockI)
	lock := w.locked(6)
	first := w.claimed(lock)
	unraised(w, lock, first, "at a node that gives no estimate", otherchain.ErrEstimate)
	estimate(w, 10)
	if err := w.leg.Raise(bg, w.claimer, lock, first, w.note); err != nil {
		t.Fatalf("a raise on Bitcoin: %v", err)
	}
	if second := w.last(); second == first || len(w.node.pool) != 1 || w.node.pool[0].id != second || !spendsOut(w.node.pool[0], lock.TxID, lock.Index) {
		t.Errorf("a raise on Bitcoin left %d transactions at the node, want the claim signed again alone", len(w.node.pool))
	}
}

func TestTheOtherchainLegRefundsThroughItsPackageEveryTime(t *testing.T) {
	for _, chain := range ocChains {
		w := newOcWorld(t, chain, LockI)
		lock := w.locked(otherchain.MinDepth(chain))
		w.node.mine(ocLock - 1 - w.node.tip())
		if err := w.leg.Refund(bg, w.funder, lock, "", w.note); !errors.Is(err, otherchain.ErrLocked) || !errors.Is(err, ErrUnsent) || len(w.notes) != 1 {
			t.Fatalf("%s: a refund one block below the lock height: %v", chain, err)
		}
		w.inNote = func() {
			if len(w.node.pool) != 0 {
				t.Errorf("%s: the refund reached the node before the note held it", chain)
			}
		}
		first := w.refunded(lock)
		held := w.node.pool[0]
		if held.id != first || held.raw != w.raws[first] || !spendsOut(held, lock.TxID, lock.Index) || int64(held.tx.LockTime) != ocLock ||
			fmt.Sprintf("%x", held.tx.Outputs[0].Script) != fmt.Sprintf("76a914%x88ac", w.funder.Terms.Initiator.RefundKeyHash) {
			t.Fatalf("%s: the refund at the node is not the one noted, to the refund key, from the lock height", chain)
		}
		// A refund again is signed again: the bytes of the one before go nowhere.
		asked := w.node.asks["sendrawtransaction"]
		err := w.at(3*w.set.FeePerKB).Refund(bg, w.funder, lock, w.raws[first], w.note)
		second := w.last()
		if second == first || w.node.asks["sendrawtransaction"] != asked+1 {
			t.Fatalf("%s: a refund again: %v; signed %v, broadcasts asked %d", chain, err, second != first, w.node.asks["sendrawtransaction"]-asked)
		}
		if replaces := chain != otherchain.Litecoin; replaces != (err == nil) || replaces != (w.node.pool[0].id == second) || errors.Is(err, ErrUnsent) {
			t.Errorf("%s: a refund again at a higher rate: %v; the node holds %.8s", chain, err, w.node.pool[0].id)
		}
	}
}

// On Bitcoin a refund sent as it is takes the place of a claim that waits,
// and the secret that claim shows is how the party claims the other lock. A
// claim that reaches the node while the note of the refund runs is asked for
// once the note returned, and the recorded refund goes nowhere, then or on a
// later call that is handed it as the refund before.
func TestTheOtherchainLegSendsNoRefundOverAClaimThatWaits(t *testing.T) {
	w := newOcWorld(t, otherchain.Bitcoin, LockI)
	lock := w.locked(6)
	w.node.mine(ocLock - w.node.tip())
	params, l, key, payTo := w.spendOf(w.claimer, lock)
	built, err := otherchain.BuildClaim(params, l, w.secret, key, payTo, 2_000)
	if err != nil {
		t.Fatal(err)
	}
	claim := w.node.made(built)
	w.inNote = func() { w.node.pool = append(w.node.pool, claim) }
	err = w.leg.Refund(bg, w.funder, lock, "", w.note)
	if !errors.Is(err, otherchain.ErrClaimWaiting) || !errors.Is(err, ErrUnsent) || len(w.notes) != 2 || w.node.asks["sendrawtransaction"] != 1 {
		t.Fatalf("a refund with a claim that arrived inside its note: %v; noted %d, broadcasts asked %d", err, len(w.notes)-1, w.node.asks["sendrawtransaction"]-1)
	}
	recorded := w.raws[w.last()]
	err = w.leg.Refund(bg, w.funder, lock, recorded, w.note)
	if !errors.Is(err, otherchain.ErrClaimWaiting) || !errors.Is(err, ErrUnsent) || len(w.notes) != 2 || w.node.asks["sendrawtransaction"] != 1 {
		t.Fatalf("a refund again, handed the recorded refund, while the claim waits: %v; noted %d, broadcasts asked %d", err, len(w.notes)-1, w.node.asks["sendrawtransaction"]-1)
	}
	if len(w.node.pool) != 1 || w.node.pool[0] != claim {
		t.Fatalf("the node holds %d transactions, want the claim alone", len(w.node.pool))
	}
	if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.TxID != claim.id || s.Secret == nil || *s.Secret != w.secret {
		t.Errorf("the spend of the lock once the refund was held back: %+v, %v; want the claim's secret", s, err)
	}
}

func TestTheOtherchainLegReadsTheSpendOfAnOutput(t *testing.T) {
	for _, chain := range ocChains {
		fresh := func() (*ocWorld, Found) {
			w := newOcWorld(t, chain, LockI)
			w.node.index = true
			return w, w.locked(otherchain.MinDepth(chain))
		}
		w, lock := fresh()
		if s, err := w.leg.Spend(bg, w.claimer, lock); !errors.Is(err, ErrNoSpend) || s != (Spent{}) {
			t.Errorf("%s: an unspent output: %+v, %v; want ErrNoSpend", chain, s, err)
		}
		if kept := len(w.leg.(timed).leg.(*other).seen); kept != 0 {
			t.Errorf("%s: the leg keeps mempool entries for %d locks whose output stands", chain, kept)
		}
		claim := w.claimed(lock)
		if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret || s.Height != 0 || s.Block != "" {
			t.Errorf("%s: a claim that waits: %+v, %v", chain, s, err)
		}
		// A spend the node prints with a signature script that ends inside a
		// push may be a claim: it is an error and never a spend with no secret.
		w.node.garbled = claim
		if s, err := w.leg.Spend(bg, w.funder, lock); err == nil || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
			t.Errorf("%s: a waiting claim printed with a script that cannot be read: %+v, %v; want an error", chain, s, err)
		}
		w.node.mine(1)
		if s, err := w.leg.Spend(bg, w.funder, lock); err == nil || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
			t.Errorf("%s: a claim in a block printed with a script that cannot be read: %+v, %v; want an error", chain, s, err)
		}
		// A block the node pruned is an error of the read, and no refund.
		w.node.garbled, w.node.pruned = "", w.node.tip()
		if s, err := w.leg.Spend(bg, w.funder, lock); err == nil || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
			t.Errorf("%s: a claim in a block the node pruned: %+v, %v; want an error", chain, s, err)
		}
		// An output that no block of the read spends and the node does not
		// hold: the answer is the package's error.
		w.node.pruned = 0
		after := lock
		after.Height = w.node.tip() + 1
		if s, err := w.leg.Spend(bg, w.funder, after); !errors.Is(err, otherchain.ErrSpent) || s != (Spent{}) {
			t.Errorf("%s: an output spent below the height of the read: %+v, %v; want ErrSpent", chain, s, err)
		}

		w, lock = fresh()
		refund := w.refunded(lock)
		if s, err := w.leg.Spend(bg, w.claimer, lock); err != nil || s != (Spent{TxID: refund, Branch: BranchRefund}) {
			t.Errorf("%s: a refund that waits: %+v, %v", chain, s, err)
		}
		w.node.mine(1)
		at := w.node.tip()
		if s, err := w.leg.Spend(bg, w.claimer, lock); err != nil || s != (Spent{TxID: refund, Height: at, Block: w.node.blocks[at].hash, Branch: BranchRefund}) {
			t.Errorf("%s: a refund in block %d: %+v, %v", chain, at, s, err)
		}
	}
}

// A mempool with more entries than one call reads is read over several: the
// leg keeps what it read for a lock, so a claim behind 5,000 entries of
// anyone's making is found on the next pass and fails none for ever.
func TestTheOtherchainLegReadsALargeMempoolOverSeveralCalls(t *testing.T) {
	w := newOcWorld(t, otherchain.Litecoin, LockI)
	lock := w.locked(12)
	for i := 0; i < 5_000; i++ {
		w.node.pool = append(w.node.pool, w.node.made(&otherchain.Tx{Version: 2, Outputs: []otherchain.TxOut{{Value: 1, Script: []byte{0x51}}},
			Inputs: []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: fmt.Sprintf("%064x", 0xf0000+i)}, Sequence: 0xffffffff}}}))
	}
	claim := w.claimed(lock)
	if s, err := w.leg.Spend(bg, w.funder, lock); !errors.Is(err, otherchain.ErrMempoolUnread) || s != (Spent{}) {
		t.Fatalf("a claim behind 5,000 entries, the first call: %+v, %v; want ErrMempoolUnread", s, err)
	}
	read := w.node.asks["getrawtransaction"]
	if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret {
		t.Fatalf("the second call: %+v, %v; want the claim's secret", s, err)
	}
	if again := w.node.asks["getrawtransaction"] - read; again != 1 {
		t.Errorf("the second call read %d entries, want the one left unread", again)
	}
	// Once a block holds the spend, the leg keeps nothing for the lock.
	l := w.leg.(timed).leg.(*other)
	if len(l.seen) != 1 {
		t.Fatalf("the leg keeps the entries read for %d locks, want 1", len(l.seen))
	}
	w.node.mine(1)
	if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.Height != w.node.tip() || len(l.seen) != 0 {
		t.Errorf("the claim in a block: %+v, %v; the leg keeps entries for %d locks", s, err, len(l.seen))
	}
}

func TestTheOtherchainLegEndsACallToANodeThatNeverAnswers(t *testing.T) {
	w := newOcWorld(t, otherchain.Bitcoin, LockI)
	lock := w.locked(6)
	w.set.Limit = 20 * time.Millisecond
	leg := w.at(w.set.FeePerKB)
	w.node.stall = true
	start := time.Now()
	_, tipErr := leg.Tip(bg, w.side())
	_, spendErr := leg.Spend(bg, w.funder, lock)
	claimErr := leg.Claim(bg, w.claimer, lock, w.secret, 3, w.note)
	if !errors.Is(tipErr, context.DeadlineExceeded) || !errors.Is(spendErr, context.DeadlineExceeded) || !errors.Is(claimErr, context.DeadlineExceeded) || !errors.Is(claimErr, ErrUnsent) {
		t.Errorf("calls of a node that never answers: %v, %v, %v", tipErr, spendErr, claimErr)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("three calls took %v under a limit of %v each", took, w.set.Limit)
	}
}

// A claim that the package refuses at its second read is in the record,
// which the note wrote, and at no node. The initiator's next pass finds it
// there. It sends those bytes as they are, and only once its own checks of
// lock R pass again, the depth and the inclusion left before the lock height
// among them: a refusal for a block that came inside the note leaves the
// claim unsent for good, and one for a read that failed sends it a pass later.
func TestAClaimRefusedAfterItsRecordIsSentOnlyWhileTheMarginHolds(t *testing.T) {
	for _, late := range []bool{true, false} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Bitcoin)
		node := newOcNode(t, otherchain.Bitcoin, "regtest", bitcoinRegtest)
		leg, err := Otherchain{Node: node, Chain: otherchain.Bitcoin, Network: otherchain.Regtest, Genesis: bitcoinRegtest, FeePerKB: 2_000}.Leg()
		if err != nil {
			t.Fatal(err)
		}
		b.m.R.Leg = leg
		b.locked()
		w := &ocWorld{t: t, node: node, leg: leg, funder: Contract{Terms: b.terms, Lock: LockR}}
		w.pays(b.terms.Responder.Amount)
		node.mine(b.m.R.Depth)
		// The last tip at which the depth and the inclusion are left.
		node.mine(b.terms.Responder.LockHeight - (b.m.R.Depth + b.m.R.Inclusion) - node.tip())
		node.each = func(string) {
			if len(b.rec().Claims) == 0 {
				return
			}
			node.each = nil // the first call of the second read
			if late {
				node.mine(1)
			} else {
				node.fail["gettxout"] = errScripted
			}
		}
		state, err := b.m.Step(bg, b.id)
		r := b.rec()
		if state != StateClaiming || !errors.Is(err, ErrUnsent) || errors.Is(err, otherchain.ErrLockTooNear) != late || len(r.Claims) != 1 ||
			r.last(LockR, EntryClaim) == nil || r.last(LockR, EntrySecretSeen) != nil || node.asks["sendrawtransaction"] != 0 {
			t.Fatalf("late %v: the pass of the claim: %q, %v; claims %d, broadcasts asked %d", late, state, err, len(r.Claims), node.asks["sendrawtransaction"])
		}
		claim := r.last(LockR, EntryClaim).TxID
		delete(node.fail, "gettxout")
		state, err = b.m.Step(bg, b.id)
		r = b.rec()
		if late {
			// The margin is gone: the secret is shown to no node on this pass
			// or a later one.
			for pass := 0; pass < 3; pass++ {
				if err != nil || node.asks["sendrawtransaction"] != 0 || len(node.pool) != 0 || r.last(LockR, EntrySecretSeen) != nil || len(r.Claims) != 1 {
					t.Fatalf("a pass after the margin went: %q, %v; broadcasts asked %d", state, err, node.asks["sendrawtransaction"])
				}
				node.mine(1)
				state, err = b.m.Step(bg, b.id)
				r = b.rec()
			}
			continue
		}
		if state != StateClaiming || err != nil || len(node.pool) != 1 || node.pool[0].id != claim || node.pool[0].raw != r.Claims[claim] ||
			r.last(LockR, EntrySecretSeen) == nil || len(r.Claims) != 1 {
			t.Fatalf("the pass after a read that failed: %q, %v; the node holds %d transactions", state, err, len(node.pool))
		}
	}
}
