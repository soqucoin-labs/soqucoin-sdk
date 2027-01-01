// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// A leg's answers are held to the chain. The first four tests give the leg a
// node whose answer is not true of it: a block that left the chain, a node
// that is behind, another network, and a send the node took and reported lost.

var bg = context.Background()

func TestASpendWithTheSecretNamesNoBlockThatLeftTheChain(t *testing.T) {
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	claim := w.claimed(lock)
	w.node.mine(1)
	at := w.node.tip()
	s, err := w.payer.Spend(bg, w.contract, lock)
	if err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret || s.Height != at || s.Block != w.node.blocks[at].hash {
		t.Fatalf("the claim in block %d: %+v, %v", at, s, err)
	}
	// The block leaves the chain while the spend is read from it.
	w.node.read = func(height int64) {
		if height == at {
			w.node.read = nil
			w.node.replace(at)
		}
	}
	s, err = w.payer.Spend(bg, w.contract, lock)
	if err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret {
		t.Fatalf("a secret a block showed is the secret, whatever became of the block: %+v, %v", s, err)
	}
	if s.Height != 0 || s.Block != "" {
		t.Fatalf("the spend is reported in block %d (%s), which the chain no longer holds", s.Height, s.Block)
	}
}

func TestANodeThatIsBehindNamesNoBlockAndGivesNoNegativeAnswer(t *testing.T) {
	behind := func(prepare func(w *soqWorld, lock Found)) (*soqWorld, Found) {
		w := newSoqWorld(t)
		lock := w.locked(soqDepth)
		prepare(w, lock)
		w.node.behind = 3
		return w, lock
	}
	w, lock := behind(func(w *soqWorld, lock Found) { w.claimed(lock); w.node.mine(1) })
	if s, err := w.payer.Spend(bg, w.contract, lock); err != nil || s.Secret == nil || *s.Secret != w.secret || s.Height != 0 || s.Block != "" {
		t.Errorf("a claim in a block of a node that is behind: %+v, %v; want the secret and no block", s, err)
	}
	for name, prepare := range map[string]func(w *soqWorld, lock Found){
		"a refund in a block": func(w *soqWorld, lock Found) { w.refunded(lock); w.node.mine(1) },
		"a refund that waits": func(w *soqWorld, lock Found) { w.refunded(lock) },
		"an unspent output":   func(*soqWorld, Found) {},
	} {
		w, lock := behind(prepare)
		if s, err := w.payee.Spend(bg, w.contract, lock); !errors.Is(err, rpc.ErrNodeSyncing) || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
			t.Errorf("%s on a node that is behind: %+v, %v; want no answer about the chain", name, s, err)
		}
	}
	if tip, err := w.payee.Tip(bg, w.terms.Initiator.Side); !errors.Is(err, rpc.ErrNodeSyncing) || tip != (Tip{}) {
		t.Errorf("the tip of a node that is behind: %+v, %v", tip, err)
	}
	w.node.behind, w.node.ibd = 0, true
	if tip, err := w.payee.Tip(bg, w.terms.Initiator.Side); !errors.Is(err, rpc.ErrNodeSyncing) || tip != (Tip{}) {
		t.Errorf("the tip of a node in its first download: %+v, %v", tip, err)
	}
	w.node.behind, w.node.ibd = 3, false
	other := w.contract
	other.Terms.Initiator.LockHeight++ // a contract nothing funds
	if found, err := w.payee.Find(bg, other, 0); !errors.Is(err, rpc.ErrNodeSyncing) || errors.Is(err, ErrNoLock) || found != nil {
		t.Errorf("a search of a node that is behind: %v, %v; want no ErrNoLock", found, err)
	}
}

func TestALegRefusesATipAndALockOfAnotherNetwork(t *testing.T) {
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	asked, noted := w.node.calls, len(w.notes)
	for _, side := range []Side{
		{Chain: lockpair.Soqucoin, Network: types.Mainnet.GenesisHash},
		{Chain: lockpair.Litecoin, Network: types.Regtest.GenesisHash},
	} {
		if tip, err := w.payee.Tip(bg, side); !errors.Is(err, ErrOtherChain) || tip != (Tip{}) {
			t.Errorf("the tip of %s on %.8s: %+v, %v", side.Chain, side.Network, tip, err)
		}
	}
	mainnet, named := w.contract, w.contract
	mainnet.Terms.Initiator.Network = types.Mainnet.GenesisHash
	named.Terms.Initiator.Chain = lockpair.Litecoin
	for name, c := range map[string]Contract{
		"lock I named as Litecoin's": named,
		"lock R, on Litecoin":        {Terms: w.terms, Lock: LockR},
		"lock I of Soqucoin's main":  mainnet,
		"no lock":                    {Terms: w.terms},
	} {
		_, findErr := w.payee.Find(bg, c, 0)
		_, spendErr := w.payee.Spend(bg, c, lock)
		for call, err := range map[string]error{
			"Find": findErr, "Spend": spendErr,
			"Audit":       w.payee.Audit(bg, c, lock, 1),
			"Fund":        w.payer.Fund(bg, c, nil, w.tip(), w.note),
			"Claim":       w.payee.Claim(bg, c, lock, w.secret, 10, w.note),
			"ClaimPublic": w.payee.ClaimPublic(bg, c, lock, w.secret, w.note),
			"Raise":       w.payee.Raise(bg, c, lock, lock.TxID, w.note),
			"Refund":      w.payer.Refund(bg, c, lock, "", w.note),
		} {
			if !errors.Is(err, ErrOtherChain) {
				t.Errorf("%s of %s: %v, want ErrOtherChain", call, name, err)
			}
		}
	}
	if w.node.calls != asked || len(w.notes) != noted {
		t.Errorf("a refused tip or contract asked the node %d times and noted %d transactions", w.node.calls-asked, len(w.notes)-noted)
	}
	// A node of another chain, and one of another coin that reports the same name.
	w.node.chain = types.Mainnet.ChainID
	if _, err := w.payee.Tip(bg, w.terms.Initiator.Side); !errors.Is(err, ErrOtherChain) {
		t.Errorf("the tip of a node that reports %q: %v", w.node.chain, err)
	}
	w.node.chain, w.node.blocks[0].hash = types.Regtest.ChainID, strings.Repeat("0f", 32)
	if _, err := w.payee.Tip(bg, w.terms.Initiator.Side); !errors.Is(err, ErrOtherChain) {
		t.Errorf("the tip of a node with another genesis block: %v", err)
	}
}

func TestASendThatReachedANodeIsNeverReportedUnsent(t *testing.T) {
	for _, answer := range []error{
		fmt.Errorf("%w: the reply did not come back", rpc.ErrUnknownOutcome),
		fmt.Errorf("%w: the node names another identifier", rpc.ErrTxIDMismatch),
		fmt.Errorf("%w: the node refused it after a peer was sent it", rpc.ErrPermanent),
	} {
		w := newSoqWorld(t)
		reached := func(call string, err error) {
			t.Helper()
			sent := w.node.sent[len(w.node.sent)-1]
			if err == nil || errors.Is(err, ErrUnsent) || sent != w.notes[len(w.notes)-1] {
				t.Fatalf("%s, with the node answering %q for a transaction it took: %v; the node holds %.8s", call, answer, err, sent)
			}
		}
		w.node.taken = answer
		reached("Fund", w.payer.Fund(bg, w.contract, nil, w.tip(), w.note))
		w.node.taken = nil
		w.node.mine(soqDepth)
		found, err := w.payee.Find(bg, w.contract, soqTip-soqDepth)
		if err != nil {
			t.Fatal(err)
		}
		w.node.taken = answer
		reached("Claim", w.payee.Claim(bg, w.contract, found[0], w.secret, 10, w.note))
		claim := w.raws[w.notes[len(w.notes)-1]]
		w.node.pool = nil // the node dropped the claim, and takes it again
		reached("Send", w.payee.Send(bg, claim))
		w.node.pool = nil
		reached("ClaimPublic", w.payee.ClaimPublic(bg, w.contract, found[0], w.secret, w.note))
		w.node.pool = nil
		w.node.mine(soqLock - w.node.tip())
		reached("Refund", w.payer.Refund(bg, w.contract, found[0], "", w.note))
	}
}

// The tests below hold what the leg hands on to package htlc and back.

func TestTheLegFindsTheLockThenTheLaterOutputsOfTheAmount(t *testing.T) {
	w := newSoqWorld(t)
	w.pays(w.script(), soqAmount-1) // anyone can pay the script: less than the amount, and first
	w.node.mine(1)
	lock := w.locked(1)
	more, _ := w.pays(w.script(), soqAmount+5), w.pays(w.script(), 1_000_000)
	w.node.mine(1)
	at := func(height int64, t *tx.Transaction) Found {
		return Found{TxID: t.TxID(), Value: t.Outputs[0].Value, Height: height, Block: w.node.blocks[height].hash, Raw: t.SerializeHex()}
	}
	funding, _ := w.node.transaction(w.notes[0])
	found, err := w.payee.Find(bg, w.contract, soqTip-soqDepth)
	if err != nil || len(found) != 2 || found[0] != lock || lock != at(soqTip+2, funding) || found[1] != at(soqTip+3, more) {
		t.Fatalf("Find: %+v, %v", found, err)
	}
	if found, err = w.payee.Find(bg, w.contract, soqTip+3); err != nil || len(found) != 1 || found[0].TxID != more.TxID() {
		t.Fatalf("Find from the block after the lock's: %+v, %v", found, err)
	}
	if found, err = w.payee.Find(bg, w.contract, soqTip+4); !errors.Is(err, ErrNoLock) || found != nil {
		t.Fatalf("Find above every output: %+v, %v", found, err)
	}
	// A transaction whose outputs are all spent is served only by a node with an index.
	w.spends([32]byte(reversed(more.TxID())), []byte{0x51}, 1)
	w.node.mine(1)
	if found, err = w.payee.Find(bg, w.contract, 0); err != nil || len(found) != 2 || found[1].Raw != "" || found[0].Raw == "" {
		t.Fatalf("Find of an output a block spends, with no index: %+v, %v", found, err)
	}
	w.node.index = true
	if found, err = w.payee.Find(bg, w.contract, 0); err != nil || found[1].Raw != more.SerializeHex() {
		t.Fatalf("Find of an output a block spends, with an index: %+v, %v", found, err)
	}
	// A payment to the script in a form this SDK does not read is found like any other.
	w.node.bytes = func(*tx.Transaction) string { return "ab" }
	if found, err = w.payee.Find(bg, w.contract, 0); err != nil || len(found) != 2 || found[0].Raw != "ab" || found[0].TxID != lock.TxID {
		t.Fatalf("Find of a transaction the SDK does not read: %+v, %v", found, err)
	}
	w.node.bytes, w.node.fail["getrawtransaction"] = nil, errScripted
	if found, err = w.payee.Find(bg, w.contract, 0); !errors.Is(err, errScripted) || errors.Is(err, ErrNoLock) || found != nil {
		t.Fatalf("Find from a node that serves no bytes: %+v, %v", found, err)
	}
}

func reversed(txid string) []byte {
	id, _ := hex.DecodeString(txid)
	for i, j := 0, len(id)-1; i < j; i, j = i+1, j-1 {
		id[i], id[j] = id[j], id[i]
	}
	return id
}

func TestTheLegFundsWithTheNoteFirstAndNotWhileAFundingWaits(t *testing.T) {
	w := newSoqWorld(t)
	w.payer = w.legWithin(w.payerAddress, time.Minute) // the scripted node is slow with a full mempool
	w.onNote = func() {
		if len(w.node.sent) != 0 {
			t.Error("the funding reached the node before the note")
		}
	}
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err != nil || len(w.notes) != 1 || w.indexes[0] != 0 || w.node.sent[0] != w.notes[0] {
		t.Fatalf("Fund: %v; noted %v, sent %v", err, w.notes, w.node.sent)
	}
	funding, _ := w.node.transaction(w.notes[0])
	if funding.Outputs[0].Value != soqAmount || !bytes.Equal(funding.Outputs[0].ScriptPubKey, w.script()) || funding.SerializeHex() != w.raws[w.notes[0]] {
		t.Fatalf("output 0 of the funding pays %d to %x", funding.Outputs[0].Value, funding.Outputs[0].ScriptPubKey)
	}
	w.onNote = nil
	refused := func(what string, target error) {
		t.Helper()
		if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err == nil || (target != nil && !errors.Is(err, target)) || !errors.Is(err, ErrUnsent) || len(w.notes) != 1 || len(w.node.sent) != 1 {
			t.Fatalf("Fund with %s: %v; noted %d, sent %d", what, err, len(w.notes), len(w.node.sent))
		}
	}
	refused("the first funding in the mempool", ErrFundingWaits)
	w.node.pool = nil
	w.pays(w.script(), 1) // of anyone, of any value
	refused("another's payment to the script in the mempool", ErrFundingWaits)
	w.node.fail["getrawtransaction"] = errScripted
	refused("a mempool entry that cannot be read", errScripted)
	w.node.fail = map[string]error{"getrawmempool": errScripted}
	refused("a mempool that cannot be read", errScripted)
	w.node.fail, w.node.pool, w.node.ghosts = map[string]error{}, nil, []string{strings.Repeat("6b", 32)}
	refused("a mempool entry the node serves no more", nil)
	w.node.ghosts = nil
	// An entry in a form this SDK does not read is read for the script all the same.
	w.pays([]byte{0x51}, 1)
	w.node.bytes = func(*tx.Transaction) string { return "ff" + strings.ToUpper(hex.EncodeToString(w.script())) }
	refused("an entry that is no transaction the SDK reads and holds the script", ErrFundingWaits)
	w.node.bytes = func(*tx.Transaction) string { return "ff" }
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err != nil || len(w.notes) != 2 {
		t.Fatalf("Fund with an entry that is no transaction the SDK reads: %v", err)
	}
	w.notes, w.node.sent, w.node.bytes, w.node.pool = w.notes[:1], w.node.sent[:1], nil, nil
	for range mempoolRead + 1 {
		w.pays([]byte{0x51}, 1)
	}
	refused("more entries than are read", ErrFundingWaits)
	w.node.pool = w.node.pool[1:]
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err != nil || len(w.notes) != 2 {
		t.Fatalf("Fund with %d entries that pay other scripts: %v", mempoolRead, err)
	}
}

// A funding that waited when the blocks were searched, and that a block takes
// before the leg reads the mempool, is in neither read. The leg signs only if
// its node still stands at the tip of the search once the mempool was read.
func TestTheLegFundsNothingOnceABlockFollowedTheSearch(t *testing.T) {
	w := newSoqWorld(t)
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err != nil {
		t.Fatal(err)
	}
	// A machine whose record holds no funding reads the tip, which is the
	// node's best block, and searches the blocks, which hold no lock.
	read := w.tip()
	if tip, err := w.payer.Tip(bg, w.terms.Initiator.Side); err != nil || tip != read {
		t.Fatalf("Tip: %v, %v; want the node's best block, %v", tip, err, read)
	}
	if _, err := w.payer.Find(bg, w.contract, soqTip-soqDepth); !errors.Is(err, ErrNoLock) {
		t.Fatalf("Find with the funding in no block: %v", err)
	}
	// A refusal signs nothing, and does not ask for the inputs to fund from.
	refused := func(what string, read Tip, target error) {
		t.Helper()
		signed, sent, asked := len(w.notes), len(w.node.sent), w.funded
		err := w.payer.Fund(bg, w.contract, nil, read, w.note)
		if !errors.Is(err, target) || !errors.Is(err, ErrUnsent) || len(w.notes) != signed || len(w.node.sent) != sent || w.funded != asked {
			t.Fatalf("Fund with %s: %v; %d signed, %d sent, inputs asked for %d times", what, err, len(w.notes)-signed, len(w.node.sent)-sent, w.funded-asked)
		}
	}
	w.node.hook["getrawmempool"] = func() { w.node.mine(1) } // the block comes just before the mempool is read
	refused("the first funding mined after the search", read, htlc.ErrTipMoved)
	if lock, err := w.payer.Find(bg, w.contract, soqTip-soqDepth); err != nil || len(lock) != 1 || lock[0].TxID != w.notes[0] {
		t.Fatalf("the next search: %v, %v; want the first funding", lock, err)
	}

	// A block with no funding in it costs one pass: the next funds.
	w = newSoqWorld(t)
	read = w.tip()
	w.node.mine(1)
	refused("a block after the search", read, htlc.ErrTipMoved)
	// A tip is its block: another block at the height of the search is
	// another tip.
	read = w.tip()
	w.node.replace(w.node.tip())
	refused("another block at the height of the search", read, htlc.ErrTipMoved)
	refused("a tip with no hash", Tip{Height: w.node.tip()}, htlc.ErrTipMoved)
	// A node that gives no hash for its best block has named no tip: two
	// answers with none are not one tip.
	hash := w.node.blocks[w.node.tip()].hash
	w.node.blocks[w.node.tip()].hash = ""
	refused("no hash from the node at the search and after the mempool", w.tip(), htlc.ErrTipMoved)
	w.node.blocks[w.node.tip()].hash = hash
	// A block comes before the mempool is read, and the node then gives no
	// tip, once: nothing says that no block followed the search.
	w.node.hook["getrawmempool"] = func() {
		w.node.mine(1)
		w.node.fail["info"] = errScripted
		w.node.hook["info"] = func() { w.node.hook["info"] = func() { delete(w.node.fail, "info") } }
	}
	refused("a tip the node does not give after the mempool", w.tip(), errScripted)
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err != nil || len(w.notes) != 1 || len(w.node.sent) != 1 {
		t.Fatalf("Fund at the tip of the search: %v; %d signed, %d sent", err, len(w.notes), len(w.node.sent))
	}
}

func TestTheLegFundsSecondOnlyUnderAPairThatStillHolds(t *testing.T) {
	w := newSoqWorld(t)
	pair := w.asLockR()
	if err := w.payer.Fund(bg, w.contract, pair, w.tip(), w.note); err != nil || len(w.node.sent) != 1 {
		t.Fatalf("Fund under a pair that holds: %v", err)
	}
	w = newSoqWorld(t)
	pair = w.asLockR()
	// The record takes three days: the pair holds no more when the note returns.
	w.onNote = func() { pair.ReadAt = pair.ReadAt.Add(-72 * time.Hour) }
	err := w.payer.Fund(bg, w.contract, pair, w.tip(), w.note)
	if !errors.Is(err, lockpair.ErrPair) || !errors.Is(err, ErrUnsent) || len(w.notes) != 1 || len(w.node.sent) != 0 {
		t.Fatalf("Fund under a pair that no longer holds after the note: %v; noted %d, sent %d", err, len(w.notes), len(w.node.sent))
	}
	w = newSoqWorld(t)
	pair = w.asLockR()
	pair.LockHeight = pair.Tip + 150 // lock I ends before lock R
	if err := w.payer.Fund(bg, w.contract, pair, w.tip(), w.note); !errors.Is(err, lockpair.ErrPair) || !errors.Is(err, ErrUnsent) || len(w.notes) != 0 {
		t.Fatalf("Fund under a pair that does not hold: %v; noted %d", err, len(w.notes))
	}
	// The role is the contract's. Lock R with no lock I, and lock I with one, sign nothing.
	w = newSoqWorld(t)
	w.asLockR()
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); !errors.Is(err, htlc.ErrRole) || !errors.Is(err, ErrUnsent) || len(w.notes) != 0 {
		t.Fatalf("Fund of lock R with no lock I: %v; noted %d, sent %d", err, len(w.notes), len(w.node.sent))
	}
	w = newSoqWorld(t)
	if err := w.payer.Fund(bg, w.contract, newSoqWorld(t).asLockR(), w.tip(), w.note); !errors.Is(err, htlc.ErrRole) || !errors.Is(err, ErrUnsent) || len(w.notes) != 0 {
		t.Fatalf("Fund of lock I with a lock I beside it: %v; noted %d, sent %d", err, len(w.notes), len(w.node.sent))
	}
}

func TestTheLegFundsNoLockNearerItsHeightThanTheDepthAndABlock(t *testing.T) {
	for left, want := range map[int64]error{soqDepth: htlc.ErrLockTooNear, soqDepth + 1: nil} {
		w := newSoqWorld(t)
		w.node.mine(soqLock - left - w.node.tip())
		if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); !errors.Is(err, want) || (want != nil && (!errors.Is(err, ErrUnsent) || len(w.notes) != 0)) {
			t.Errorf("Fund %d blocks before the lock height: %v; noted %d", left, err, len(w.notes))
		}
	}
}

func TestTheLegEndsACallToANodeThatNeverAnswers(t *testing.T) {
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	payee := w.legWithin(soqKeys.addresses[1], legTime)
	w.node.stall = true
	start := time.Now()
	if _, err := payee.Tip(bg, w.terms.Initiator.Side); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Tip: %v", err)
	}
	if _, err := payee.Spend(bg, w.contract, lock); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrNoSpend) {
		t.Errorf("Spend: %v", err)
	}
	if err := payee.Claim(bg, w.contract, lock, w.secret, 10, w.note); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnsent) || len(w.notes) != 1 {
		t.Errorf("Claim: %v", err)
	}
	if took := time.Since(start); took > passTime {
		t.Errorf("three calls of a leg with %v a call took %v", legTime, took)
	}
}

func TestTheLegClaimsRaisesAndReadsTheSpend(t *testing.T) {
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	if s, err := w.payer.Spend(bg, w.contract, lock); !errors.Is(err, ErrNoSpend) || s != (Spent{}) {
		t.Fatalf("Spend of an unspent output: %+v, %v", s, err)
	}
	// A block arrives between the leg's read of the output and the read of the mempool.
	w.node.hook["txout"] = func() { w.node.hook["txout"] = func() { w.node.mine(1) } }
	if s, err := w.payer.Spend(bg, w.contract, lock); !errors.Is(err, htlc.ErrTipMoved) || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
		t.Fatalf("Spend of an output read at another tip than the mempool: %+v, %v", s, err)
	}
	if held, err := w.payee.Holds(bg, lock.TxID, lock.Index); err != nil || !held {
		t.Fatalf("Holds of the lock in a block: %v, %v", held, err)
	}
	if err := w.payee.Audit(bg, w.contract, lock, soqLock-w.node.tip()); err != nil {
		t.Fatalf("Audit with every block before the lock height: %v", err)
	}
	if err := w.payee.Audit(bg, w.contract, lock, soqLock-w.node.tip()+1); !errors.Is(err, htlc.ErrLockTooNear) {
		t.Fatalf("Audit with one block more than is left: %v", err)
	}
	w.onNote = func() {
		if len(w.node.sent) != 1 {
			t.Error("the claim reached the node before the note")
		}
	}
	claim := w.claimed(lock)
	w.onNote = nil
	if w.node.sent[1] != claim || w.indexes[1] != 0 {
		t.Fatalf("the node holds %v, the note %s", w.node.sent, claim)
	}
	if held, err := w.payee.Holds(bg, lock.TxID, lock.Index); err != nil || held {
		t.Fatalf("Holds of a lock whose claim waits: %v, %v", held, err)
	}
	if s, err := w.payer.Spend(bg, w.contract, lock); err != nil || s.TxID != claim || s.Secret == nil || *s.Secret != w.secret || s.Height != 0 || s.Block != "" {
		t.Fatalf("Spend of a claim that waits: %+v, %v", s, err)
	}
	// A raise is a child of the claim, and the next takes the child's place.
	w.node.stuck = true
	if err := w.payee.Raise(bg, w.contract, lock, claim, w.note); !errors.Is(err, htlc.ErrRaised) || !errors.Is(err, ErrUnsent) {
		t.Fatalf("Raise of a claim that pays the rate: %v", err)
	}
	w.node.rate = 4 * types.RecommendedFeeRate
	if err := w.payee.Raise(bg, w.contract, lock, claim, w.note); err != nil || len(w.notes) != 3 {
		t.Fatalf("Raise: %v", err)
	}
	child, _ := w.node.transaction(w.notes[2])
	if child == nil || prevID(child.Inputs[0]) != claim || len(w.node.pool) != 2 {
		t.Fatalf("the raise %s does not spend the claim; the mempool holds %d", w.notes[2], len(w.node.pool))
	}
	w.node.rate = 12 * types.RecommendedFeeRate
	for name, waiting := range map[string]string{"a transaction no node holds": strings.Repeat("9e", 32), "the funding": lock.TxID} {
		if err := w.payee.Raise(bg, w.contract, lock, waiting, w.note); !errors.Is(err, htlc.ErrNotWaiting) || !errors.Is(err, ErrUnsent) || len(w.notes) != 3 {
			t.Fatalf("Raise named by %s: %v", name, err)
		}
	}
	w.node.bytes = func(*tx.Transaction) string { return w.raws[claim] }
	if err := w.payee.Raise(bg, w.contract, lock, w.notes[2], w.note); !errors.Is(err, ErrLeg) || !errors.Is(err, ErrUnsent) || len(w.notes) != 3 {
		t.Fatalf("Raise from a node that serves the claim's bytes for the child: %v", err)
	}
	w.node.bytes = nil
	if err := w.payee.Raise(bg, w.contract, lock, w.notes[2], w.note); err != nil || len(w.notes) != 4 {
		t.Fatalf("Raise named by the child before: %v", err)
	}
	if second, _ := w.node.transaction(w.notes[3]); second == nil || prevID(second.Inputs[0]) != claim || len(w.node.pool) != 2 {
		t.Fatalf("the second raise does not take the first one's place; the mempool holds %d", len(w.node.pool))
	}
	if err := w.payee.Raise(bg, w.contract, lock, w.notes[2], w.note); !errors.Is(err, htlc.ErrNotWaiting) || len(w.notes) != 4 {
		t.Fatalf("Raise named by a child that was replaced: %v", err)
	}
	// The payer reads the secret and takes a lock of its own with it, with no margin.
	w.node.stuck = false
	w.node.mine(soqDepth)
	if s, err := w.payer.Spend(bg, w.contract, lock); err != nil || s.TxID != claim || s.Height != w.node.tip()-soqDepth+1 || s.Secret == nil {
		t.Fatalf("Spend of a claim at its depth: %+v, %v", s, err)
	}
	// A node that prunes witnesses prints a claim as it prints a refund: the leg answers neither.
	w.node.pruned = true
	if s, err := w.payer.Spend(bg, w.contract, lock); !errors.Is(err, htlc.ErrNoWitness) || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
		t.Fatalf("Spend of a claim the node prints without its witness: %+v, %v", s, err)
	}
	w.node.pruned = false
	if err := w.payee.ClaimPublic(bg, w.contract, lock, w.secret, w.note); err == nil || !errors.Is(err, ErrUnsent) {
		t.Fatalf("ClaimPublic of an output a block spends: %v", err)
	}
}

func TestTheLegClaimsWithAPublicSecretPastTheMargin(t *testing.T) {
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	w.node.mine(soqLock - w.node.tip() - 2)
	if err := w.payee.Claim(bg, w.contract, lock, w.secret, 10, w.note); !errors.Is(err, htlc.ErrLockTooNear) || !errors.Is(err, ErrUnsent) || len(w.node.sent) != 1 {
		t.Fatalf("Claim two blocks before the lock height: %v", err)
	}
	if err := w.payee.ClaimPublic(bg, w.contract, lock, w.secret, w.note); err != nil || len(w.node.sent) != 2 {
		t.Fatalf("ClaimPublic two blocks before the lock height: %v", err)
	}
	if s, err := w.payer.Spend(bg, w.contract, lock); err != nil || s.Secret == nil || *s.Secret != w.secret {
		t.Fatalf("Spend: %+v, %v", s, err)
	}
}

func TestTheLegRefundsAndRefundsAgain(t *testing.T) {
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	if err := w.payer.Refund(bg, w.contract, lock, "", w.note); !errors.Is(err, htlc.ErrBeforeLockHeight) || !errors.Is(err, ErrUnsent) || len(w.notes) != 1 {
		t.Fatalf("Refund below the lock height: %v", err)
	}
	w.node.stuck = true
	first := w.refunded(lock)
	if s, err := w.payee.Spend(bg, w.contract, lock); err != nil || s != (Spent{TxID: first, Branch: BranchRefund}) {
		t.Fatalf("Spend of a refund that waits: %+v, %v", s, err)
	}
	// A raise is of a claim. The refund that waits is none, and nothing is signed.
	if err := w.payer.Raise(bg, w.contract, lock, first, w.note); !errors.Is(err, htlc.ErrNotWaiting) || !errors.Is(err, ErrUnsent) || len(w.notes) != 2 {
		t.Fatalf("Raise of a refund that waits: %v; noted %v", err, w.notes)
	}
	w.node.mine(1)
	for name, last := range map[string]string{"bytes that are no transaction": "00", "the funding": lock.Raw} {
		if err := w.payer.Refund(bg, w.contract, lock, last, w.note); err == nil || !errors.Is(err, ErrUnsent) || len(w.notes) != 2 {
			t.Fatalf("Refund after %s: %v", name, err)
		}
	}
	if err := w.payer.Refund(bg, w.contract, lock, w.raws[first], w.note); err != nil || len(w.notes) != 3 || w.notes[2] == first {
		t.Fatalf("Refund again: %v; noted %v", err, w.notes)
	}
	if s, err := w.payee.Spend(bg, w.contract, lock); err != nil || s.TxID != w.notes[2] || len(w.node.pool) != 1 {
		t.Fatalf("the second refund did not take the first one's place: %+v, %v", s, err)
	}
	w.node.stuck = false
	w.node.mine(1)
	if s, err := w.payee.Spend(bg, w.contract, lock); err != nil || s != (Spent{TxID: w.notes[2], Height: w.node.tip(), Block: w.node.blocks[w.node.tip()].hash, Branch: BranchRefund}) {
		t.Fatalf("Spend of a refund in a block: %+v, %v", s, err)
	}
}

// Two outputs of one lock: the refund of one is no refund sent before of the other.
func TestTheLegRefundsAgainOnlyTheOutputOfTheRefundBefore(t *testing.T) {
	w := newSoqWorld(t)
	w.locked(1)
	if err := w.payer.Fund(bg, w.contract, nil, w.tip(), w.note); err != nil {
		t.Fatal(err)
	}
	w.node.mine(soqLock - w.node.tip())
	found, err := w.payee.Find(bg, w.contract, 0)
	if err != nil || len(found) != 2 {
		t.Fatalf("Find: %d outputs, %v", len(found), err)
	}
	w.node.stuck = true
	if err := w.payer.Refund(bg, w.contract, found[0], "", w.note); err != nil {
		t.Fatal(err)
	}
	first := w.raws[w.notes[2]]
	w.node.mine(1)
	if err := w.payer.Refund(bg, w.contract, found[1], first, w.note); !errors.Is(err, ErrLeg) || !errors.Is(err, ErrUnsent) || len(w.notes) != 3 {
		t.Fatalf("Refund of the second output after the refund of the first: %v; noted %d", err, len(w.notes))
	}
	if err := w.payer.Refund(bg, w.contract, found[1], "", w.note); err != nil || len(w.node.pool) != 2 {
		t.Fatalf("Refund of the second output: %v; the mempool holds %d", err, len(w.node.pool))
	}
}

func TestTheLegAnswersUnsentOnlyWhileNothingLeftTheProcess(t *testing.T) {
	type call func(w *soqWorld, lock Found) error
	calls := map[string]call{
		"Claim": func(w *soqWorld, lock Found) error { return w.payee.Claim(bg, w.contract, lock, w.secret, 10, w.note) },
		"ClaimPublic": func(w *soqWorld, lock Found) error {
			return w.payee.ClaimPublic(bg, w.contract, lock, w.secret, w.note)
		},
		"Refund": func(w *soqWorld, lock Found) error {
			w.node.mine(soqLock - w.node.tip())
			return w.payer.Refund(bg, w.contract, lock, "", w.note)
		},
		"Send": func(w *soqWorld, lock Found) error {
			refusal := w.node.fail["broadcast"]
			delete(w.node.fail, "broadcast")
			raw := w.raws[w.claimed(lock)]
			w.node.pool, w.node.fail["broadcast"] = nil, refusal // the node dropped the claim
			return w.payee.Send(bg, raw)
		},
	}
	for name, send := range calls {
		// The record refuses the note: nothing was sent.
		w := newSoqWorld(t)
		lock := w.locked(soqDepth)
		if name != "Send" {
			w.noteErr = errScripted
			if err := send(w, lock); !errors.Is(err, errScripted) || !errors.Is(err, ErrUnsent) || len(w.node.sent) != 1 {
				t.Errorf("%s with a note that refuses: %v; sent %d", name, err, len(w.node.sent))
			}
		}
		// The node refuses the transaction: it was handed the bytes.
		w = newSoqWorld(t)
		lock = w.locked(soqDepth)
		w.node.fail["broadcast"] = fmt.Errorf("%w: refused", rpc.ErrPermanent)
		if err := send(w, lock); err == nil || errors.Is(err, ErrUnsent) {
			t.Errorf("%s with a node that refuses the transaction: %v", name, err)
		}
	}
	// The time of the call ends while the record writes: the node is not handed the claim.
	w := newSoqWorld(t)
	lock := w.locked(soqDepth)
	ctx, cancel := context.WithCancel(bg)
	w.onNote = cancel
	if err := w.payee.Claim(ctx, w.contract, lock, w.secret, 10, w.note); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUnsent) || len(w.notes) != 2 || len(w.node.sent) != 1 {
		t.Errorf("Claim whose time ends at the note: %v; noted %d, sent %d", err, len(w.notes), len(w.node.sent))
	}
	w = newSoqWorld(t)
	if err := w.payee.Send(bg, "zz"); !errors.Is(err, ErrUnsent) || w.node.calls != 0 {
		t.Errorf("Send of bytes that are no transaction: %v", err)
	}
	lock = w.locked(soqDepth)
	claim := w.raws[w.claimed(lock)]
	sent := len(w.node.sent)
	if err := w.payee.Send(bg, claim); err != nil || len(w.node.sent) != sent {
		t.Errorf("Send of bytes the mempool holds: %v", err)
	}
	w.node.mine(1)
	if err := w.payee.Send(bg, claim); err != nil || len(w.node.sent) != sent {
		t.Errorf("Send of bytes a block holds: %v", err)
	}
}

func TestTheLegOfSoqucoinWantsItsSettingsAndGivesTheKeyHash(t *testing.T) {
	w := newSoqWorld(t)
	if hash, err := w.payer.KeyHash(bg); err != nil || !bytes.Equal(hash, soqKeys.hashes[0][:]) {
		t.Fatalf("KeyHash: %x, %v", hash, err)
	}
	party := htlc.Party{Network: types.Regtest, Signer: soqKeys.manager, Address: w.payerAddress}
	for name, s := range map[string]Soqucoin{
		"no node":          {Party: party},
		"no signer":        {Node: w.node, Party: htlc.Party{Network: types.Regtest, Address: w.payerAddress}},
		"no address":       {Node: w.node, Party: htlc.Party{Network: types.Regtest, Signer: soqKeys.manager}},
		"a negative limit": {Node: w.node, Party: party, Limit: -1},
	} {
		if leg, err := s.Leg(); !errors.Is(err, ErrSettings) || leg != nil {
			t.Errorf("settings with %s: %v", name, err)
		}
	}
	leg, err := Soqucoin{Node: w.node, Party: party}.Leg()
	if within, ok := leg.(timed); err != nil || !ok || within.limit != DefaultLimit {
		t.Fatalf("settings with no limit: %v, a leg of %T", err, leg)
	}
	// A leg of a party that only claims on this chain is given no inputs, and funds nothing.
	if err := leg.Fund(bg, w.contract, nil, w.tip(), w.note); !errors.Is(err, ErrSettings) || !errors.Is(err, ErrUnsent) || w.node.calls != 0 {
		t.Fatalf("Fund of a leg with no inputs: %v; the node was asked %d times", err, w.node.calls)
	}
	bad := w.contract
	bad.Terms.Initiator.LockHeight = int64(htlc.MaxLockHeight) + 1
	if _, err := w.payee.Find(bg, bad, 0); !errors.Is(err, ErrLeg) || w.node.calls != 0 {
		t.Errorf("a lock height above the script's range: %v", err)
	}
	bad = w.contract
	bad.Terms.Initiator.ClaimKeyHash = fill(0x10, 20)
	if _, err := w.payee.Find(bg, bad, 0); !errors.Is(err, ErrLeg) || w.node.calls != 0 {
		t.Errorf("a key hash of another chain's length: %v", err)
	}
}
