//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// softDustLimit is the node's default -dustlimit (src/policy/policy.h,
// DEFAULT_DUST_LIMIT): a peer asks this much more fee for each output below it
// (src/soqucoin-fees.cpp, GetSoqucoinDustFee).
const softDustLimit int64 = 1_000_000

// relayPair is two regtest nodes with one connection between them. The sender
// is the node an integrator runs; the peer stands for the rest of the network.
type relayPair struct {
	sender, peer *node
	keys         tx.Signer
	hot          string
	coins        []types.UTXO // mature outputs of hot, oldest first
}

func startRelayPair(t *testing.T) *relayPair {
	t.Helper()
	port := freePort(t)
	// A later argument replaces an earlier one, so these override startNode's
	// -listen=0 and its port.
	peer := startNode(t, "-listen=1", "-bind=127.0.0.1", "-port="+strconv.Itoa(port), "-debug=mempoolrej")
	sender := startNode(t, "-connect=127.0.0.1:"+strconv.Itoa(port))
	hotKeys, hot := newKey(t)
	sender.mine(hot, 4)
	sender.mine(hot, int(types.Regtest.CoinbaseMaturity)+1)
	tip := sender.height()
	deadline := time.Now().Add(60 * time.Second)
	for peer.height() != tip {
		if time.Now().After(deadline) {
			t.Fatalf("the peer is at height %d and the sender at %d after 60 s\n%s", peer.height(), tip, peer.logTail())
		}
		time.Sleep(200 * time.Millisecond)
	}
	scan := newScanner(sender, hot)
	if err := scan.RefreshAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var coins []types.UTXO
	for _, u := range scan.GetUTXOs(hot) {
		if tip-u.Height+1 > types.Regtest.CoinbaseMaturity {
			coins = append(coins, u)
		}
	}
	sort.Slice(coins, func(i, j int) bool { return coins[i].Height < coins[j].Height })
	if len(coins) < 3 {
		t.Fatalf("%d mature outputs, want 3", len(coins))
	}
	return &relayPair{sender: sender, peer: peer, keys: hotKeys, hot: hot, coins: coins}
}

// inMempool reports whether the node's mempool holds the transaction.
func inMempool(n *node, txid string) bool {
	_, err := n.rpc.Call(context.Background(), "getmempoolentry", txid)
	return err == nil
}

// reachesPeer waits up to wait for the peer's mempool to hold the transaction
// and returns how long it took.
func (p *relayPair) reachesPeer(txid string, wait time.Duration) (time.Duration, bool) {
	start := time.Now()
	for time.Since(start) < wait {
		if inMempool(p.peer, txid) {
			return time.Since(start), true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return wait, false
}

// peerLog returns the lines of the peer's debug log that name the transaction.
func (p *relayPair) peerLog(txid string) string {
	data, err := os.ReadFile(filepath.Join(p.peer.dir, "regtest", "debug.log"))
	if err != nil {
		return err.Error()
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, txid) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return "(no line of the peer's log names it)"
	}
	return strings.Join(lines, "\n")
}

// build is a one-input payment to a new address, built and signed with
// tx.BuildSignedTransaction as the withdrawal examples do, with the change to
// the wallet key. Nothing is sent.
func (p *relayPair) build(t *testing.T, coin types.UTXO, amount, feeRate int64) (*tx.Transaction, error) {
	t.Helper()
	_, to := newKey(t)
	toSPK, err := address.ScriptFor(to)
	if err != nil {
		t.Fatal(err)
	}
	changeSPK, err := address.ScriptFor(p.hot)
	if err != nil {
		t.Fatal(err)
	}
	return tx.BuildSignedTransaction([]types.UTXO{coin}, toSPK, amount, changeSPK, feeRate, p.keys)
}

// send hands a signed transaction to the sender by sendrawtransaction. The
// sender must take it. It returns the fee: the inputs' value less the outputs.
func (p *relayPair) send(t *testing.T, built *tx.Transaction, inputs ...types.UTXO) int64 {
	t.Helper()
	var fee int64
	for _, u := range inputs {
		fee += u.Value
	}
	for _, o := range built.Outputs {
		fee -= o.Value
	}
	if _, err := p.sender.rpc.SendRawTransaction(context.Background(), built.SerializeHex()); err != nil {
		t.Fatalf("the sender refused the transaction: %v", err)
	}
	if !inMempool(p.sender, built.TxID()) {
		t.Fatalf("the sender's mempool does not hold %s", built.TxID())
	}
	return fee
}

// pay is build and send. It returns the transaction and its fee.
func (p *relayPair) pay(t *testing.T, coin types.UTXO, amount, feeRate int64) (*tx.Transaction, int64) {
	t.Helper()
	built, err := p.build(t, coin, amount, feeRate)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return built, p.send(t, built, coin)
}

// level waits until both nodes stand at the same tip.
func (p *relayPair) level(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for p.sender.height() != p.peer.height() {
		if time.Now().After(deadline) {
			t.Fatalf("the sender is at height %d and the peer at %d after 60 s\n%s", p.sender.height(), p.peer.height(), p.peer.logTail())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// minedByPeer has the peer mine one block and requires that block to hold the
// transaction. The peer was started with no option of block assembly, so the
// block is built with a default miner's settings. Both nodes stand at the new
// tip when it returns.
func (p *relayPair) minedByPeer(t *testing.T, name, txid string) {
	t.Helper()
	hashes := p.peer.mine(p.hot, 1)
	if len(hashes) != 1 {
		t.Fatalf("%s: the peer mined %d blocks, want 1", name, len(hashes))
	}
	raw, err := p.peer.rpc.Call(context.Background(), "getblock", hashes[0])
	if err != nil {
		t.Fatal(err)
	}
	var block struct {
		Height int64    `json:"height"`
		Tx     []string `json:"tx"`
	}
	if err := json.Unmarshal(raw, &block); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(block.Tx, txid) {
		t.Fatalf("%s: %s is not in the block the peer mined at height %d, which holds %d transactions; in the peer's mempool: %v",
			name, txid, block.Height, len(block.Tx), inMempool(p.peer, txid))
	}
	p.level(t)
}

// peerAsks is what a node asks of a transaction a peer relays: the relay rate
// for its size and the soft dust limit for each output below that limit.
func peerAsks(built *tx.Transaction) (asks int64, small int) {
	for _, o := range built.Outputs {
		if o.Value < softDustLimit {
			small++
		}
	}
	return built.VSize()*types.MinRelayFeeRate + int64(small)*softDustLimit, small
}

// A payment whose remainder lies between the per-byte floor of an output and
// the soft dust limit must reach a peer's mempool.
//
// The sender's own node takes such a payment whatever its outputs, because
// sendrawtransaction leaves the free-relay limiter off
// (src/rpc/rawtransaction.cpp). A peer runs the limiter on every transaction
// it is relayed (src/net_processing.cpp) and asks the soft dust limit more in
// fee for each output below it, so the case is run between two nodes: one
// input at the recommended rate, sent to the first node, read in the mempool
// of the second. The builder leaves the remainder to the fee, so the payment
// has no output below the limit.
func TestSmallChangeReachesAPeer(t *testing.T) {
	p := startRelayPair(t)
	var info struct {
		Subversion string `json:"subversion"`
	}
	if raw, err := p.sender.rpc.Call(context.Background(), "getnetworkinfo"); err == nil {
		json.Unmarshal(raw, &info)
	}
	t.Logf("node binary %s, reporting %s", *soqucoind, info.Subversion)
	rate := types.RecommendedFeeRate

	// The control: change far above the soft limit. It must reach the peer,
	// so that what follows shows the rule and a working link.
	control, controlFee := p.pay(t, p.coins[0], 1_000*types.ShorsPerSOQ, rate)
	took, ok := p.reachesPeer(control.TxID(), 60*time.Second)
	if !ok {
		t.Fatalf("the control payment %s did not reach the peer in 60 s: the link does not relay\n%s", control.TxID(), p.peer.logTail())
	}
	asks, small := peerAsks(control)
	t.Logf("control: %d outputs, %d below the soft limit, fee %d, a peer asks %d: in the peer's mempool after %s", len(control.Outputs), small, controlFee, asks, took.Round(time.Millisecond))
	wait := max(20*time.Second, 10*took)

	// The case: one input, a remainder of 500,000 shors.
	const change = 500_000
	coin := p.coins[1]
	probe, _ := p.pay(t, p.coins[2], 1_000*types.ShorsPerSOQ, rate) // a second ordinary payment gives the size of the two-output form
	if _, ok := p.reachesPeer(probe.TxID(), 60*time.Second); !ok {
		t.Fatalf("the second ordinary payment %s did not reach the peer", probe.TxID())
	}
	sizeFee := (probe.VSize() + tx.FeeMarginVBytes) * rate
	built, fee := p.pay(t, coin, coin.Value-sizeFee-change, rate)
	if len(built.Outputs) != 1 || fee != sizeFee+change {
		t.Fatalf("the builder gave %d outputs and a fee of %d; a remainder of %d is left to the fee, so the case needs one output and a fee of %d", len(built.Outputs), fee, change, sizeFee+change)
	}
	asks, small = peerAsks(built)
	t.Logf("a remainder in the band: %d left to the fee, fee %d, a peer asks %d with %d outputs below the soft limit; the sender's mempool holds it", change, fee, asks, small)
	got, ok := p.reachesPeer(built.TxID(), wait)
	if !ok {
		t.Fatalf("the payment %s built for a remainder of %d shors is in the sender's mempool and did not reach the peer's in %s: fee %d, a peer asks %d\nthe peer's log:\n%s",
			built.TxID(), change, wait, fee, asks, p.peerLog(built.TxID()))
	}
	t.Logf("in the peer's mempool after %s", got.Round(time.Millisecond))
}

// A payee amount below the soft dust limit is refused by the builder, so no
// node is asked to take it, and the amount at the limit reaches a peer.
func TestSmallPayeeAmountAtAPeer(t *testing.T) {
	p := startRelayPair(t)
	rate := types.RecommendedFeeRate
	control, _ := p.pay(t, p.coins[0], 1_000*types.ShorsPerSOQ, rate)
	took, ok := p.reachesPeer(control.TxID(), 60*time.Second)
	if !ok {
		t.Fatalf("the control payment %s did not reach the peer in 60 s: the link does not relay\n%s", control.TxID(), p.peer.logTail())
	}
	wait := max(20*time.Second, 10*took)

	for _, amount := range []int64{500_000, softDustLimit - 1} {
		built, err := p.build(t, p.coins[1], amount, rate)
		if !errors.Is(err, tx.ErrBelowDust) || built != nil {
			t.Errorf("payee amount %d: the builder returned %v and a transaction %v; want tx.ErrBelowDust and none", amount, err, built != nil)
		}
	}
	if !inMempool(p.sender, control.TxID()) || mempoolCount(t, p.sender) != 1 {
		t.Errorf("after the two refusals the sender's mempool holds %d transactions, want the control alone", mempoolCount(t, p.sender))
	}

	built, fee := p.pay(t, p.coins[1], softDustLimit, rate)
	asks, small := peerAsks(built)
	if built.Outputs[0].Value != softDustLimit || small != 0 {
		t.Fatalf("payee amount %d: the payee's output carries %d and %d outputs are below the soft limit", softDustLimit, built.Outputs[0].Value, small)
	}
	got, ok := p.reachesPeer(built.TxID(), wait)
	if !ok {
		t.Fatalf("payee amount %d: fee %d, a peer asks %d: in the sender's mempool, absent from the peer's after %s\nthe peer's log:\n%s",
			softDustLimit, fee, asks, wait, p.peerLog(built.TxID()))
	}
	t.Logf("payee amount %d: fee %d, a peer asks %d: in the peer's mempool after %s", softDustLimit, fee, asks, got.Round(time.Millisecond))
}

// mempoolCount is the number of transactions in the node's mempool.
func mempoolCount(t *testing.T, n *node) int {
	t.Helper()
	raw, err := n.rpc.Call(context.Background(), "getrawmempool")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		t.Fatal(err)
	}
	return len(ids)
}

// A batch whose remainder lies below the soft dust limit must reach a peer's
// mempool. The batch builder leaves the remainder to the fee, as the builder
// of one payment does.
//
// Each batch of the case is one a peer refuses when the remainder is a change
// output: its fee by size is below what a peer asks of a transaction with one
// output under the limit. At the recommended rate that is the batch of one
// payee. The fee of a batch of three covers one such output from 962 shors a
// virtual byte, so the case builds it at 500.
func TestBatchWithASmallRemainderReachesAPeer(t *testing.T) {
	p := startRelayPair(t)
	control, _ := p.pay(t, p.coins[0], 1_000*types.ShorsPerSOQ, types.RecommendedFeeRate)
	took, ok := p.reachesPeer(control.TxID(), 60*time.Second)
	if !ok {
		t.Fatalf("the control payment %s did not reach the peer in 60 s: the link does not relay\n%s", control.TxID(), p.peer.logTail())
	}
	wait := max(20*time.Second, 10*took)

	const (
		remainder = 500_000
		each      = 10 * types.ShorsPerSOQ
	)
	changeSPK, err := address.ScriptFor(p.hot)
	if err != nil {
		t.Fatal(err)
	}
	batches := []struct {
		payees int
		rate   int64
	}{
		{1, types.RecommendedFeeRate},
		{3, 500},
	}
	if len(p.coins) < len(batches)+1 {
		t.Fatalf("%d mature outputs, want %d", len(p.coins), len(batches)+1)
	}
	for i, c := range batches {
		coin := p.coins[i+1]
		outputs := make([]tx.TxOutput, c.payees)
		for j := range outputs {
			_, to := newKey(t)
			script, err := address.ScriptFor(to)
			if err != nil {
				t.Fatal(err)
			}
			outputs[j] = tx.TxOutput{Value: each, ScriptPubKey: script}
		}
		// The fee by size is read off the same batch with its change output.
		probe, err := tx.BuildBatchTransaction([]types.UTXO{coin}, outputs, changeSPK, c.rate)
		if err != nil {
			t.Fatal(err)
		}
		if len(probe.Outputs) != c.payees+1 {
			t.Fatalf("%d payees: the probe has %d outputs, want the payees and the change", c.payees, len(probe.Outputs))
		}
		sizeFee := probe.EstimateFee(c.rate)
		if withChange := probe.VSize()*types.MinRelayFeeRate + softDustLimit; sizeFee >= withChange {
			t.Fatalf("%d payees at %d shors a virtual byte: the fee by size, %d, covers the %d a peer asks of the batch with a change output under the limit; the case needs a batch that is short", c.payees, c.rate, sizeFee, withChange)
		}
		last := c.payees - 1
		outputs[last].Value = coin.Value - int64(last)*each - sizeFee - remainder

		built, err := tx.BuildSignedBatch([]types.UTXO{coin}, outputs, changeSPK, c.rate, p.keys)
		if err != nil {
			t.Fatalf("%d payees: build: %v", c.payees, err)
		}
		fee := p.send(t, built, coin)
		if len(built.Outputs) != c.payees || fee != sizeFee+remainder {
			t.Fatalf("%d payees: the builder gave %d outputs and a fee of %d; a remainder of %d is left to the fee, so the case needs the payees alone and a fee of %d", c.payees, len(built.Outputs), fee, remainder, sizeFee+remainder)
		}
		asks, small := peerAsks(built)
		got, ok := p.reachesPeer(built.TxID(), wait)
		if !ok {
			t.Fatalf("the batch %s of %d payees built for a remainder of %d shors is in the sender's mempool and did not reach the peer's in %s: fee %d, a peer asks %d\nthe peer's log:\n%s",
				built.TxID(), c.payees, remainder, wait, fee, asks, p.peerLog(built.TxID()))
		}
		t.Logf("a batch of %d payees at %d shors a virtual byte with a remainder of %d left to the fee: fee %d, a peer asks %d with %d outputs below the soft limit: in the peer's mempool after %s", c.payees, c.rate, remainder, fee, asks, small, got.Round(time.Millisecond))
	}
}
