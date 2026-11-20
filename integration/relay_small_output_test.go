//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

// pay builds a one-input payment with tx.BuildSignedTransaction, as the
// withdrawal examples do, and sends it to the sender by sendrawtransaction.
// The sender must take it. It returns the transaction and its fee.
func (p *relayPair) pay(t *testing.T, coin types.UTXO, amount, feeRate int64) (*tx.Transaction, int64) {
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
	built, err := tx.BuildSignedTransaction([]types.UTXO{coin}, toSPK, amount, changeSPK, feeRate, p.keys)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	fee := coin.Value
	for _, o := range built.Outputs {
		fee -= o.Value
	}
	if _, err := p.sender.rpc.SendRawTransaction(context.Background(), built.SerializeHex()); err != nil {
		t.Fatalf("the sender refused the transaction: %v", err)
	}
	if !inMempool(p.sender, built.TxID()) {
		t.Fatalf("the sender's mempool does not hold %s", built.TxID())
	}
	return built, fee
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

// A payment whose change lies between the hard dust floor and the soft dust
// limit is taken by the sender's own node and must reach a peer's mempool.
//
// The sender takes it because sendrawtransaction leaves the free-relay
// limiter off (src/rpc/rawtransaction.cpp). A peer runs the limiter on every
// transaction it is relayed (src/net_processing.cpp) and asks the soft dust
// limit more in fee for each output below it, so the case is run between two
// nodes: one input at the recommended rate, sent to the first node, read in
// the mempool of the second.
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

	// The case: one input, change of 500,000 shors.
	const change = 500_000
	coin := p.coins[1]
	probe, _ := p.pay(t, p.coins[2], 1_000*types.ShorsPerSOQ, rate) // a second ordinary payment gives the size of the two-output form
	if _, ok := p.reachesPeer(probe.TxID(), 60*time.Second); !ok {
		t.Fatalf("the second ordinary payment %s did not reach the peer", probe.TxID())
	}
	sizeFee := (probe.VSize() + tx.FeeMarginVBytes) * rate
	built, fee := p.pay(t, coin, coin.Value-sizeFee-change, rate)
	if len(built.Outputs) != 2 || built.Outputs[1].Value != change {
		t.Fatalf("the builder gave %d outputs, the last of %d shors; the case needs change of %d", len(built.Outputs), built.Outputs[len(built.Outputs)-1].Value, change)
	}
	asks, small = peerAsks(built)
	t.Logf("change in the band: change %d, fee %d, a peer asks %d for %d output below the soft limit; the sender's mempool holds it", change, fee, asks, small)
	if _, ok := p.reachesPeer(built.TxID(), wait); !ok {
		t.Errorf("the payment %s with change of %d shors is in the sender's mempool and did not reach the peer's in %s: fee %d, a peer asks %d\nthe peer's log:\n%s",
			built.TxID(), change, wait, fee, asks, p.peerLog(built.TxID()))
	}
}

// Logged beside the case above and asserted nowhere yet: a payment whose
// payee amount lies in the band, with change far above it.
func TestSmallPayeeAmountAtAPeer(t *testing.T) {
	p := startRelayPair(t)
	rate := types.RecommendedFeeRate
	control, _ := p.pay(t, p.coins[0], 1_000*types.ShorsPerSOQ, rate)
	took, ok := p.reachesPeer(control.TxID(), 60*time.Second)
	if !ok {
		t.Fatalf("the control payment %s did not reach the peer in 60 s: the link does not relay\n%s", control.TxID(), p.peer.logTail())
	}
	wait := max(20*time.Second, 10*took)
	for i, amount := range []int64{500_000, softDustLimit - 1, softDustLimit} {
		// One mature coin for each payment, so no payment spends another's change.
		if i+1 >= len(p.coins) {
			t.Fatalf("%d mature outputs, want %d", len(p.coins), i+2)
		}
		built, fee := p.pay(t, p.coins[i+1], amount, rate)
		asks, small := peerAsks(built)
		got, ok := p.reachesPeer(built.TxID(), wait)
		if ok {
			t.Logf("payee amount %d: fee %d, a peer asks %d (%d below the soft limit): in the peer's mempool after %s", amount, fee, asks, small, got.Round(time.Millisecond))
			continue
		}
		t.Logf("payee amount %d: fee %d, a peer asks %d (%d below the soft limit): in the sender's mempool, absent from the peer's after %s\nthe peer's log:\n%s",
			amount, fee, asks, small, wait, p.peerLog(built.TxID()))
	}
}
