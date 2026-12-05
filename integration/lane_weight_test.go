//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
	"github.com/soqucoin-labs/soqucoin-sdk/utxo"
)

// splitCoins pays n outputs of each to the hot address from one mature
// coinbase in one batch, has the peer mine it, and returns the new outputs.
func (p *relayPair) splitCoins(t *testing.T, n int, each int64) []types.UTXO {
	t.Helper()
	hotSPK, err := address.ScriptFor(p.hot)
	if err != nil {
		t.Fatal(err)
	}
	outs := make([]tx.TxOutput, n)
	for i := range outs {
		outs[i] = tx.TxOutput{Value: each, ScriptPubKey: hotSPK}
	}
	split, err := tx.BuildSignedBatch([]types.UTXO{p.coins[0]}, outs, hotSPK, types.RecommendedFeeRate, p.keys)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	p.send(t, split, p.coins[0])
	if _, ok := p.reachesPeer(split.TxID(), 60*time.Second); !ok {
		t.Fatalf("the split %s did not reach the peer", split.TxID())
	}
	p.minedByPeer(t, "split", split.TxID())
	scan := newScanner(p.sender, p.hot)
	if err := scan.RefreshAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var coins []types.UTXO
	for _, u := range scan.GetUTXOs(p.hot) {
		if u.TxID == split.TxID() && u.Value == each {
			coins = append(coins, u)
		}
	}
	if len(coins) != n {
		t.Fatalf("%d split outputs found, want %d", len(coins), n)
	}
	return coins
}

// buildFrom is a payment of amount to a new address from inputs, built and
// signed as a withdrawal is, with the change to the hot address.
func (p *relayPair) buildFrom(t *testing.T, inputs []types.UTXO, amount, feeRate int64) (*tx.Transaction, error) {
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
	return tx.BuildSignedTransaction(inputs, toSPK, amount, changeSPK, feeRate, p.keys)
}

// peerMines has the peer mine one block with default settings and returns
// its transactions. Both nodes stand at the new tip when it returns.
func (p *relayPair) peerMines(t *testing.T) []string {
	t.Helper()
	hashes := p.peer.mine(p.hot, 1)
	raw, err := p.peer.rpc.Call(context.Background(), "getblock", hashes[0])
	if err != nil {
		t.Fatal(err)
	}
	var block struct {
		Tx []string `json:"tx"`
	}
	if err := json.Unmarshal(raw, &block); err != nil {
		t.Fatal(err)
	}
	p.level(t)
	return block.Tx
}

// The SDK never returns a transaction that a default block producer of 2.7.0
// leaves out.
//
// Before tx.MaxTxLaneWeight, BuildSignedTransaction returned a
// payment of 60 inputs (234,686 WU) at the recommended rate; the sender took
// it, the peer's mempool held it, and every block the peer mined with default
// settings left it out, since it is heavier than the standard lane and pays
// less than the bulk rate. Its inputs stayed reserved. Now the builder refuses
// it, and the selection the SDK makes instead, utxo.MaxInputsPerTX inputs, is
// mined in the next block beside 23 payments at twice its rate.
func TestTheBuilderReturnsWhatADefaultProducerMines(t *testing.T) {
	p := startRelayPair(t)
	var info struct {
		Subversion string `json:"subversion"`
	}
	if raw, err := p.sender.rpc.Call(context.Background(), "getnetworkinfo"); err == nil {
		json.Unmarshal(raw, &info)
	}
	t.Logf("node binary %s, reporting %s", *soqucoind, info.Subversion)
	rate := types.RecommendedFeeRate
	coins := p.splitCoins(t, 60, 1_000*types.ShorsPerSOQ)

	for _, n := range []int{60, utxo.MaxInputsPerTX + 1} {
		built, err := p.buildFrom(t, coins[:n], 20_000*types.ShorsPerSOQ, rate)
		if !errors.Is(err, tx.ErrTooHeavy) {
			if built != nil {
				p.send(t, built, coins[:n]...)
				if _, ok := p.reachesPeer(built.TxID(), 60*time.Second); !ok {
					t.Fatalf("%d inputs: the builder returned %s and it did not reach the peer", n, built.TxID())
				}
				for range 3 {
					if slices.Contains(p.peerMines(t), built.TxID()) {
						t.Fatalf("%d inputs: the builder returned %s and the peer mined it; the case does not show the lane", n, built.TxID())
					}
				}
				t.Fatalf("%d inputs: the builder returned %s (%d WU); the sender took it and three default blocks of the peer left it out (in the peer's mempool: %v)",
					n, built.TxID(), built.EstimateWeight(), inMempool(p.peer, built.TxID()))
			}
			t.Fatalf("%d inputs: err = %v, want tx.ErrTooHeavy", n, err)
		}
		t.Logf("%d inputs: refused: %v", n, err)
	}

	// What the SDK returns instead: the selector stops at its cap, and the
	// payment of that selection enters the next block with 23 payments at
	// twice its rate in the mempool.
	tip := p.sender.height()
	selected, _, err := utxo.NewCoinSelector(nil).SelectUTXOs(coins, 40_000*types.ShorsPerSOQ, 1, tip, nil)
	if !errors.Is(err, utxo.ErrInputLimitReached) || len(selected) != utxo.MaxInputsPerTX {
		t.Fatalf("the selector returned %d inputs and %v, want utxo.MaxInputsPerTX and ErrInputLimitReached", len(selected), err)
	}
	capped, err := p.buildFrom(t, selected, 20_000*types.ShorsPerSOQ, rate)
	if err != nil {
		t.Fatalf("%d inputs refused: %v", len(selected), err)
	}
	var others []types.UTXO
	for _, u := range coins {
		if !slices.ContainsFunc(selected, func(s types.UTXO) bool { return s.TxID == u.TxID && s.Vout == u.Vout }) {
			others = append(others, u)
		}
	}
	want := []string{capped.TxID()}
	for _, u := range others[:23] {
		pay, err := p.buildFrom(t, []types.UTXO{u}, 500*types.ShorsPerSOQ, 2*rate)
		if err != nil {
			t.Fatal(err)
		}
		p.send(t, pay, u)
		want = append(want, pay.TxID())
	}
	p.send(t, capped, selected...)
	for _, id := range want {
		if _, ok := p.reachesPeer(id, 60*time.Second); !ok {
			t.Fatalf("%s did not reach the peer\n%s", id, p.peerLog(id))
		}
	}
	block := p.peerMines(t)
	for _, id := range want {
		if !slices.Contains(block, id) {
			t.Fatalf("%s is not in the peer's next block of %d transactions", id, len(block))
		}
	}
	t.Logf("%d inputs: %d WU in the lane, mined in the peer's next block with the 23 payments", len(selected), 4*capped.VSize())
}
