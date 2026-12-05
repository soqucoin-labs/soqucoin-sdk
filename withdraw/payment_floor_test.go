// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package withdraw

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
	"github.com/soqucoin-labs/soqucoin-sdk/utxo"
)

// A batch pays no payee less than tx.MinPaymentValue of its script. A node
// asks tx.SoftDustLimit more fee for each smaller output before it takes a
// transaction from a peer, and the batch builder prices the fee by size
// alone. SubmitBatch refuses such a payee and records nothing; Build fails a
// stored batch that names one before it selects or signs. Each case stands at
// the floor and one shor below it.

func TestSubmitBatchHoldsEveryPayeeToThePaymentFloor(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	e, _ := newBatchEngine(t, store, utxo.NewSpentSet("", nil), &fakeNet{mode: "ok"})
	good := payees(t, 3, 1_000_000_000)
	script, err := address.ScriptFor(good[1].Address)
	if err != nil {
		t.Fatal(err)
	}
	floor := tx.MinPaymentValue(script)
	if floor != tx.SoftDustLimit {
		t.Fatalf("the floor of an address is %d, want tx.SoftDustLimit %d", floor, tx.SoftDustLimit)
	}

	for _, amount := range []int64{tx.MinOutputValue(script), 500_000, floor - 1} {
		ps := append([]Payee(nil), good...)
		ps[1].Amount = amount
		in, created, err := e.SubmitBatch(ctx, "below", ps, 1000)
		if !errors.Is(err, ErrInvalidIntent) || created || in != nil {
			t.Errorf("a payee amount of %d: err = %v, created = %v, intent = %v; want ErrInvalidIntent and nothing", amount, err, created, in)
			continue
		}
		if !strings.Contains(err.Error(), "payee 1") {
			t.Errorf("a payee amount of %d: the refusal %q does not name payee 1", amount, err)
		}
	}
	if all, err := store.List(ctx); err != nil || len(all) != 0 {
		t.Errorf("the store holds %d intents after the refusals (%v), want none", len(all), err)
	}

	ps := append([]Payee(nil), good...)
	ps[1].Amount = floor
	if _, created, err := e.SubmitBatch(ctx, "at-floor", ps, 1000); err != nil || !created {
		t.Errorf("a payee amount at the floor, %d: err = %v, created = %v", floor, err, created)
	}
}

func TestBuildHoldsAStoredBatchToThePaymentFloor(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	spent := utxo.NewSpentSet("", nil)
	e, rec := newBatchEngine(t, store, spent, &fakeNet{mode: "ok"})
	selects := 0
	sel := e.Select
	e.Select = func(ctx context.Context, amount, feeRate int64) ([]types.UTXO, error) {
		selects++
		return sel(ctx, amount, feeRate)
	}
	ps := payees(t, 3, 1_000_000_000)
	script, err := address.ScriptFor(ps[1].Address)
	if err != nil {
		t.Fatal(err)
	}
	floor := tx.MinPaymentValue(script)

	// stored puts a batch into the store whose payee 1 is paid amount and
	// whose recorded total is the sum of its payees, as an engine that held
	// a payee to a lower floor recorded it.
	stored := func(id string, amount int64) *Intent {
		t.Helper()
		if _, _, err := e.SubmitBatch(ctx, id, ps, 1000); err != nil {
			t.Fatal(err)
		}
		in, _, _ := store.Get(ctx, id)
		in.Payees = append([]Payee(nil), in.Payees...)
		in.Amount += amount - in.Payees[1].Amount
		in.Payees[1].Amount = amount
		if err := store.Update(ctx, in, StateCreated); err != nil {
			t.Fatal(err)
		}
		return in
	}

	for i, amount := range []int64{tx.MinOutputValue(script), 500_000, floor - 1} {
		in := stored(fmt.Sprintf("below-%d", i), amount)
		err := e.Build(ctx, in)
		if !errors.Is(err, ErrInvalidIntent) || in.State != StateFailed {
			t.Errorf("a stored payee amount of %d: err = %v, state %s; want ErrInvalidIntent and Failed", amount, err, in.State)
		}
	}
	if selects != 0 || rec.builds != 0 || spent.Size() != 0 {
		t.Errorf("a refused batch reached the selector %d times and the signer %d times, and left %d spent entries", selects, rec.builds, spent.Size())
	}

	in := stored("at-floor", floor)
	if err := e.Build(ctx, in); err != nil || in.State != StateBuilt {
		t.Fatalf("a stored payee amount at the floor, %d: err = %v, state %s", floor, err, in.State)
	}
	if rec.builds != 1 || len(rec.got) != 1 || rec.got[0][1].Amount != floor {
		t.Errorf("the signer was asked %d times; want once, with payee 1 at %d", rec.builds, floor)
	}
}

// A payment of one payee is registered by Submit, which holds an amount to no
// floor, and meets the builder's floor at Build. With tx.BuildAndSign as the
// engine's build function, a stored payment below tx.MinPaymentValue fails
// with tx.ErrBelowDust, the inputs reserved for it are free again and nothing
// is sent; a stored payment at the floor is built.
func TestBuildFailsAStoredPaymentBelowThePaymentFloor(t *testing.T) {
	ctx := context.Background()
	m := keys.NewManager(filepath.Join(t.TempDir(), "k.enc"), "pw")
	kp, err := keys.GenerateKeyForNetwork(types.Stagenet.HRP)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ImportPrivateKey(kp.PrivateKey, kp.PublicKey, kp.Address); err != nil {
		t.Fatal(err)
	}
	change, err := address.ScriptFor(kp.Address)
	if err != nil {
		t.Fatal(err)
	}
	hot := []types.UTXO{{TxID: txA, Vout: 0, Value: 900_000_000_000, Height: 10, Address: kp.Address}}
	spent := utxo.NewSpentSet("", nil)
	net := &fakeNet{mode: "ok"}
	e := newEngine(t, NewMemStore(), spent, net, hot)
	e.BuildSign = func(_ context.Context, inputs []types.UTXO, to string, amount, feeRate int64) (string, string, error) {
		script, err := address.ScriptFor(to)
		if err != nil {
			return "", "", err
		}
		return tx.BuildAndSign(inputs, script, amount, change, feeRate, m)
	}
	to := payeeAddrN(t, types.Stagenet.HRP, 7)
	script, err := address.ScriptFor(to)
	if err != nil {
		t.Fatal(err)
	}
	floor := tx.MinPaymentValue(script)

	for i, amount := range []int64{tx.MinOutputValue(script), 500_000, floor - 1} {
		in, created, err := e.Submit(ctx, fmt.Sprintf("below-%d", i), to, amount, types.RecommendedFeeRate)
		if err != nil || !created {
			t.Fatalf("Submit of %d: err = %v, created = %v", amount, err, created)
		}
		err = e.Build(ctx, in)
		if !errors.Is(err, tx.ErrBelowDust) || in.State != StateFailed || in.RawHex != "" {
			t.Errorf("a stored payment of %d: err = %v, state %s, bytes kept %v; want tx.ErrBelowDust, Failed and none", amount, err, in.State, in.RawHex != "")
		}
	}
	if spent.Size() != 0 || net.sentCount() != 0 {
		t.Errorf("the refused payments left %d spent entries and %d transactions sent, want none of either", spent.Size(), net.sentCount())
	}

	in, _, err := e.Submit(ctx, "at-floor", to, floor, types.RecommendedFeeRate)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Build(ctx, in); err != nil || in.State != StateBuilt || in.RawHex == "" {
		t.Fatalf("a stored payment at the floor, %d: err = %v, state %s", floor, err, in.State)
	}
}
