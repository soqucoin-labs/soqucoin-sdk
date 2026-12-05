package resilience

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

const (
	rTxA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rTxB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type fakeSource struct {
	utxos      []types.UTXO
	refreshErr error
	at         time.Time
}

func (s *fakeSource) RefreshAll(_ context.Context) error {
	if s.refreshErr != nil {
		return s.refreshErr
	}
	s.at = time.Now()
	return nil
}
func (s *fakeSource) LastRefresh() (time.Time, error) { return s.at, s.refreshErr }
func (s *fakeSource) GetAllUTXOs() []types.UTXO       { return s.utxos }

type fakeNode struct {
	synced bool
	outs   map[string]*rpc.TxOut
}

func k(txid string, vout uint32) string { return fmt.Sprintf("%s:%d", txid, vout) }

func (n *fakeNode) RequireSynced(_ context.Context) error {
	if !n.synced {
		return rpc.ErrNodeSyncing
	}
	return nil
}
func (n *fakeNode) GetTxOut(_ context.Context, txid string, vout uint32, _ bool) (*rpc.TxOut, error) {
	return n.outs[k(txid, vout)], nil
}

func recon(t *testing.T, halt bool) (*Reconciler, *fakeSource, *fakeNode, *CircuitBreaker, *[]string) {
	t.Helper()
	src := &fakeSource{utxos: []types.UTXO{
		{TxID: rTxA, Vout: 0, Value: 150_000_000, Height: 10},
		{TxID: rTxB, Vout: 1, Value: 50_000_000, Height: 10},
	}}
	node := &fakeNode{synced: true, outs: map[string]*rpc.TxOut{
		k(rTxA, 0): {Value: 150_000_000},
		k(rTxB, 1): {Value: 50_000_000},
	}}
	cb := NewCircuitBreaker(3, time.Hour, nil)
	var alerts []string
	r := NewReconciler(src, node, cb, ReconciliationConfig{HaltOnMismatch: halt}, nil)
	r.OnAlert = func(m string) { alerts = append(alerts, m) }
	return r, src, node, cb, &alerts
}

func TestReconcilerCleanWhenNodeAgrees(t *testing.T) {
	r, _, _, cb, alerts := recon(t, true)
	rep := r.Run(context.Background())
	if !rep.Clean() || rep.Checked != 2 || rep.NodeTotal != 200_000_000 {
		t.Fatalf("clean run reported %+v", rep)
	}
	if len(*alerts) != 0 {
		t.Errorf("alerts on a clean run: %v", *alerts)
	}
	if st, _, _, _ := cb.State(); st != CircuitClosed {
		t.Error("breaker tripped on a clean run")
	}
}

// The reconciler's whole reason to exist: the cache says one thing and the
// node says another. Earlier versions compared the cache to itself.
func TestReconcilerDetectsMismatchAndHalts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(n *fakeNode)
	}{
		{"output missing on node", func(n *fakeNode) { delete(n.outs, k(rTxA, 0)) }},
		{"value differs", func(n *fakeNode) { n.outs[k(rTxA, 0)] = &rpc.TxOut{Value: 140_000_000} }},
	}
	for _, tc := range cases {
		r, _, node, cb, alerts := recon(t, true)
		tc.mutate(node)
		rep := r.Run(context.Background())
		if rep.Clean() || len(rep.Findings) == 0 {
			t.Fatalf("%s: not detected: %+v", tc.name, rep)
		}
		if len(*alerts) != 1 {
			t.Errorf("%s: alerts %v", tc.name, *alerts)
		}
		if st, _, _, _ := cb.State(); st != CircuitHalted {
			t.Errorf("%s: HaltOnMismatch did not halt the breaker", tc.name)
		}
		if err := cb.Allow(); err == nil {
			t.Errorf("%s: withdrawals still allowed after a book mismatch", tc.name)
		}
	}
}

func TestReconcilerIncompleteIsAFinding(t *testing.T) {
	r, src, _, cb, alerts := recon(t, true)
	src.refreshErr = errors.New("indexer down")
	rep := r.Run(context.Background())
	if rep.Incomplete == nil || rep.Clean() {
		t.Fatalf("refresh failure not reported: %+v", rep)
	}
	if len(*alerts) != 1 || cb.Allow() == nil {
		t.Errorf("refresh failure must alert and halt: alerts=%v", *alerts)
	}

	r2, _, node2, cb2, alerts2 := recon(t, true)
	node2.synced = false
	rep = r2.Run(context.Background())
	if !errors.Is(rep.Incomplete, rpc.ErrNodeSyncing) || len(*alerts2) != 1 {
		t.Errorf("syncing node: %+v alerts=%v", rep, *alerts2)
	}
	if cb2.Allow() == nil {
		t.Error("no verdict from a syncing node must still halt when HaltOnMismatch is set")
	}
}

func TestReconcilerAlertsWithoutHaltingWhenConfigured(t *testing.T) {
	r, _, node, cb, alerts := recon(t, false)
	delete(node.outs, k(rTxB, 1))
	r.Run(context.Background())
	if len(*alerts) != 1 {
		t.Fatalf("alerts %v", *alerts)
	}
	if cb.Allow() != nil {
		t.Error("breaker tripped although HaltOnMismatch is off")
	}
}

func TestReconcilerStartStopHonoursInitialDelayAndIsIdempotent(t *testing.T) {
	r, _, _, _, _ := recon(t, false)
	r.cfg.InitialDelay = time.Hour // would block the old implementation's Sleep
	runs := 0
	r.OnReport = func(Report) { runs++ }
	r.Start(context.Background())
	r.Stop()
	r.Stop()
	time.Sleep(20 * time.Millisecond)
	if runs != 0 {
		t.Errorf("a run happened despite Stop during the initial delay")
	}
	if NewReconciler(&fakeSource{}, &fakeNode{}, nil, ReconciliationConfig{Interval: 0}, nil).cfg.Interval <= 0 {
		t.Error("zero interval not defaulted (NewTicker would panic)")
	}
}

// ── circuit breaker additions ──────────────────────────────────────────────

// HALF-OPEN admits exactly one probe.
func TestBreakerHalfOpenAdmitsOneProbe(t *testing.T) {
	cb := NewCircuitBreaker(1, time.Millisecond, nil)
	cb.RecordFailure(errors.New("x"))
	time.Sleep(5 * time.Millisecond)
	admitted := 0
	for i := 0; i < 5; i++ {
		if cb.Allow() == nil {
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("HALF-OPEN admitted %d callers, want exactly one probe", admitted)
	}
	cb.RecordSuccess()
	if cb.Allow() != nil {
		t.Error("closed after a successful probe, but Allow refused")
	}
}

// Per-request errors must not move the breaker; systemic ones must.
func TestRecordResultIgnoresPerRequestErrors(t *testing.T) {
	cb := NewCircuitBreaker(3, time.Hour, nil)
	perRequest := []error{
		fmt.Errorf("decode: %w", address.ErrInvalidChecksum),
		fmt.Errorf("build: %w", tx.ErrBelowDust),
		fmt.Errorf("build: %w", tx.ErrInsufficientFunds),
		fmt.Errorf("build: %w", tx.ErrNoOutputs),
		fmt.Errorf("build: %w", tx.ErrTooHeavy),
		fmt.Errorf("build: %w", tx.ErrEmptyScript),
		fmt.Errorf("build: %w", tx.ErrNotUSDSOQScript),
		fmt.Errorf("broadcast: %w", &rpc.Error{Code: rpc.CodeVerifyRejected, Message: "rejected"}),
	}
	for i := 0; i < 3; i++ {
		for _, e := range perRequest {
			if cb.RecordResult(e) {
				t.Errorf("per-request error counted: %v", e)
			}
		}
	}
	if err := cb.Allow(); err != nil {
		t.Fatalf("bad requests halted the system: %v", err)
	}
	systemic := []error{
		fmt.Errorf("node: %w", rpc.ErrTransient),
		fmt.Errorf("broadcast: %w", rpc.ErrUnknownOutcome),
		errors.New("something unclassified"),
	}
	for _, e := range systemic {
		if !cb.RecordResult(e) {
			t.Errorf("systemic error not counted: %v", e)
		}
	}
	if cb.Allow() == nil {
		t.Error("three systemic failures did not open the breaker")
	}
	custom := errors.New("my per-request error")
	cb2 := NewCircuitBreaker(1, time.Hour, nil)
	cb2.PerRequestErrors = []error{custom}
	if cb2.RecordResult(fmt.Errorf("wrapped: %w", custom)) || cb2.Allow() != nil {
		t.Error("PerRequestErrors extension not honoured")
	}
}

// Callbacks run outside the lock, so a callback may read the breaker.
func TestStateChangeCallbackMayReadTheBreaker(t *testing.T) {
	cb := NewCircuitBreaker(1, time.Hour, nil)
	done := make(chan struct{})
	cb.OnStateChange = func(from, to string, n int, lastErr string) {
		cb.State() // would deadlock under the old implementation
		close(done)
	}
	go cb.RecordFailure(errors.New("x"))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("OnStateChange deadlocked reading the breaker")
	}
}

func TestTripOpensImmediately(t *testing.T) {
	cb := NewCircuitBreaker(5, time.Hour, nil)
	var mu sync.Mutex
	var transitions []string
	cb.OnStateChange = func(from, to string, _ int, _ string) {
		mu.Lock()
		transitions = append(transitions, from+">"+to)
		mu.Unlock()
	}
	cb.Trip(errors.New("reconciler mismatch"))
	if cb.Allow() == nil {
		t.Fatal("Trip did not halt the breaker")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(transitions) != 1 || transitions[0] != "CLOSED>HALTED" {
		t.Errorf("transitions %v", transitions)
	}
}

// cancellingNode ends the context on its nth GetTxOut and answers as a node
// under an ended context would.
type cancellingNode struct {
	fakeNode
	cancel context.CancelFunc
	onCall int
	calls  int
}

func (n *cancellingNode) GetTxOut(ctx context.Context, txid string, vout uint32, mem bool) (*rpc.TxOut, error) {
	n.calls++
	if n.calls == n.onCall {
		n.cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return n.fakeNode.GetTxOut(ctx, txid, vout, mem)
}

// A run the context ends before it has found anything is Incomplete and
// reported, but it is not a mismatch: no alert, no trip. A shutdown mid-run
// must not page or halt the next start.
func TestRunEndedByTheContextDoesNotTripOrAlert(t *testing.T) {
	src := &fakeSource{utxos: []types.UTXO{{TxID: "a", Vout: 0, Value: 10}}}
	node := &fakeNode{outs: map[string]*rpc.TxOut{"a:0": {Value: 10}}}
	cb := NewCircuitBreaker(3, time.Minute, nil)
	cfg := DefaultReconciliationConfig()
	r := NewReconciler(src, node, cb, cfg, nil)
	alerted := false
	r.OnAlert = func(string) { alerted = true }
	reported := false
	r.OnReport = func(Report) { reported = true }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	src.refreshErr = fmt.Errorf("refresh: %w", ctx.Err())
	rep := r.Run(ctx)
	if rep.Incomplete == nil || !errors.Is(rep.Incomplete, context.Canceled) {
		t.Fatalf("report %+v, want Incomplete with the context's error", rep)
	}
	if !reported || alerted {
		t.Fatalf("reported=%v alerted=%v, want reported and not alerted", reported, alerted)
	}
	if st, _, _, _ := cb.State(); st != CircuitClosed {
		t.Fatalf("breaker %s after a run the context ended, want CLOSED", st)
	}
	// A run the context ends AFTER it has found a mismatch is a mismatch: the
	// node answers the first outpoint with another value, then the context
	// ends on the second. The finding stands, the alert fires, the breaker trips.
	src2 := &fakeSource{utxos: []types.UTXO{{TxID: rTxA, Vout: 0, Value: 150_000_000}, {TxID: rTxB, Vout: 0, Value: 10}}, at: time.Now()}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	node2 := &cancellingNode{fakeNode: fakeNode{synced: true, outs: map[string]*rpc.TxOut{rTxA + ":0": {Value: 1}}}, cancel: cancel2, onCall: 2}
	cb2 := NewCircuitBreaker(3, time.Minute, nil)
	r2 := NewReconciler(src2, node2, cb2, cfg, nil)
	alerted2 := ""
	r2.OnAlert = func(m string) { alerted2 = m }
	rep = r2.Run(ctx2)
	if len(rep.Findings) != 1 || !errors.Is(rep.Incomplete, context.Canceled) {
		t.Fatalf("report %+v, want one finding and the context's error", rep)
	}
	if alerted2 == "" || !strings.Contains(alerted2, rTxA) {
		t.Fatalf("a mismatch found before the context ended was not alerted with its full txid: %q", alerted2)
	}
	if st, _, _, _ := cb2.State(); st != CircuitHalted {
		t.Fatalf("breaker %s after a run that found a mismatch and was then cancelled, want HALTED", st)
	}
	// The control: the same Incomplete report under a live context trips it.
	src.refreshErr = errors.New("indexer down")
	r.Run(context.Background())
	if st, _, _, _ := cb.State(); st != CircuitHalted || !alerted {
		t.Fatalf("breaker %s alerted=%v after a real incomplete run, want HALTED and alerted", st, alerted)
	}
}
