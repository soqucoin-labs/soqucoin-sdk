// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build unix

package swap

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

// A named pipe under a record's name has the right mode and no length. Read
// as a file it would hold the store's lock until someone wrote to it.
func TestANamedPipeIsNotRead(t *testing.T) {
	s := newStore(t)
	r := sampleRecord(t, Initiator)
	if err := syscall.Mkfifo(s.path(r.ID), 0o600); err != nil {
		t.Skipf("no named pipe here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Get(r.ID)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRecord) {
			t.Fatalf("Get of a named pipe: %v, want ErrRecord", err)
		}
	case <-time.After(2 * time.Second):
		// Let the reader go: a writer that opens and closes ends its read.
		if w, err := os.OpenFile(s.path(r.ID), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("Get waits on a named pipe")
	}
	if err := s.Create(r); !errors.Is(err, ErrHeld) {
		t.Fatalf("Create over a named pipe: %v, want ErrHeld", err)
	}
}
