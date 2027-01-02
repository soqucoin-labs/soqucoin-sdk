// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import (
	"errors"
	"testing"
)

// TestNoStoreOpensWhereNoLockIsTaken holds the refusal on a system whose lock
// the command does not take: no command gets past the store.
func TestNoStoreOpensWhereNoLockIsTaken(t *testing.T) {
	if _, err := lockDir(t.TempDir()); !errors.Is(err, errHeld) {
		t.Errorf("lockDir answered %v, want errHeld", err)
	}
}
