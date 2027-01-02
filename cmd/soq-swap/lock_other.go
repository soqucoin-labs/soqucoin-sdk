// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import "fmt"

// lockDir refuses: on this system the command takes no lock of the store's
// directory, and without one two processes could fund one lock twice.
func lockDir(dir string) (func(), error) {
	return func() {}, fmt.Errorf("%w: %s: no lock is taken on this system", errHeld, dir)
}
