// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"fmt"
	"os"
	"syscall"
)

// lockDir takes the operating system's lock of the store's directory for the
// process, without waiting, and returns what gives it up. A directory another
// process holds, or one whose file system takes no lock, is errHeld. The
// system drops the lock when the process ends, however it ends.
func lockDir(dir string) (func(), error) {
	d, err := os.Open(dir) //nolint:gosec // the operator's own path
	if err != nil {
		return func() {}, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = d.Close()
		return func() {}, fmt.Errorf("%w: %s: %v", errHeld, dir, err)
	}
	return func() { _ = d.Close() }, nil
}
