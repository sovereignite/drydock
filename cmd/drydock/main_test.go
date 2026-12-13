// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"errors"
	"testing"

	"github.com/sovereignite/signal/socket"
)

func TestRunNeedsItsSocket(t *testing.T) {
	if err := run(nil); !errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run() = %v, want ErrNotActivated", err)
	}
}

func TestRunRejectsArguments(t *testing.T) {
	if err := run([]string{"status"}); err == nil || errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run(status) = %v", err)
	}
}
