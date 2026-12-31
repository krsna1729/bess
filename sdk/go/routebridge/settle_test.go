// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/krsna1729/bess/sdk/go/router"
)

// Held routes are settled while a write or a dump backs off, and a failure
// leaves the rest to the retry.
func TestABackoffSettlesHeldRoutes(t *testing.T) {
	calls := 0
	b := &Bridge{held: true, ready: make(chan struct{})}
	b.settle = func(context.Context) (router.Result, error) {
		if calls++; calls == 3 {
			return router.Result{}, nil
		}
		return router.Result{Waiting: 1}, nil
	}
	start := time.Now()
	b.pause(t.Context(), start.Add(20*settlePoll))
	if calls != 3 || b.held || time.Since(start) < 20*settlePoll {
		t.Fatalf("%d settles, held %v, after %v", calls, b.held, time.Since(start))
	}
	calls, b.held = 0, true
	b.settle = func(context.Context) (router.Result, error) {
		calls++
		return router.Result{Waiting: 1}, errors.New("refused")
	}
	b.pause(t.Context(), time.Now().Add(10*settlePoll))
	if calls != 1 || !b.held {
		t.Fatalf("%d settles after a failure, held %v", calls, b.held)
	}
}

// Ready waits for the first table's held routes, not for every later one.
func TestReadyDoesNotWaitForLaterGateways(t *testing.T) {
	b := &Bridge{held: true, ready: make(chan struct{})}
	closed := func() bool {
		select {
		case <-b.ready:
			return true
		default:
			return false
		}
	}
	if b.announce(); closed() {
		t.Fatal("ready before any table")
	}
	b.first = time.Now()
	if b.announce(); closed() {
		t.Fatal("ready with the first table held")
	}
	b.first = time.Now().Add(-ResolveWait)
	if b.announce(); !closed() {
		t.Fatal("still not ready after ResolveWait")
	}
	b.announce() // once
}
