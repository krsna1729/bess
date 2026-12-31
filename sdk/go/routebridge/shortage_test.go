// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/krsna1729/bess/sdk/go/router"
)

// A shortage is noted and logged once per reason; it is no failure, so it
// asks for no dump, no backoff and no settling. A failure stays one.
func TestAShortageIsNoFailure(t *testing.T) {
	var out bytes.Buffer
	b := &Bridge{log: slog.New(slog.NewTextHandler(&out, nil))}
	for i := range 6 {
		reason := []string{"ids", "groups"}[i/3]
		if err := b.wrote(router.Result{Starved: 1 + i}, &router.ShortageError{Routes: 1 + i, Reason: reason}); err != nil || b.held || b.shortage != reason {
			t.Fatalf("%v, held %v, %q", err, b.held, b.shortage)
		}
	}
	if n := strings.Count(out.String(), "level=WARN"); n != 2 || b.reread.IsZero() || b.every != starvePoll {
		t.Fatalf("%d warnings, reread in %v: %s", n, time.Until(b.reread), out.String())
	}
	failure := errors.New("refused")
	if err := b.wrote(router.Result{}, failure); err != failure || !b.held || b.shortage == "" {
		t.Fatalf("%v, held %v, %q", err, b.held, b.shortage)
	}
	if err := b.wrote(router.Result{}, nil); err != nil || b.held || b.shortage != "" || strings.Count(out.String(), "level=INFO") != 1 {
		t.Fatalf("%v, held %v, %q: %s", err, b.held, b.shortage, out.String())
	}
}
