// SPDX-License-Identifier: BSD-3-Clause
package bess

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/krsna1729/bess/sdk/go/controlv2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/stats"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
)

// Count actual frames sent by gRPC in both parallel modes. No probe is
// installed in the cross-language, single-caller runs.
type comparisonFrames struct{ sent atomic.Int64 }
type comparisonRPCKey struct{}

func (s *comparisonFrames) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	return context.WithValue(ctx, comparisonRPCKey{}, info.FullMethodName == pb.Control_TransactionChannel_FullMethodName)
}
func (s *comparisonFrames) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if _, ok := event.(*stats.OutPayload); ok && ctx.Value(comparisonRPCKey{}) == true {
		s.sent.Add(1)
	}
}
func (*comparisonFrames) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}
func (*comparisonFrames) HandleConn(context.Context, stats.ConnStats) {}

// Invoked by sdk_comparison.py using a compiled Go test binary.
func TestSDKComparison(t *testing.T) {
	address := os.Getenv("SDK_COMPARE_ADDR")
	if address == "" {
		t.Skip("use sdk_comparison.py to run the three SDKs")
	}
	mode := os.Getenv("SDK_COMPARE_MODE")
	count, err := strconv.Atoi(os.Getenv("SDK_COMPARE_COUNT"))
	callers := 1
	if mode == "parallel-single" || mode == "parallel-batch" {
		callers = 8
	}
	if err != nil || count < 2*callers || count > 1_000_000 || count%(2*callers) != 0 ||
		(mode != "build" && mode != "unary" && mode != "stream" && callers == 1) {
		t.Fatal("invalid mode or count")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	frames := &comparisonFrames{}
	var options []grpc.DialOption
	if callers > 1 {
		options = append(options, grpc.WithStatsHandler(frames))
	}
	var c *Client
	if mode == "build" || mode == "unary" {
		c, err = Dial(address, options...)
	} else {
		c, err = DialTransactionStreams(address, 1, options...)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := c.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if mode == "parallel-single" {
		c.t.(*transactionStreams).singleFrames = true
	}
	resource, err := c.Resource(ctx, "sdk_compare/rules")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := c.Schema(ctx)
	if err != nil {
		t.Fatal(err)
	}
	files, err := protodesc.NewFiles(schema.GetDescriptors())
	if err != nil {
		t.Fatal(err)
	}
	message := func(typ, value string) proto.Message {
		desc, descErr := files.FindDescriptorByName(protoreflect.FullName(typ))
		if descErr != nil {
			t.Fatal(descErr)
		}
		m := dynamicpb.NewMessage(desc.(protoreflect.MessageDescriptor))
		if decodeErr := protojson.Unmarshal([]byte(value), m); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		return m
	}
	keys := make([]proto.Message, callers)
	for i := range keys {
		wire := base64.StdEncoding.EncodeToString([]byte{11, 0, 0, byte(i + 1)})
		keys[i] = message(resource.KeyType, fmt.Sprintf(`{"fields":[{"value_bin":%q}]}`, wire))
	}
	gates := [2]proto.Message{message(resource.ValueType, `{"gate":1}`), message(resource.ValueType, `{"gate":2}`)}
	local := mode == "build"
	build := func(lane, i int) (*Transaction, error) {
		tx := c.Transaction()
		return tx, tx.Upsert(resource, keys[lane], gates[i%2])
	}
	run := func(lane, n int, latency []int64) error {
		for i := range n {
			var before time.Time
			if latency != nil {
				before = time.Now()
			}
			tx, buildErr := build(lane, i)
			if buildErr != nil {
				return buildErr
			}
			if local {
				continue
			}
			result, commitErr := tx.Commit(ctx)
			if commitErr != nil {
				return commitErr
			}
			if latency != nil {
				latency[i] = time.Since(before).Nanoseconds()
			}
			record := result.Record
			if result.Replayed || result.DaemonEpoch != resource.DaemonEpoch || record.GetRequestId() != tx.RequestID ||
				record.GetOutcome() != pb.TransactionRecord_OUTCOME_APPLIED || len(record.GetOps()) != 1 ||
				record.GetOps()[0].GetStatus() != pb.TransactionOpResult_STATUS_APPLIED {
				return fmt.Errorf("unexpected receipt for %s", tx.RequestID)
			}
		}
		return nil
	}
	for lane := range callers {
		if err = run(lane, 32, nil); err != nil {
			t.Fatal(err)
		}
	}
	var latency []int64
	if !local {
		latency = make([]int64, count)
	}
	frames.sent.Store(0)
	var elapsed time.Duration
	if callers == 1 {
		start := time.Now()
		err = run(0, count, latency)
		elapsed = time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		start := make(chan struct{})
		results := make(chan error, callers)
		var ready sync.WaitGroup
		ready.Add(callers)
		n := count / callers
		for lane := range callers {
			go func() {
				ready.Done()
				<-start
				results <- run(lane, n, latency[lane*n:(lane+1)*n])
			}()
		}
		ready.Wait()
		before := time.Now()
		close(start)
		for range callers {
			if laneErr := <-results; laneErr != nil {
				t.Error(laneErr)
			}
		}
		elapsed = time.Since(before)
		if t.Failed() {
			return
		}
	}
	var p50, p99 int64
	if !local {
		slices.Sort(latency)
		p50, p99 = latency[(count*50+99)/100-1], latency[(count*99+99)/100-1]
	}
	sent := frames.sent.Load()
	if mode == "stream" {
		sent = int64(count) // one synchronous caller, no other work to coalesce
	}
	if (mode == "parallel-single" && sent != int64(count)) ||
		(mode == "parallel-batch" && (sent <= 0 || sent >= int64(count))) {
		t.Fatal("unexpected number of transaction frames:", sent)
	}
	result, err := json.Marshal(map[string]int64{"count": int64(count), "wall_ns": elapsed.Nanoseconds(),
		"p50_ns": p50, "p99_ns": p99, "frames": sent})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("SDK_COMPARE " + string(result))
}
