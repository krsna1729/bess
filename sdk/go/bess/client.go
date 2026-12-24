// SPDX-License-Identifier: BSD-3-Clause

// Package bess is a thin client for BESS's generic control API (control_v2,
// roadmap M27). It has the same guarantees as the C++ SDK (sdk/cpp,
// docs/control-sdk.md): one request id per logical transaction, kept across
// retries; after a send without an answer the outcome is asked for, never
// assumed, and the request is sent again only once GetTransaction answered
// "not known" under the daemon epoch the commit started with; an answer from
// any other epoch is ErrDaemonRestarted; typed resources are checked before
// anything is sent; a resource handle is bound to the daemon epoch it was
// discovered under, and one from before a restart the client has seen is
// refused (StaleResourceError), never sent; and outcomes are typed. It holds no application
// semantics: resources are whatever modules registered ("<module>/<table>"),
// keys and values their own protobuf messages.
//
//	client, err := bess.Dial("localhost:10514")
//	rules, err := client.Resource(ctx, "em0/rules")
//	tx := client.Transaction()
//	err = tx.Upsert(rules, key, value)
//	applied, err := tx.Commit(ctx)
//
// Desired state: NewPipeline assembles a control_v2 Pipeline (or edits the
// snapshot Client.Pipeline returns); the daemon validates, diffs, plans and
// applies it. ApplyPipeline retries a busy answer and never a conflict
// (PipelineConflictError) or a refusal; with no request id, no answer is a
// TransportError and nothing is resent: read Pipeline again, or apply with
// WithExpectedVersion so a second application conflicts.
//
// Generations restart with the daemon, so a version is a generation and the
// daemon epoch it belongs to (PipelineVersion). Every mutating request names
// the epoch it was built under (D-106): a transaction its resources', an
// apply its expected version's, else the last one the client saw. A
// restarted daemon refuses it: DaemonRestartedError with Refused set,
// nothing applied there.
package bess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

// errorDetailKey is the trailer that carries a failed call's ErrorDetail.
const errorDetailKey = "bess-error-bin"

// MaxMessageBytes is what bessd accepts and sends (D-026).
const MaxMessageBytes = 64 << 20

// -- errors --------------------------------------------------------------------

// InvalidRequestError: this call was refused before anything was applied
// (bad resource, key or value, capacity, or a request id reused with other contents).
type InvalidRequestError struct {
	Message string
	Code    codes.Code      // the refusal's gRPC status (codes.OK: local validation)
	Detail  *pb.ErrorDetail // the server's detail, when it sent one
}

func (e *InvalidRequestError) Error() string { return "bess: invalid request: " + e.Message }

// ConflictError: expected_generation no longer matched; this attempt tried
// nothing. AfterUnknownAttempt: an earlier send of the same commit went
// unanswered and may have applied (its record since aged out): re-read the
// state.
type ConflictError struct {
	Record              *pb.TransactionRecord
	AfterUnknownAttempt bool
}

func (e *ConflictError) Error() string {
	s := fmt.Sprintf("bess: generation moved on (now %d)", e.Record.GetGeneration())
	if e.AfterUnknownAttempt {
		s += "; an earlier unanswered attempt may have applied"
	}
	return s
}

// OpFailure is one failing operation of a rejected transaction. Index is its
// place in the record's results: the plain operations in the order they were
// added, then each ReplaceScope or EraseScope in order, its objects and then
// its scope. Replacement and Object locate it in the caller's terms:
// Replacement is -1 for a plain operation (Index is then its place among
// them), else the replacement's place among them; Object is the object's
// place in that replacement, or -1 for its scope (a refused retirement of an
// old Version's entry is reported there, naming the key).
type OpFailure struct {
	Index       int
	Error       string
	Replacement int
	Object      int
}

// RejectedError: an operation failed and nothing changed, replacements
// included (D-213).
type RejectedError struct {
	Record   *pb.TransactionRecord
	Failures []OpFailure
}

func (e *RejectedError) Error() string {
	parts := make([]string, len(e.Failures))
	for i, f := range e.Failures {
		parts[i] = fmt.Sprintf("#%d %s", f.Index, f.Error)
	}
	return "bess: transaction rejected: " + strings.Join(parts, "; ")
}

// BusyError: the dataplane stayed busy through every attempt, and every send
// was answered (nothing applied).
type BusyError struct {
	Attempts int
	Detail   *pb.ErrorDetail // the daemon's, when the last attempt was answered with one
}

func (e *BusyError) Error() string {
	if e.Detail.GetMessage() != "" {
		return fmt.Sprintf("bess: still busy after %d attempts: %s", e.Attempts, e.Detail.GetMessage())
	}
	return fmt.Sprintf("bess: still busy after %d attempts", e.Attempts)
}

// TransportError: no answer. The outcome is unknown, not failed; ask
// GetTransaction(RequestID) later.
type TransportError struct {
	RequestID string
	Code      codes.Code
}

func (e *TransportError) Error() string {
	// Only a transaction has a request id; other calls report the code alone.
	if e.RequestID == "" {
		return fmt.Sprintf("bess: no answer: %s", e.Code)
	}
	return fmt.Sprintf("bess: no answer for %q: %s", e.RequestID, e.Code)
}

// PipelineConflictError: ApplyPipeline's expected generation no longer
// matched; nothing changed.
type PipelineConflictError struct {
	Message string
	Detail  *pb.ErrorDetail
}

func (e *PipelineConflictError) Error() string { return "bess: pipeline conflict: " + e.Message }

// DaemonRestartedError: the daemon restarted under the request. Refused: the
// daemon refused the request for naming epoch From (D-106), so nothing of it
// was applied in the running daemon. Otherwise an answer came from epoch To
// (to a status question after an unanswered send, or on an event stream): what
// happened on the old daemon is lost. Either way, re-read the state before
// deciding again.
type DaemonRestartedError struct {
	From, To uint64
	Refused  bool
}

func (e *DaemonRestartedError) Error() string {
	s := fmt.Sprintf("bess: the daemon restarted (epoch %d -> %d)", e.From, e.To)
	if e.Refused {
		s += ": refused, nothing applied"
	}
	return s
}

// StaleResourceError: a resource handle, or a transaction built with one,
// from an earlier daemon epoch than the one the client has seen. Nothing was
// sent: look the resource up again and rebuild the transaction.
type StaleResourceError struct {
	Resource      string // empty: the transaction as a whole
	Bound, Daemon uint64
}

func (e *StaleResourceError) Error() string {
	what := "the transaction"
	if e.Resource != "" {
		what = fmt.Sprintf("resource %q", e.Resource)
	}
	return fmt.Sprintf("bess: %s belongs to daemon epoch %d, not %d: look the resource up again",
		what, e.Bound, e.Daemon)
}

// -- results -------------------------------------------------------------------

// Applied is a transaction that was applied.
type Applied struct {
	RequestID   string
	Generation  uint64
	Visibility  pb.TransactionRecord_Visibility
	Replayed    bool // an earlier identical request's recorded outcome
	DaemonEpoch uint64
	Record      *pb.TransactionRecord
}

// Resource is a transactional resource, its key and value message types, and
// the daemon epoch it was discovered under (valid only in that epoch). A
// singleton (D-129) holds one value: Transaction.Set sets it; it has no key
// and no erase. One that requires paused workers is refused (*BusyError)
// while a worker runs its module.
type Resource struct {
	Name, KeyType, ValueType string
	DaemonEpoch              uint64
	Kind                     pb.TransactionResource_Kind // KIND_MAP or KIND_SINGLETON
	RequiresPausedWorkers    bool
}

// RetryPolicy: how long one RPC may take and how many RPCs a commit may make
// (status queries included: 2 is one send plus one question).
type RetryPolicy struct {
	AttemptTimeout time.Duration
	Attempts       int
	BusyBackoff    time.Duration // doubled per BUSY answer
}

// DefaultRetryPolicy is 5 s per RPC, 4 RPCs, 10 ms first backoff.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{AttemptTimeout: 5 * time.Second, Attempts: 4, BusyBackoff: 10 * time.Millisecond}
}

// -- transport -----------------------------------------------------------------

// transport is the RPCs, with each failed call's trailers (tests replace
// it).
type transport interface {
	apply(ctx context.Context, in *pb.ApplyTransactionRequest) (*pb.ApplyTransactionResponse, metadata.MD, error)
	get(ctx context.Context, in *pb.GetTransactionRequest) (*pb.GetTransactionResponse, metadata.MD, error)
	list(ctx context.Context) (*pb.ListTransactionResourcesResponse, metadata.MD, error)
	capabilities(ctx context.Context) (*pb.GetCapabilitiesResponse, metadata.MD, error)
	schema(ctx context.Context) (*pb.GetSchemaResponse, metadata.MD, error)
	metrics(ctx context.Context) (*pb.ListMetricsResponse, metadata.MD, error)
	watch(ctx context.Context, in *pb.WatchEventsRequest) (eventStream, error)
	// pipeline is one desired-state RPC: in is a Get/Validate/Diff/Plan/
	// ApplyPipelineRequest, the response the matching response.
	pipeline(ctx context.Context, in proto.Message) (proto.Message, metadata.MD, error)
	// admin is one epoch-checked call that is not retried -- an Admin RPC
	// (D-107) or InvokeAction (D-129): in is its request, the response the
	// matching response.
	admin(ctx context.Context, in proto.Message) (proto.Message, metadata.MD, error)
}

// eventStream is what WatchEvents reads (the gRPC client stream, or a test's).
type eventStream interface {
	Recv() (*pb.Event, error)
}

type grpcTransport struct {
	c pb.ControlClient
	a pb.AdminClient
}

func (t grpcTransport) apply(ctx context.Context, in *pb.ApplyTransactionRequest) (*pb.ApplyTransactionResponse, metadata.MD, error) {
	var md metadata.MD
	r, err := t.c.ApplyTransaction(ctx, in, grpc.Trailer(&md))
	return r, md, err
}

func (t grpcTransport) get(ctx context.Context, in *pb.GetTransactionRequest) (*pb.GetTransactionResponse, metadata.MD, error) {
	var md metadata.MD
	r, err := t.c.GetTransaction(ctx, in, grpc.Trailer(&md))
	return r, md, err
}

func (t grpcTransport) list(ctx context.Context) (*pb.ListTransactionResourcesResponse, metadata.MD, error) {
	var md metadata.MD
	r, err := t.c.ListTransactionResources(ctx, &pb.ListTransactionResourcesRequest{}, grpc.Trailer(&md))
	return r, md, err
}

func (t grpcTransport) capabilities(ctx context.Context) (*pb.GetCapabilitiesResponse, metadata.MD, error) {
	var md metadata.MD
	r, err := t.c.GetCapabilities(ctx, &pb.GetCapabilitiesRequest{}, grpc.Trailer(&md))
	return r, md, err
}

func (t grpcTransport) schema(ctx context.Context) (*pb.GetSchemaResponse, metadata.MD, error) {
	var md metadata.MD
	r, err := t.c.GetSchema(ctx, &pb.GetSchemaRequest{}, grpc.Trailer(&md))
	return r, md, err
}

func (t grpcTransport) metrics(ctx context.Context) (*pb.ListMetricsResponse, metadata.MD, error) {
	var md metadata.MD
	r, err := t.c.ListMetrics(ctx, &pb.ListMetricsRequest{}, grpc.Trailer(&md))
	return r, md, err
}

func (t grpcTransport) watch(ctx context.Context, in *pb.WatchEventsRequest) (eventStream, error) {
	return t.c.WatchEvents(ctx, in)
}

func (t grpcTransport) pipeline(ctx context.Context, in proto.Message) (proto.Message, metadata.MD, error) {
	var md metadata.MD
	var r proto.Message
	var err error
	switch req := in.(type) {
	case *pb.GetPipelineRequest:
		r, err = t.c.GetPipeline(ctx, req, grpc.Trailer(&md))
	case *pb.ValidatePipelineRequest:
		r, err = t.c.ValidatePipeline(ctx, req, grpc.Trailer(&md))
	case *pb.DiffPipelineRequest:
		r, err = t.c.DiffPipeline(ctx, req, grpc.Trailer(&md))
	case *pb.PlanPipelineRequest:
		r, err = t.c.PlanPipeline(ctx, req, grpc.Trailer(&md))
	case *pb.ApplyPipelineRequest:
		r, err = t.c.ApplyPipeline(ctx, req, grpc.Trailer(&md))
	case *pb.ResetResourcesRequest:
		r, err = t.c.ResetResources(ctx, req, grpc.Trailer(&md))
	case *pb.GetResourceStatusRequest:
		r, err = t.c.GetResourceStatus(ctx, req, grpc.Trailer(&md))
	case *pb.GetSystemRequest:
		r, err = t.c.GetSystem(ctx, req, grpc.Trailer(&md))
	default:
		return nil, nil, fmt.Errorf("bess: not a pipeline request: %T", in)
	}
	return r, md, err
}

func (t grpcTransport) admin(ctx context.Context, in proto.Message) (proto.Message, metadata.MD, error) {
	var md metadata.MD
	var r proto.Message
	var err error
	switch req := in.(type) {
	case *pb.ImportPluginRequest:
		r, err = t.a.ImportPlugin(ctx, req, grpc.Trailer(&md))
	case *pb.UnloadPluginRequest:
		r, err = t.a.UnloadPlugin(ctx, req, grpc.Trailer(&md))
	case *pb.GetPortStatusRequest:
		r, err = t.a.GetPortStatus(ctx, req, grpc.Trailer(&md))
	case *pb.GetPacketPoolsRequest:
		r, err = t.a.GetPacketPools(ctx, req, grpc.Trailer(&md))
	case *pb.SetCaptureRequest:
		r, err = t.a.SetCapture(ctx, req, grpc.Trailer(&md))
	case *pb.PauseWorkersRequest:
		r, err = t.a.PauseWorkers(ctx, req, grpc.Trailer(&md))
	case *pb.ResumeWorkersRequest:
		r, err = t.a.ResumeWorkers(ctx, req, grpc.Trailer(&md))
	case *pb.ShutdownRequest:
		r, err = t.a.Shutdown(ctx, req, grpc.Trailer(&md))
	case *pb.InvokeActionRequest:
		r, err = t.c.InvokeAction(ctx, req, grpc.Trailer(&md))
	default:
		return nil, nil, fmt.Errorf("bess: not an Admin request: %T", in)
	}
	return r, md, err
}

// -- the client ----------------------------------------------------------------

// Client is one daemon's control endpoint. Safe for concurrent use; a
// Transaction is not.
type Client struct {
	t     transport
	retry RetryPolicy
	sleep func(context.Context, time.Duration) error

	mu             sync.Mutex
	resources      map[string]Resource
	epoch          uint64
	epochKnown     bool
	conn           *grpc.ClientConn
	control        pb.ControlClient // the generated client, for Control()
	closeTransport context.CancelFunc
}

// Dial connects to bessd's gRPC endpoint, plaintext unless opts carries
// grpc.WithTransportCredentials: credentials.NewTLS with the CA and, for
// mutual TLS, a client certificate dials a TLS listener (D-214). Go's
// crypto/tls offers the X25519MLKEM768 hybrid key exchange by default.
func Dial(target string, opts ...grpc.DialOption) (*Client, error) {
	opts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxMessageBytes),
			grpc.MaxCallSendMsgSize(MaxMessageBytes)),
	}, opts...)
	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, err
	}
	c := NewClient(conn, DefaultRetryPolicy())
	c.conn = conn
	return c, nil
}

// NewClient uses an existing connection.
func NewClient(conn grpc.ClientConnInterface, retry RetryPolicy) *Client {
	c := newClient(grpcTransport{c: pb.NewControlClient(conn), a: pb.NewAdminClient(conn)},
		retry, retryWait)
	c.control = pb.NewControlClient(conn)
	return c
}

func newClient(t transport, retry RetryPolicy, sleep func(context.Context, time.Duration) error) *Client {
	if retry.Attempts < 1 {
		retry.Attempts = 1
	}
	return &Client{t: t, retry: retry, sleep: sleep}
}

func retryWait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Close cancels owned transaction streams and closes a connection Dial opened.
func (c *Client) Close() error {
	if c.closeTransport != nil {
		c.closeTransport()
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// DaemonEpoch is the last epoch the daemon reported (false: none yet).
func (c *Client) DaemonEpoch() (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch, c.epochKnown
}

// Resources lists every transactional resource, by name (cached unless
// refresh).
func (c *Client) Resources(ctx context.Context, refresh bool) (map[string]Resource, error) {
	if !refresh {
		c.mu.Lock()
		cached := maps.Clone(c.resources)
		c.mu.Unlock()
		if cached != nil {
			return cached, nil // a copy: the caller may edit it
		}
	}
	actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	r, md, err := c.t.list(actx)
	if err != nil {
		if noAnswer(err, md) {
			return nil, &TransportError{Code: status.Code(err)}
		}
		return nil, translate(err, md)
	}
	found := make(map[string]Resource, len(r.GetResources()))
	for _, res := range r.GetResources() {
		kind := pb.TransactionResource_KIND_MAP // a daemon before D-129 sends none
		if res.GetKind() == pb.TransactionResource_KIND_SINGLETON {
			kind = pb.TransactionResource_KIND_SINGLETON
		}
		found[res.GetName()] = Resource{res.GetName(), res.GetKeyType(), res.GetValueType(),
			r.GetDaemonEpoch(), kind, res.GetRequiresPausedWorkers()}
	}
	c.observeEpoch(r.GetDaemonEpoch())
	c.mu.Lock()
	c.resources = found
	c.mu.Unlock()
	return maps.Clone(found), nil
}

// Capabilities is what the daemon offers (control_v2.GetCapabilities):
// version, RPCs, plugin API and granted capabilities, module classes,
// plugins, ports and resources. A daemon too old to serve it answers
// InvalidRequestError (UNIMPLEMENTED).
func (c *Client) Capabilities(ctx context.Context) (*pb.GetCapabilitiesResponse, error) {
	actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	r, md, err := c.t.capabilities(actx)
	if err != nil {
		if noAnswer(err, md) {
			return nil, &TransportError{Code: status.Code(err)}
		}
		return nil, translate(err, md)
	}
	c.observeEpoch(r.GetDaemonEpoch())
	return r, nil
}

// System returns one coherent snapshot of the daemon: its pipeline and
// placement, capabilities, and current resource and memory status.
func (c *Client) System(ctx context.Context, includeResources, includeMetadata bool) (*pb.GetSystemResponse, error) {
	req := &pb.GetSystemRequest{IncludeResources: includeResources, IncludeMetadata: includeMetadata}
	r, err := c.pipelineCall(ctx, req, false, 0)
	if err != nil {
		return nil, err
	}
	g := r.(*pb.GetSystemResponse)
	c.observeEpoch(g.GetDaemonEpoch())
	return g, nil
}

// Schema returns the argument types of every module class, port driver and
// module command, with the descriptors to encode them (GetSchema): what a
// client without generated code for them (a manifest, a UI) needs. Not
// cached: plugins change it.
func (c *Client) Schema(ctx context.Context) (*pb.GetSchemaResponse, error) {
	actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	r, md, err := c.t.schema(actx)
	if err != nil {
		if noAnswer(err, md) {
			return nil, &TransportError{Code: status.Code(err)}
		}
		return nil, translate(err, md)
	}
	c.observeEpoch(r.GetDaemonEpoch())
	return r, nil
}

// Supports reports whether the daemon serves rpc ("ApplyTransaction" or a
// full name). A daemon too old to answer GetCapabilities (UNIMPLEMENTED)
// serves none of the newer RPCs; any other failure is returned.
func (c *Client) Supports(ctx context.Context, rpc string) (bool, error) {
	r, err := c.Capabilities(ctx)
	if err != nil {
		var invalid *InvalidRequestError
		if errors.As(err, &invalid) && invalid.Code == codes.Unimplemented {
			return false, nil
		}
		return false, err
	}
	for _, name := range r.GetRpcs() {
		if name == rpc || strings.HasSuffix(name, "/"+rpc) {
			return true, nil
		}
	}
	return false, nil
}

// WatchEvents streams operational events (control_v2.WatchEvents), oldest
// first, from `from` (0: the next event); to resume from a saved sequence,
// pass the epoch it belongs to (0: unknown). With types, only those (gaps
// always). A "bess.gap" event names events the daemon no longer held. After a
// transport failure the stream resumes where it stopped, even before its
// first event. The event channel closes when ctx ends or on an error; then
// the error channel yields the error, if any, and closes: DaemonRestartedError
// when the daemon restarted (what was built from earlier events is gone:
// re-read the state, watch from 0). "bess.start" and "bess.progress" are not
// delivered.
func (c *Client) WatchEvents(ctx context.Context, from, epoch uint64, types ...string) (<-chan *pb.Event, <-chan error) {
	events := make(chan *pb.Event)
	errc := make(chan error, 1)
	go func() {
		defer close(errc)
		defer close(events)
		next := from
		backoff := c.retry.BusyBackoff
		for ctx.Err() == nil {
			stream, err := c.t.watch(ctx, &pb.WatchEventsRequest{FromSequence: next, Types: types, DaemonEpoch: epoch})
			for err == nil {
				var e *pb.Event
				if e, err = stream.Recv(); err != nil {
					break
				}
				if e.GetType() == "bess.restart" || (epoch != 0 && e.GetDaemonEpoch() != epoch) {
					c.observeEpoch(e.GetDaemonEpoch())
					errc <- &DaemonRestartedError{From: epoch, To: e.GetDaemonEpoch()}
					return
				}
				epoch = e.GetDaemonEpoch()
				switch e.GetType() {
				case "bess.start":
					next = e.GetSequence()
					continue
				case "bess.progress":
					next = e.GetSequence() + 1
					continue
				case "bess.gap":
					next = e.GetGapTo()
				default:
					next = e.GetSequence() + 1
				}
				select {
				case events <- e:
				case <-ctx.Done():
					return
				}
			}
			if ctx.Err() != nil {
				return
			}
			if !noAnswer(err, nil) {
				errc <- translate(err, nil)
				return
			}
			if c.sleep(ctx, backoff) != nil {
				return
			}
			backoff = min(backoff*2, time.Second)
		}
	}()
	return events, errc
}

// Metrics is every metric sample (control_v2.ListMetrics).
func (c *Client) Metrics(ctx context.Context) ([]*pb.MetricSample, error) {
	actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	r, md, err := c.t.metrics(actx)
	if err != nil {
		if noAnswer(err, md) {
			return nil, &TransportError{Code: status.Code(err)}
		}
		return nil, translate(err, md)
	}
	c.observeEpoch(r.GetDaemonEpoch())
	return r.GetSamples(), nil
}

// Resource is the resource name; InvalidRequestError if no module
// registered it.
func (c *Client) Resource(ctx context.Context, name string) (Resource, error) {
	// Return the cached value, not a clone of every resource. Resources keeps
	// its map private; a Resource is a value with no mutable fields.
	c.mu.Lock()
	cached, ok := c.resources[name]
	c.mu.Unlock()
	if ok {
		return cached, nil
	}
	for _, refresh := range []bool{false, true} {
		all, err := c.Resources(ctx, refresh)
		if err != nil {
			return Resource{}, err
		}
		if r, ok := all[name]; ok {
			return r, nil
		}
	}
	return Resource{}, &InvalidRequestError{Message: fmt.Sprintf("no transactional resource %q", name)}
}

// -- desired state ----------------------------------------------------------------

// PipelineVersion is a pipeline generation and the daemon epoch it belongs
// to: generations restart with the daemon (D-106). ResourceGeneration
// (D-129) is the dataplane transaction generation resource contents were
// read at, when the snapshot included resources or the diff/plan's pipeline
// listed some; WithExpectedVersion then refuses (PipelineConflictError) if
// resource contents moved since.
type PipelineVersion struct {
	Generation, DaemonEpoch uint64
	ResourceGeneration      *uint64
}

// PipelineSnapshot is the active pipeline and its version. Workers is where
// the daemon runs each worker it was asked about (observed, by wid; D-123):
// Core is set for an automatic worker too, so a tool that let the daemon place
// its workers can read back which CPUs it got. Empty against a daemon that
// predates the field.
type PipelineSnapshot struct {
	Pipeline *pb.Pipeline
	Version  PipelineVersion
	Workers  []*pb.WorkerPlacement
	Metadata *pb.MetadataReport
}

// PipelineQuery selects what Pipeline reads besides the topology (D-129).
type PipelineQuery func(*pb.GetPipelineRequest)

// WithResources includes resource contents (of the named resources; none
// named: all), so the snapshot applies back as a no-op.
func WithResources(names ...string) PipelineQuery {
	return func(r *pb.GetPipelineRequest) {
		r.IncludeResources = true
		r.Resources = names
	}
}

// WithMetadata includes the metadata report from the last pipeline resolution.
func WithMetadata() PipelineQuery {
	return func(r *pb.GetPipelineRequest) { r.IncludeMetadata = true }
}

// Control returns the generated control client for callers that need raw gRPC
// options. It is nil on a Client built by this package's tests with a fake.
func (c *Client) Control() pb.ControlClient { return c.control }

// Pipeline is the active pipeline as desired state.
func (c *Client) Pipeline(ctx context.Context, query ...PipelineQuery) (PipelineSnapshot, error) {
	req := &pb.GetPipelineRequest{}
	for _, q := range query {
		q(req)
	}
	r, err := c.pipelineCall(ctx, req, false, 0)
	if err != nil {
		return PipelineSnapshot{}, err
	}
	g := r.(*pb.GetPipelineResponse)
	c.observeEpoch(g.GetDaemonEpoch())
	v := PipelineVersion{Generation: g.GetGeneration(), DaemonEpoch: g.GetDaemonEpoch()}
	if req.IncludeResources {
		v.ResourceGeneration = proto.Uint64(g.GetResourceGeneration())
	}
	return PipelineSnapshot{
		Pipeline: g.GetPipeline(),
		Version:  v,
		Workers:  g.GetWorkers(),
		Metadata: g.GetMetadata(),
	}, nil
}

// ValidatePipeline is the daemon's canonical form of p and what each of its
// modules would promise about its state, by module name (D-180)
// (InvalidRequestError if p is invalid).
func (c *Client) ValidatePipeline(ctx context.Context, p *pb.Pipeline) (*pb.Pipeline, map[string]*pb.ModuleCapabilities, error) {
	r, err := c.pipelineCall(ctx, &pb.ValidatePipelineRequest{Pipeline: p}, false, 0)
	if err != nil {
		return nil, nil, err
	}
	v := r.(*pb.ValidatePipelineResponse)
	return v.GetNormalized(), v.GetCapabilities(), nil
}

// versionOf is a diff's or plan's version: with the resource generation when
// the pipeline lists resources.
func versionOf(p *pb.Pipeline, generation, epoch, resources uint64) PipelineVersion {
	v := PipelineVersion{Generation: generation, DaemonEpoch: epoch}
	if len(p.GetResources()) > 0 {
		v.ResourceGeneration = proto.Uint64(resources)
	}
	return v
}

// DiffPipeline is what applying p would change, and the version it was
// taken against.
func (c *Client) DiffPipeline(ctx context.Context, p *pb.Pipeline) (*pb.PipelineDiff, PipelineVersion, error) {
	r, err := c.pipelineCall(ctx, &pb.DiffPipelineRequest{Pipeline: p}, false, 0)
	if err != nil {
		return nil, PipelineVersion{}, err
	}
	d := r.(*pb.DiffPipelineResponse)
	c.observeEpoch(d.GetDaemonEpoch())
	return d.GetDiff(), versionOf(p, d.GetGeneration(), d.GetDaemonEpoch(), d.GetResourceGeneration()), nil
}

// PlanPipeline is the daemon's plan for p, and the version it was made
// against.
func (c *Client) PlanPipeline(ctx context.Context, p *pb.Pipeline) ([]*pb.PlanStep, PipelineVersion, error) {
	r, err := c.pipelineCall(ctx, &pb.PlanPipelineRequest{Pipeline: p}, false, 0)
	if err != nil {
		return nil, PipelineVersion{}, err
	}
	pl := r.(*pb.PlanPipelineResponse)
	c.observeEpoch(pl.GetDaemonEpoch())
	return pl.GetSteps(), versionOf(p, pl.GetGeneration(), pl.GetDaemonEpoch(), pl.GetResourceGeneration()), nil
}

// PipelineOption sets an ApplyPipeline option.
type PipelineOption func(*pb.ApplyPipelineRequest)

// WithExpectedVersion applies only if the active version is still v:
// PipelineConflictError if a generation moved, DaemonRestartedError if the
// epoch did.
func WithExpectedVersion(v PipelineVersion) PipelineOption {
	return func(r *pb.ApplyPipelineRequest) {
		r.ExpectedGeneration = proto.Uint64(v.Generation)
		r.DaemonEpoch = v.DaemonEpoch
		if v.ResourceGeneration != nil {
			r.ExpectedResourceGeneration = proto.Uint64(*v.ResourceGeneration)
		}
	}
}

// ApplyPipeline makes p the active pipeline, all or nothing (its listed
// resources' contents included). Without WithExpectedVersion it names the
// last epoch the client saw (asked for if none); with it, the version's
// epoch, as given.
func (c *Client) ApplyPipeline(ctx context.Context, p *pb.Pipeline, opts ...PipelineOption) (*pb.ApplyPipelineResponse, error) {
	req := &pb.ApplyPipelineRequest{Pipeline: p}
	for _, o := range opts {
		o(req)
	}
	if req.ExpectedGeneration == nil {
		epoch, err := c.knownEpoch(ctx)
		if err != nil {
			return nil, err
		}
		req.DaemonEpoch = epoch
	}
	r, err := c.pipelineCall(ctx, req, true, req.DaemonEpoch)
	if err != nil {
		return nil, err
	}
	a := r.(*pb.ApplyPipelineResponse)
	c.observeEpoch(a.GetDaemonEpoch())
	return a, nil
}

// knownEpoch is the epoch the client has seen, asked for if it has seen none.
func (c *Client) knownEpoch(ctx context.Context) (uint64, error) {
	if epoch, known := c.DaemonEpoch(); known {
		return epoch, nil
	}
	if _, err := c.Resources(ctx, true); err != nil { // any answer names the epoch
		return 0, err
	}
	epoch, _ := c.DaemonEpoch()
	return epoch, nil
}

// refusedEpoch: the daemon refused a request built under epoch sent (D-106).
func (c *Client) refusedEpoch(sent uint64, detail *pb.ErrorDetail) error {
	c.observeEpoch(detail.GetDaemonEpoch())
	return &DaemonRestartedError{From: sent, To: detail.GetDaemonEpoch(), Refused: true}
}

// pipelineCall runs a desired-state RPC. An answered refusal carries an
// ErrorDetail: CONFLICT is PipelineConflictError, EPOCH_MISMATCH a
// DaemonRestartedError from sentEpoch (the epoch a mutating request named),
// RESOURCE_BUSY is retried (retryBusy) within the policy; no answer is
// TransportError.
func (c *Client) pipelineCall(ctx context.Context, in proto.Message, retryBusy bool, sentEpoch uint64) (proto.Message, error) {
	backoff := c.retry.BusyBackoff
	for attempt := 1; ; attempt++ {
		actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
		r, md, err := c.t.pipeline(actx, in)
		cancel()
		if err == nil {
			return r, nil
		}
		detail := errorDetail(md)
		if detail == nil && noAnswer(err, md) {
			return nil, &TransportError{Code: status.Code(err)}
		}
		switch detail.GetCode() {
		case pb.ErrorDetail_EPOCH_MISMATCH:
			return nil, c.refusedEpoch(sentEpoch, detail)
		case pb.ErrorDetail_CONFLICT:
			return nil, &PipelineConflictError{Message: detail.GetMessage(), Detail: detail}
		case pb.ErrorDetail_RESOURCE_BUSY:
			if retryBusy && attempt < c.retry.Attempts && ctx.Err() == nil {
				if sleepErr := c.sleep(ctx, backoff); sleepErr != nil {
					return nil, sleepErr
				}
				backoff *= 2
				continue
			}
			return nil, &BusyError{Attempts: attempt, Detail: detail}
		}
		return nil, translate(err, md)
	}
}

// -- administration (the Admin service, D-107) -----------------------------------

// epochAnswer is every Admin response: each names the daemon epoch.
type epochAnswer interface{ GetDaemonEpoch() uint64 }

// adminCall runs one Admin RPC, not retried: no answer is TransportError, an
// EPOCH_MISMATCH refusal a DaemonRestartedError from sentEpoch.
func (c *Client) adminCall(ctx context.Context, in proto.Message, sentEpoch uint64) (proto.Message, error) {
	actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	r, md, err := c.t.admin(actx, in)
	if err == nil {
		return r, nil
	}
	detail := errorDetail(md)
	if detail == nil && noAnswer(err, md) {
		return nil, &TransportError{Code: status.Code(err)}
	}
	if detail.GetCode() == pb.ErrorDetail_EPOCH_MISMATCH {
		return nil, c.refusedEpoch(sentEpoch, detail)
	}
	if detail.GetCode() == pb.ErrorDetail_RESOURCE_BUSY {
		return nil, &BusyError{Attempts: 1, Detail: detail} // as the C++ SDK: not retried
	}
	return nil, translate(err, md)
}

// administer runs a mutating Admin call under the epoch the client knows
// (asked for if none; D-106): name sets it on the request.
func (c *Client) administer(ctx context.Context, in proto.Message, name func(epoch uint64)) error {
	epoch, err := c.knownEpoch(ctx)
	if err != nil {
		return err
	}
	name(epoch)
	r, err := c.adminCall(ctx, in, epoch)
	if err != nil {
		return err
	}
	return c.checkEpoch(r.(epochAnswer).GetDaemonEpoch(), epoch)
}

// InvokeAction runs module's action with arg (D-129; Schema lists each
// class's actions with their argument and result types) and returns its
// result, nil when it has none. Sent under the epoch the client knows and not
// retried: an action acts when it runs. An action's EBUSY is a *BusyError
// with the daemon's Detail (an action not marked thread-safe while a worker
// runs the module: PauseWorkers first). Other failures are an
// *InvalidRequestError whose Detail carries the action's errno (ErrnoValue).
func (c *Client) InvokeAction(ctx context.Context, module, action string, arg proto.Message) (*anypb.Any, error) {
	packed := new(anypb.Any)
	if err := pack(packed, arg); err != nil {
		return nil, fmt.Errorf("bess: packing the argument of %s %s: %w", module, action, err)
	}
	epoch, err := c.knownEpoch(ctx)
	if err != nil {
		return nil, err
	}
	req := &pb.InvokeActionRequest{DaemonEpoch: epoch, Module: module, Action: action, Arg: packed}
	r, err := c.adminCall(ctx, req, epoch)
	if err != nil {
		return nil, err
	}
	resp := r.(*pb.InvokeActionResponse)
	if err := c.checkEpoch(resp.GetDaemonEpoch(), epoch); err != nil {
		return nil, err
	}
	return resp.GetResult(), nil
}

// ImportPlugin loads the plugin at path (a path on the daemon's host).
func (c *Client) ImportPlugin(ctx context.Context, path string) error {
	req := &pb.ImportPluginRequest{Path: path}
	return c.administer(ctx, req, func(e uint64) { req.DaemonEpoch = e })
}

// UnloadPlugin unloads the plugin imported from path.
func (c *Client) UnloadPlugin(ctx context.Context, path string) error {
	req := &pb.UnloadPluginRequest{Path: path}
	return c.administer(ctx, req, func(e uint64) { req.DaemonEpoch = e })
}

// SetCapture starts or stops a capture; req's epoch is filled in (req is
// changed).
func (c *Client) SetCapture(ctx context.Context, req *pb.SetCaptureRequest) error {
	return c.administer(ctx, req, func(e uint64) { req.DaemonEpoch = e })
}

// PauseWorkers pauses every worker.
func (c *Client) PauseWorkers(ctx context.Context) error {
	req := &pb.PauseWorkersRequest{}
	return c.administer(ctx, req, func(e uint64) { req.DaemonEpoch = e })
}

// ResumeWorkers resumes every worker, running the resume hooks first. A
// worker a pipeline creates starts paused.
func (c *Client) ResumeWorkers(ctx context.Context) error {
	req := &pb.ResumeWorkersRequest{}
	return c.administer(ctx, req, func(e uint64) { req.DaemonEpoch = e })
}

// Shutdown asks the daemon to stop; it answers first.
func (c *Client) Shutdown(ctx context.Context) error {
	req := &pb.ShutdownRequest{}
	return c.administer(ctx, req, func(e uint64) { req.DaemonEpoch = e })
}

// Ports is the link and counters of the named ports in that order, or of
// every port by name; an unknown name is an InvalidRequestError.
func (c *Client) Ports(ctx context.Context, names ...string) ([]*pb.PortStatus, error) {
	r, err := c.adminCall(ctx, &pb.GetPortStatusRequest{Names: names}, 0)
	if err != nil {
		return nil, err
	}
	resp := r.(*pb.GetPortStatusResponse)
	c.observeEpoch(resp.GetDaemonEpoch())
	return resp.GetPorts(), nil
}

// PacketPools returns the default packet pool (one, on the memory node; D-123).
func (c *Client) PacketPools(ctx context.Context) ([]*pb.PacketPool, error) {
	r, err := c.adminCall(ctx, &pb.GetPacketPoolsRequest{}, 0)
	if err != nil {
		return nil, err
	}
	resp := r.(*pb.GetPacketPoolsResponse)
	c.observeEpoch(resp.GetDaemonEpoch())
	return resp.GetPools(), nil
}

// PipelineBuilder assembles a control_v2 Pipeline. It only builds the
// message: the daemon validates, diffs and plans it.
type PipelineBuilder struct {
	p   *pb.Pipeline
	err error
}

// NewPipeline starts from base (a snapshot's pipeline, copied) or empty (nil).
func NewPipeline(base *pb.Pipeline) *PipelineBuilder {
	if base == nil {
		return &PipelineBuilder{p: &pb.Pipeline{}}
	}
	return &PipelineBuilder{p: proto.Clone(base).(*pb.Pipeline)}
}

func (b *PipelineBuilder) pack(arg proto.Message) *anypb.Any {
	if arg == nil || b.err != nil {
		return nil
	}
	a := new(anypb.Any)
	if err := pack(a, arg); err != nil {
		b.err = err
	}
	return a
}

// Port adds a port (queue counts and sizes as in pb.Port: PortSpec for those).
func (b *PipelineBuilder) Port(name, driver string, arg proto.Message) *PipelineBuilder {
	return b.PortSpec(&pb.Port{Name: name, Driver: driver, Arg: b.pack(arg)})
}

// PortSpec adds a port as given.
func (b *PipelineBuilder) PortSpec(p *pb.Port) *PipelineBuilder {
	b.p.Ports = append(b.p.Ports, p)
	return b
}

// Module adds a module with its Init argument (nil: none).
func (b *PipelineBuilder) Module(name, mclass string, arg proto.Message) *PipelineBuilder {
	b.p.Modules = append(b.p.Modules, &pb.Module{Name: name, Mclass: mclass, Arg: b.pack(arg)})
	return b
}

// Connect adds upstream:ogate -> igate:downstream.
func (b *PipelineBuilder) Connect(upstream string, ogate uint32, downstream string, igate uint32) *PipelineBuilder {
	b.p.Connections = append(b.p.Connections,
		&pb.Connection{Upstream: upstream, Ogate: ogate, Downstream: downstream, Igate: igate})
	return b
}

// Chain connects gate 0 to gate 0 along names.
func (b *PipelineBuilder) Chain(names ...string) *PipelineBuilder {
	for i := 1; i < len(names); i++ {
		b.Connect(names[i-1], 0, names[i], 0)
	}
	return b
}

// Worker adds a worker on CPU core.
func (b *PipelineBuilder) Worker(wid, core int32, scheduler string) *PipelineBuilder {
	b.p.Workers = append(b.p.Workers, &pb.Worker{Wid: wid, Core: &core, Scheduler: scheduler})
	return b
}

// AutoWorker adds a worker without a core: bessd picks a free CPU of its
// memory node and keeps it for the worker's life.
func (b *PipelineBuilder) AutoWorker(wid int32, scheduler string) *PipelineBuilder {
	b.p.Workers = append(b.p.Workers, &pb.Worker{Wid: wid, Scheduler: scheduler})
	return b
}

// TrafficClass adds a traffic class as given.
func (b *PipelineBuilder) TrafficClass(tc *pb.TrafficClass) *PipelineBuilder {
	b.p.TrafficClasses = append(b.p.TrafficClasses, tc)
	return b
}

// Task places a module's task: under a traffic class or at a worker.
func (b *PipelineBuilder) Task(t *pb.TaskPlacement) *PipelineBuilder {
	b.p.Tasks = append(b.p.Tasks, t)
	return b
}

// Remove drops the port, module or traffic class name and the connections
// and task placements that name it.
func (b *PipelineBuilder) Remove(name string) *PipelineBuilder {
	b.p.Ports = slices.DeleteFunc(b.p.Ports, func(p *pb.Port) bool { return p.GetName() == name })
	b.p.Modules = slices.DeleteFunc(b.p.Modules, func(m *pb.Module) bool { return m.GetName() == name })
	b.p.TrafficClasses = slices.DeleteFunc(b.p.TrafficClasses,
		func(tc *pb.TrafficClass) bool { return tc.GetName() == name })
	b.p.Connections = slices.DeleteFunc(b.p.Connections, func(c *pb.Connection) bool {
		return c.GetUpstream() == name || c.GetDownstream() == name
	})
	b.p.Tasks = slices.DeleteFunc(b.p.Tasks, func(t *pb.TaskPlacement) bool {
		return t.GetModule() == name || t.GetParent() == name
	})
	b.p.Resources = slices.DeleteFunc(b.p.Resources, func(r *pb.ResourceContents) bool {
		return strings.HasPrefix(r.GetName(), name+"/")
	})
	return b
}

func (b *PipelineBuilder) listed(name string) *pb.ResourceContents {
	for _, r := range b.p.Resources {
		if r.GetName() == name {
			return r
		}
	}
	r := &pb.ResourceContents{Name: name}
	b.p.Resources = append(b.p.Resources, r)
	return r
}

// Resource lists a resource so an apply converges its contents, even if empty.
func (b *PipelineBuilder) Resource(name string) *PipelineBuilder {
	b.listed(name)
	return b
}

// Entry adds a keyed entry to the manifest's resource contents.
func (b *PipelineBuilder) Entry(name string, key, value proto.Message) *PipelineBuilder {
	r := b.listed(name)
	r.Entries = append(r.Entries, &pb.ResourceEntry{Key: b.pack(key), Value: b.pack(value)})
	return b
}

// Setting replaces the singleton's desired value.
func (b *PipelineBuilder) Setting(name string, value proto.Message) *PipelineBuilder {
	b.listed(name).Entries = []*pb.ResourceEntry{{Value: b.pack(value)}}
	return b
}

// Build is a copy of the pipeline built so far, or the first argument that
// could not be packed.
func (b *PipelineBuilder) Build() (*pb.Pipeline, error) {
	if b.err != nil {
		return nil, b.err
	}
	return proto.Clone(b.p).(*pb.Pipeline), nil
}

// GetTransaction asks for requestID's outcome under the current epoch.
func (c *Client) GetTransaction(ctx context.Context, requestID string) (known bool, rec *pb.TransactionRecord, epoch uint64, err error) {
	actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	r, md, err := c.t.get(actx, &pb.GetTransactionRequest{RequestId: requestID})
	if err != nil {
		if noAnswer(err, md) {
			return false, nil, 0, &TransportError{RequestID: requestID, Code: status.Code(err)}
		}
		return false, nil, 0, translate(err, md)
	}
	return r.GetKnown(), r.GetRecord(), r.GetDaemonEpoch(), nil
}

// observeEpoch records the daemon's epoch; true if it changed. A changed
// epoch drops the resource cache (the restarted daemon's modules may differ).
func (c *Client) observeEpoch(epoch uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := c.epochKnown && epoch != c.epoch
	c.epoch, c.epochKnown = epoch, true
	if changed {
		c.resources = nil
	}
	return changed
}

func (c *Client) checkEpoch(answered, expected uint64) error {
	c.observeEpoch(answered)
	if answered != expected {
		return &DaemonRestartedError{From: expected, To: answered}
	}
	return nil
}

// -- transactions --------------------------------------------------------------

// TxOption configures a transaction.
type TxOption func(*Transaction)

// WithExpectedGeneration refuses the transaction (ConflictError) unless the
// dataplane generation is still g.
func WithExpectedGeneration(g uint64) TxOption {
	return func(t *Transaction) { t.expected, t.hasExpected = g, true }
}

// WithSnapshot asks for CONSISTENCY_SCOPE_SNAPSHOT (D-050); the default is
// referential.
func WithSnapshot() TxOption { return func(t *Transaction) { t.snapshot = true } }

// WithRequestID resumes a known request id (a client that restarted).
func WithRequestID(id string) TxOption { return func(t *Transaction) { t.RequestID = id } }

// WithoutResendAfterUnknown lets Commit still check the journal after an
// unanswered send, but return TransportError on a miss instead of resending.
// Resolve that error with GetTransaction rather than committing again: the
// journal may have evicted the outcome, or the original send may still apply.
// BUSY replies before an unanswered send are retried normally.
func WithoutResendAfterUnknown() TxOption {
	return func(t *Transaction) { t.noResend = true }
}

// Transaction is operations on any resources, applied all or nothing by
// Commit. Not safe for concurrent use.
type Transaction struct {
	// One id for the whole life of the transaction: a retry after a timeout
	// must be recognised as the same request.
	RequestID string

	c           *Client
	ops         []*pb.TransactionOp
	scopes      []*pb.ScopeReplacement
	packed      []packedOp // the current block of ops; see newOp
	expected    uint64
	hasExpected bool
	snapshot    bool
	noResend    bool
	result      *Applied
	epoch       uint64 // the epoch of the resources the ops were built with
	bound       bool
}

// Transaction starts one.
func (c *Client) Transaction(opts ...TxOption) *Transaction {
	t := &Transaction{c: c}
	for _, o := range opts {
		o(t)
	}
	if t.RequestID == "" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		t.RequestID = hex.EncodeToString(b[:])
	}
	return t
}

// bind checks that r belongs to the epoch the client has seen (when it has
// seen one; Commit checks again) and to this transaction's epoch.
func (t *Transaction) bind(r Resource) error {
	if epoch, known := t.c.DaemonEpoch(); known && r.DaemonEpoch != epoch {
		return &StaleResourceError{Resource: r.Name, Bound: r.DaemonEpoch, Daemon: epoch}
	}
	if t.bound && r.DaemonEpoch != t.epoch {
		return &StaleResourceError{Resource: r.Name, Bound: r.DaemonEpoch, Daemon: t.epoch}
	}
	t.epoch, t.bound = r.DaemonEpoch, true
	return nil
}

// Upsert adds key -> value to the map resource r, or replaces its value.
func (t *Transaction) Upsert(r Resource, key, value proto.Message) error {
	if err := t.upsertable(r); err != nil {
		return err
	}
	if err := checkType(r, "key", key, r.KeyType); err != nil {
		return err
	}
	if err := checkType(r, "value", value, r.ValueType); err != nil {
		return err
	}
	op := t.newOp()
	if err := pack(&op.key, key); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	if err := pack(&op.value, value); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	op.op.Resource, op.op.Key, op.op.Value = r.Name, &op.key, &op.value
	t.ops = append(t.ops, &op.op)
	return nil
}

// Set sets the singleton resource r to value (D-129).
func (t *Transaction) Set(r Resource, value proto.Message) error {
	if err := t.settable(r); err != nil {
		return err
	}
	if err := checkType(r, "value", value, r.ValueType); err != nil {
		return err
	}
	op := t.newOp()
	if err := pack(&op.value, value); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	op.op.Resource, op.op.Value = r.Name, &op.value
	t.ops = append(t.ops, &op.op)
	return nil
}

// ScopeObject is a map entry to upsert or erase in a scope replacement.
// Set Erase and leave Value nil to return the entry's observed erase result.
type ScopeObject struct {
	Resource Resource
	Key      proto.Message
	Value    proto.Message
	Erase    bool
}

// ReplaceScope replaces a whole scope (D-050's ReplaceScope, D-213): the new
// Version (scope, key, value) and the entries it names. The objects, the
// switch and the retirement of the old Version's entries the new one drops
// are part of the transaction: all of it applies, or none. An upserted object
// must be new to readers; change a shared entry with a plain Upsert.
func (t *Transaction) ReplaceScope(scope Resource, key, value proto.Message, objects ...ScopeObject) error {
	if err := t.upsertable(scope); err != nil {
		return err
	}
	if err := checkType(scope, "key", key, scope.KeyType); err != nil {
		return err
	}
	if err := checkType(scope, "value", value, scope.ValueType); err != nil {
		return err
	}
	replacement := &pb.ScopeReplacement{Scope: &pb.TransactionOp{
		Resource: scope.Name, Key: new(anypb.Any), Value: new(anypb.Any)}}
	if err := pack(replacement.Scope.Key, key); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	if err := pack(replacement.Scope.Value, value); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	if err := t.packScopeObjects(replacement, objects, false); err != nil {
		return err
	}
	t.scopes = append(t.scopes, replacement)
	return nil
}

// EraseScope is the deletion form: erases the scope; its Version's entries
// are retired. Pass explicit object erases to read their observed results.
func (t *Transaction) EraseScope(scope Resource, key proto.Message, objects ...ScopeObject) error {
	if err := t.erasable(scope); err != nil {
		return err
	}
	if err := checkType(scope, "key", key, scope.KeyType); err != nil {
		return err
	}
	op := &pb.TransactionOp{Resource: scope.Name, Erase: true, Key: new(anypb.Any)}
	if err := pack(op.Key, key); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	replacement := &pb.ScopeReplacement{Scope: op}
	if err := t.packScopeObjects(replacement, objects, true); err != nil {
		return err
	}
	t.scopes = append(t.scopes, replacement)
	return nil
}

func (t *Transaction) packScopeObjects(replacement *pb.ScopeReplacement, objects []ScopeObject, eraseOnly bool) error {
	if len(objects) == 0 {
		return nil
	}
	ops := make([]*pb.TransactionOp, 0, len(objects))
	packed := make([]packedOp, len(objects))
	for i, object := range objects {
		var err error
		if object.Erase {
			if object.Value != nil {
				return &InvalidRequestError{Message: "a scope object erase takes no value"}
			}
			err = t.erasable(object.Resource)
		} else {
			if eraseOnly {
				return &InvalidRequestError{Message: "EraseScope takes only object erases"}
			}
			err = t.upsertable(object.Resource)
		}
		if err != nil {
			return err
		}
		if err := checkType(object.Resource, "key", object.Key, object.Resource.KeyType); err != nil {
			return err
		}
		entry := &packed[i]
		if err := pack(&entry.key, object.Key); err != nil {
			return &InvalidRequestError{Message: err.Error()}
		}
		entry.op.Resource, entry.op.Key, entry.op.Erase = object.Resource.Name, &entry.key, object.Erase
		if !object.Erase {
			if err := checkType(object.Resource, "value", object.Value, object.Resource.ValueType); err != nil {
				return err
			}
			if err := pack(&entry.value, object.Value); err != nil {
				return &InvalidRequestError{Message: err.Error()}
			}
			entry.op.Value = &entry.value
		}
		ops = append(ops, &entry.op)
	}
	replacement.Objects = ops
	return nil
}

// Erase removes key from the map resource r.
func (t *Transaction) Erase(r Resource, key proto.Message) error {
	if err := t.erasable(r); err != nil {
		return err
	}
	if err := checkType(r, "key", key, r.KeyType); err != nil {
		return err
	}
	op := t.newOp()
	if err := pack(&op.key, key); err != nil {
		return &InvalidRequestError{Message: err.Error()}
	}
	op.op.Resource, op.op.Erase, op.op.Key = r.Name, true, &op.key
	t.ops = append(t.ops, &op.op)
	return nil
}

// Encoded is a message in its wire form, of the type the operation's resource
// names for it. A controller that writes the wire form itself hands it over
// as it is, rather than building a message only for the SDK to marshal it
// again. The SDK does not check the bytes: the daemon parses them as the
// resource's type and refuses the transaction where they do not parse. The
// caller must not change the bytes before Commit returns, or between retries
// of the same transaction. Stream drivers own their encoding after return.
type Encoded []byte

// UpsertEncoded is Upsert of a key and value already encoded as r.KeyType and
// r.ValueType.
func (t *Transaction) UpsertEncoded(r Resource, key, value Encoded) error {
	if err := t.upsertable(r); err != nil {
		return err
	}
	op := t.newOp()
	op.key.TypeUrl, op.key.Value = typeURL(r.KeyType), key
	op.value.TypeUrl, op.value.Value = typeURL(r.ValueType), value
	op.op.Resource, op.op.Key, op.op.Value = r.Name, &op.key, &op.value
	t.ops = append(t.ops, &op.op)
	return nil
}

// SetEncoded is Set of a value already encoded as r.ValueType.
func (t *Transaction) SetEncoded(r Resource, value Encoded) error {
	if err := t.settable(r); err != nil {
		return err
	}
	op := t.newOp()
	op.value.TypeUrl, op.value.Value = typeURL(r.ValueType), value
	op.op.Resource, op.op.Value = r.Name, &op.value
	t.ops = append(t.ops, &op.op)
	return nil
}

// EraseEncoded is Erase of a key already encoded as r.KeyType.
func (t *Transaction) EraseEncoded(r Resource, key Encoded) error {
	if err := t.erasable(r); err != nil {
		return err
	}
	op := t.newOp()
	op.key.TypeUrl, op.key.Value = typeURL(r.KeyType), key
	op.op.Resource, op.op.Erase, op.op.Key = r.Name, true, &op.key
	t.ops = append(t.ops, &op.op)
	return nil
}

// newOp hands out the next op from blocks the transaction owns, each as large
// as the ops before it (the first holds four), growing the op list alongside:
// a 16-op transaction allocates 6 times rather than 21 and holds no spare op.
// A full block is left where it is, so ops already handed out never move.
func (t *Transaction) newOp() *packedOp {
	if len(t.packed) == cap(t.packed) {
		n := max(4, len(t.ops))
		t.packed = make([]packedOp, 0, n)
		t.ops = slices.Grow(t.ops, n)
	}
	t.packed = t.packed[:len(t.packed)+1]
	return &t.packed[len(t.packed)-1]
}

func (t *Transaction) upsertable(r Resource) error {
	if err := t.bind(r); err != nil {
		return err
	}
	if r.Kind == pb.TransactionResource_KIND_SINGLETON {
		return &InvalidRequestError{Message: fmt.Sprintf("resource %q is a singleton: Set its value", r.Name)}
	}
	return nil
}

func (t *Transaction) settable(r Resource) error {
	if err := t.bind(r); err != nil {
		return err
	}
	if r.Kind != pb.TransactionResource_KIND_SINGLETON {
		return &InvalidRequestError{Message: fmt.Sprintf("resource %q is a map: Upsert its entries", r.Name)}
	}
	return nil
}

func (t *Transaction) erasable(r Resource) error {
	if err := t.bind(r); err != nil {
		return err
	}
	if r.Kind == pb.TransactionResource_KIND_SINGLETON {
		return &InvalidRequestError{Message: fmt.Sprintf("resource %q is a singleton: it is set, not erased", r.Name)}
	}
	return nil
}

// packedOp is one operation and the Anys it carries, allocated together: they
// live exactly as long as each other, in the transaction's ops.
type packedOp struct {
	op         pb.TransactionOp
	key, value anypb.Any
}

func checkType(r Resource, what string, m proto.Message, want string) error {
	if m == nil {
		return &InvalidRequestError{Message: fmt.Sprintf("%s of %s must be %s, not nil", what, r.Name, want)}
	}
	msg := m.ProtoReflect()
	if !msg.IsValid() {
		return &InvalidRequestError{Message: fmt.Sprintf("%s of %s must be %s, not nil", what, r.Name, want)}
	}
	if got := string(msg.Descriptor().FullName()); got != want {
		return &InvalidRequestError{Message: fmt.Sprintf("%s of %s must be %s, not %s", what, r.Name, want, got)}
	}
	return nil
}

// Commit applies every operation or none, each ReplaceScope and EraseScope
// with its objects and retirements included. A committed transaction returns
// its result again.
func (t *Transaction) Commit(ctx context.Context) (*Applied, error) {
	if t.result != nil {
		return t.result, nil
	}
	if len(t.ops) == 0 && len(t.scopes) == 0 {
		return nil, &InvalidRequestError{Message: "empty transaction"}
	}
	req := &pb.ApplyTransactionRequest{
		RequestId:     t.RequestID,
		Ops:           t.ops,
		ReplaceScopes: t.scopes,
		Consistency:   pb.ApplyTransactionRequest_CONSISTENCY_REFERENTIAL,
		DaemonEpoch:   t.epoch, // its resources' epoch: a restarted daemon refuses it (D-106)
	}
	if t.snapshot {
		req.Consistency = pb.ApplyTransactionRequest_CONSISTENCY_SCOPE_SNAPSHOT
	}
	if t.hasExpected {
		req.ExpectedGeneration = proto.Uint64(t.expected)
	}
	traceTransaction(ctx, "bess.commit_enter", t.RequestID)
	applied, err := t.c.commit(ctx, req, t.epoch, t.noResend)
	traceTransaction(ctx, "bess.commit_leave", t.RequestID)
	if err == nil {
		t.result = applied
		t.ops, t.packed, t.scopes = nil, nil, nil // only the cached result is needed for another Commit
	}
	return applied, err
}

// commit uses the same request id on every attempt. Every RPC counts against
// the attempt budget. After an unanswered send, ask for the outcome; only the
// default policy resends after a "not known" reply from the same epoch.
func (c *Client) commit(ctx context.Context, req *pb.ApplyTransactionRequest, epoch uint64, noResend bool) (*Applied, error) {
	current, known := c.DaemonEpoch()
	if !known {
		if _, err := c.Resources(ctx, true); err != nil { // learn the epoch before sending
			return nil, err
		}
		current, _ = c.DaemonEpoch()
	}
	if current != epoch {
		return nil, &StaleResourceError{Bound: epoch, Daemon: current}
	}
	backoff := c.retry.BusyBackoff
	var transportFailure, lastUnanswered codes.Code = codes.OK, codes.OK
	unknownAttempt := false // a send of this commit went unanswered
	resentAfterUnknown := false
	resolve := func(rec *pb.TransactionRecord, replayed bool, answered uint64) (*Applied, error) {
		// A newer rejection cannot prove that an earlier unanswered send
		// did not apply before its result aged out of the replay window.
		if resentAfterUnknown && rec.GetOutcome() == pb.TransactionRecord_OUTCOME_REJECTED {
			return nil, &TransportError{RequestID: req.GetRequestId(), Code: lastUnanswered}
		}
		return finish(req, rec, replayed, answered, unknownAttempt)
	}
	send := true
	for attempt := range c.retry.Attempts {
		if ctx.Err() != nil {
			break
		}
		if send {
			resentAfterUnknown = resentAfterUnknown || unknownAttempt
			actx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
			r, md, err := c.t.apply(actx, req)
			cancel()
			if err != nil {
				var local *notSent
				if errors.As(err, &local) {
					if unknownAttempt {
						return nil, &TransportError{RequestID: req.GetRequestId(), Code: lastUnanswered}
					}
					return nil, local.error
				}
				if !noAnswer(err, md) {
					d := errorDetail(md)
					if d.GetCode() == pb.ErrorDetail_EPOCH_MISMATCH {
						return nil, c.refusedEpoch(epoch, d)
					}
					if unknownAttempt {
						return nil, &TransportError{RequestID: req.GetRequestId(), Code: lastUnanswered}
					}
					// A resource that changes only with its workers paused,
					// while one runs (D-129): nothing was tried, and retrying
					// will not help until the caller pauses the workers.
					if d.GetCode() == pb.ErrorDetail_RESOURCE_BUSY {
						return nil, &BusyError{Attempts: 1, Detail: d}
					}
					return nil, translate(err, md)
				}
				transportFailure, lastUnanswered = status.Code(err), status.Code(err)
				unknownAttempt = true
				send = false // ask before sending again
				continue
			}
			if err := c.checkEpoch(r.GetDaemonEpoch(), epoch); err != nil {
				return nil, err
			}
			rec := r.GetRecord()
			if rec.GetOutcome() == pb.TransactionRecord_OUTCOME_BUSY {
				transportFailure = codes.OK
				if attempt+1 == c.retry.Attempts || c.sleep(ctx, backoff) != nil {
					break
				}
				backoff *= 2
				continue
			}
			return resolve(rec, r.GetReplayed(), r.GetDaemonEpoch())
		}
		known, rec, answered, err := c.GetTransaction(ctx, req.GetRequestId())
		if err != nil {
			if te, ok := err.(*TransportError); ok {
				transportFailure, lastUnanswered = te.Code, te.Code
				continue // still no answer: ask again, never resend blind
			}
			// The question was refused, but the unanswered send may have
			// applied: the outcome is unknown, not a refusal.
			code := codes.Unknown
			if ir, ok := err.(*InvalidRequestError); ok {
				code = ir.Code
			}
			return nil, &TransportError{RequestID: req.GetRequestId(), Code: code}
		}
		if err := c.checkEpoch(answered, epoch); err != nil {
			return nil, err
		}
		if known {
			return resolve(rec, true, answered)
		}
		if noResend {
			break
		}
		transportFailure = codes.OK
		send = true // unseen now, but the earlier unanswered send can still apply
	}
	// After any unanswered send the outcome is unknown. A missing receipt is
	// not proof of refusal: it may have aged out or the send may still apply.
	if transportFailure != codes.OK || unknownAttempt {
		code := transportFailure
		if code == codes.OK {
			code = lastUnanswered
		}
		return nil, &TransportError{RequestID: req.GetRequestId(), Code: code}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, &BusyError{Attempts: c.retry.Attempts}
}

func finish(req *pb.ApplyTransactionRequest, rec *pb.TransactionRecord, replayed bool, epoch uint64, unknownAttempt bool) (*Applied, error) {
	switch rec.GetOutcome() {
	case pb.TransactionRecord_OUTCOME_APPLIED:
		return &Applied{RequestID: rec.GetRequestId(), Generation: rec.GetGeneration(),
			Visibility: rec.GetVisibility(), Replayed: replayed, DaemonEpoch: epoch, Record: rec}, nil
	case pb.TransactionRecord_OUTCOME_CONFLICT:
		return nil, &ConflictError{Record: rec, AfterUnknownAttempt: unknownAttempt}
	case pb.TransactionRecord_OUTCOME_REJECTED:
		e := &RejectedError{Record: rec}
		for i, op := range rec.GetOps() {
			if op.GetStatus() == pb.TransactionOpResult_STATUS_FAILED {
				replacement, object := place(req, i)
				e.Failures = append(e.Failures, OpFailure{Index: i, Error: op.GetError(),
					Replacement: replacement, Object: object})
			}
		}
		return nil, e
	case pb.TransactionRecord_OUTCOME_BUSY:
		return nil, &BusyError{Attempts: 1}
	}
	return nil, fmt.Errorf("bess: unexpected outcome %v", rec.GetOutcome())
}

// place locates result i of req's record in the caller's terms (OpFailure).
func place(req *pb.ApplyTransactionRequest, i int) (replacement, object int) {
	at := len(req.GetOps())
	if i < at {
		return -1, -1
	}
	for r, scope := range req.GetReplaceScopes() {
		objects := len(scope.GetObjects())
		if i < at+objects {
			return r, i - at
		}
		if i == at+objects {
			return r, -1
		}
		at += objects + 1
	}
	return -1, -1 // past the request: a record the request does not shape
}

// noAnswer: without BESS's typed refusal detail these statuses can follow an
// applied operation, including a locally rejected oversized acknowledgement.
func noAnswer(err error, md metadata.MD) bool {
	switch status.Code(err) {
	case codes.DeadlineExceeded, codes.Unavailable, codes.Canceled,
		codes.Internal, codes.Unknown, codes.ResourceExhausted:
		return len(md.Get(errorDetailKey)) == 0
	}
	return false
}

// errorDetail decodes the server's ErrorDetail from a failed call's
// trailers (nil: none).
func errorDetail(md metadata.MD) *pb.ErrorDetail {
	if vals := md.Get(errorDetailKey); len(vals) > 0 {
		d := &pb.ErrorDetail{}
		if proto.Unmarshal([]byte(vals[0]), d) == nil {
			return d
		}
	}
	return nil
}

// translate turns a refused call into InvalidRequestError, decoding the
// server's ErrorDetail.
func translate(err error, md metadata.MD) error {
	msg := status.Convert(err).Message()
	detail := errorDetail(md)
	if detail.GetMessage() != "" {
		msg = detail.GetMessage()
	}
	if detail != nil && detail.GetCode() == pb.ErrorDetail_CONFLICT {
		msg = "request id reused with different contents: " + msg
	}
	return &InvalidRequestError{Message: msg, Code: status.Code(err), Detail: detail}
}
