// SPDX-License-Identifier: BSD-3-Clause

// Command routebridge mirrors one Linux routing table into one domain of a
// BESS router. A Router module is discovered by name (-router); a plugin's
// router is described by its host (-target, the JSON of a router.Target).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/krsna1729/bess/sdk/go/bess"
	"github.com/krsna1729/bess/sdk/go/routebridge"
	"github.com/krsna1729/bess/sdk/go/router"
)

type ifaceFlags map[string]uint32

func (m ifaceFlags) String() string {
	parts := make([]string, 0, len(m))
	for name, id := range m {
		parts = append(parts, fmt.Sprintf("%s=%d", name, id))
	}
	return strings.Join(parts, ",")
}

func (m ifaceFlags) Set(v string) error {
	name, raw, ok := strings.Cut(v, "=")
	id, err := strconv.ParseUint(raw, 10, 32)
	if !ok || name == "" || err != nil || id == 0 {
		return errors.New("want linux-name=router-interface-id")
	}
	m[name] = uint32(id)
	return nil
}

func main() {
	var (
		addr    = flag.String("bess", "", "bessd control endpoint: host:port, or a unix socket path")
		module  = flag.String("router", "", "Router module to discover")
		target  = flag.String("target", "", "file with a host-supplied router target (JSON); instead of -router")
		first   = flag.Uint("first-id", 0, "first next-hop id this bridge owns across the whole router")
		last    = flag.Uint("last-id", 0, "last owned next-hop id, inclusive")
		group1  = flag.Uint("first-group", 0, "first next-hop group id this bridge owns across the whole router, for multipath routes (0: none, and a multipath route is withdrawn)")
		groupN  = flag.Uint("last-group", 0, "last owned group id, inclusive: at most the router's max_groups; own one more than the distinct sets of next hops")
		domain  = flag.Uint("domain", 0, "route domain this bridge is the only dynamic writer of")
		table   = flag.Uint("table", 254, "Linux routing table to mirror")
		resync  = flag.Duration("resync", 30*time.Second, "interval of router readback that repairs drift (0: none)")
		tlsCA   = flag.String("bess-tls-ca", "", "PEM CA of bessd's certificate: dial over TLS 1.3")
		tlsCert = flag.String("bess-tls-cert", "", "PEM client certificate for mutual TLS (with -bess-tls-key)")
		tlsKey  = flag.String("bess-tls-key", "", "PEM private key of -bess-tls-cert")
		ifaces  = ifaceFlags{}
	)
	flag.Var(ifaces, "iface", "Linux interface to router interface id, name=id (repeatable)")
	flag.Parse()
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "routebridge:", err)
		os.Exit(1)
	}
	if *addr == "" || (*module == "") == (*target == "") || len(ifaces) == 0 {
		fail(errors.New("need -bess, exactly one of -router and -target, and at least one -iface"))
	}
	if *first == 0 || *first > *last || *last > 1<<32-1 || *domain > 1<<32-1 || *table == 0 || *table > 1<<32-1 {
		fail(errors.New("invalid -first-id/-last-id, -domain or -table"))
	}
	if (*group1 == 0) != (*groupN == 0) || *group1 > *groupN || *groupN > 1<<32-1 {
		fail(errors.New("invalid -first-group/-last-group"))
	}
	opts, err := dialOptions(*tlsCA, *tlsCert, *tlsKey)
	if err != nil {
		fail(err)
	}
	endpoint := *addr
	if strings.HasPrefix(endpoint, "/") {
		endpoint = "unix://" + endpoint
	}
	client, err := bess.Dial(endpoint, opts...)
	if err != nil {
		fail(err)
	}
	defer func() { _ = client.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	own := router.Ownership{FirstID: uint32(*first), LastID: uint32(*last), Domains: []uint32{uint32(*domain)},
		FirstGroup: uint32(*group1), LastGroup: uint32(*groupN)}
	cfg := routebridge.Config{Table: uint32(*table), Domain: uint32(*domain), Interfaces: ifaces, Resync: *resync}
	for {
		err := run(ctx, client, *module, *target, own, cfg)
		if ctx.Err() != nil {
			return
		}
		// A described target is the host's to export again; a discovered
		// Router is discovered again after a restart or a graph change.
		if *target != "" || !errors.Is(err, router.ErrStaleTarget) {
			fail(err)
		}
		slog.Warn("routebridge: target changed; discovering it again", "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func run(ctx context.Context, client *bess.Client, module, path string, own router.Ownership, cfg routebridge.Config) error {
	var t router.Target
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&t); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	} else {
		var err error
		if t, err = router.Discover(ctx, client, module, nil); err != nil {
			return err
		}
	}
	ctl, err := router.Attach(ctx, client, t, own)
	if err != nil {
		return err
	}
	b, err := routebridge.New(ctl, cfg)
	if err != nil {
		return err
	}
	return b.Run(ctx)
}

func dialOptions(ca, cert, key string) ([]grpc.DialOption, error) {
	if ca == "" {
		if cert != "" || key != "" {
			return nil, errors.New("-bess-tls-cert and -bess-tls-key need -bess-tls-ca")
		}
		return nil, nil
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificate", ca)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	if cert != "" || key != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(cfg))}, nil
}
