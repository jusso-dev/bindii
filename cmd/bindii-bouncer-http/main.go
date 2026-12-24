// Command bindii-bouncer-http answers allow or deny for reverse proxies
// (Nginx auth_request, Caddy forward_auth, Traefik ForwardAuth) from
// Bindii's ip and cidr decisions.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/pkg/client"
)

var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("bindii-bouncer-http", flag.ContinueOnError)
	var c bouncer.Common
	c.Register(fs, "bindii-bouncer-http")
	listen := fs.String("listen", "127.0.0.1:8081", "address for GET /check and GET /healthz")
	trusted := fs.String("trusted-proxies", "127.0.0.1/32,::1/128", "comma-separated proxies allowed to set client address headers")
	headers := fs.String("headers", strings.Join(bouncer.DefaultHeaders, ","), "client address headers, in order of preference (X-Real-IP only if every proxy in front overwrites it)")
	actions := fs.String("actions", "block", "decision actions to deny (comma-separated: block, tarpit, challenge)")
	failClosed := fs.Bool("fail-closed", false, "deny every request when the Decision API has been unreachable for three resync intervals (default: keep the last known decisions)")
	showVersion := fs.Bool("version", false, "print the version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	log := c.Logger("bindii-bouncer-http")
	var nets []netip.Prefix
	for _, s := range strings.Split(*trusted, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				log.Error("invalid trusted proxy", "value", s)
				return 2
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		nets = append(nets, p)
	}
	var acts []string
	for _, a := range strings.Split(*actions, ",") {
		if a = strings.TrimSpace(a); a != "" {
			acts = append(acts, a)
		}
	}
	m := client.NewMatcher(acts...)
	cl, err := c.NewClient("bindii-bouncer-http/"+version, []string{"ip", "cidr"}, m, log)
	if err != nil {
		log.Error("cannot start", "error", err.Error())
		return 1
	}
	var hdrs []string
	for _, h := range strings.Split(*headers, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hdrs = append(hdrs, h)
		}
	}
	h := &bouncer.CheckHandler{Matcher: m, Client: cl, Trusted: nets, Headers: hdrs, FailClosed: *failClosed, Log: log}
	ctx, stop := bouncer.SignalContext()
	defer stop()
	go cl.Run(ctx)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *listen)
	if err != nil {
		log.Error("listen failed", "error", err.Error())
		return 1
	}
	log.Info("listening", "addr", ln.Addr().String(), "api", c.API, "fail_closed", *failClosed)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "error", err.Error())
			return 1
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return 0
}
