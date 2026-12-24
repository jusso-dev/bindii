package deception

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProbeResult reports what the conflict check found.
type ProbeResult struct {
	// Served holds decoys the upstream serves (decoy Key -> reason).
	Served map[string]string
	// Clear holds decoys the upstream answered 404, 410 or 501 for, on the path
	// and every variant: safe to enable.
	Clear map[string]bool
	// Errors counts decoys whose probes were inconclusive (transport
	// errors or 5xx); they stay pending and are retried.
	Errors int
}

// verdict for one probe.
type verdict int

const (
	verdictClear   verdict = iota // 404 / 410 / 501
	verdictServed                 // the route exists
	verdictUnknown                // transport error, timeout or another 5xx
)

func classify(status int) verdict {
	switch {
	case status == http.StatusNotFound || status == http.StatusGone || status == http.StatusNotImplemented:
		return verdictClear // 501: the server does not know the method at all
	case status == 0 || status >= 500:
		return verdictUnknown
	default:
		// 2xx, 401, 403, 405 and redirects mean the route exists.
		return verdictServed
	}
}

// probeWorkers bounds concurrent probe requests.
const probeWorkers = 8

// ProbeUpstream checks which decoys the upstream legitimately serves, so a
// decoy never shadows real content. For each decoy it probes the
// normalised path (and, for exact decoys, every variant the matcher
// serves) with the decoy's own methods and an empty body.
//
//   - 404, 410 or 501 everywhere: clear.
//   - 2xx, 401, 403, 405 or a redirect: served (the route exists).
//   - Transport errors, timeouts and other 5xx: inconclusive; the decoy stays
//     pending and is retried.
//
// A random path is probed first as a baseline. An upstream that answers
// that random path with anything other than 404/410 (a catch-all router
// or an auth gateway) cannot tell decoys apart from real routes, so every
// decoy is reported served and stays disabled.
//
// Probes run on a small worker pool, never follow redirects, and never
// modify decoys: results are returned for the caller to apply.
func ProbeUpstream(ctx context.Context, upstream string, decoys []*Decoy, client *http.Client, log *slog.Logger) ProbeResult {
	res := ProbeResult{Served: map[string]string{}, Clear: map[string]bool{}}
	if log == nil {
		log = slog.Default()
	}
	base, err := url.Parse(upstream)
	if err != nil {
		return res
	}
	if client == nil {
		client = &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: probeWorkers},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	at := func(path string) string {
		u := *base
		u.Path = strings.TrimSuffix(base.Path, "/") + path
		return u.String()
	}

	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	switch classify(probe(ctx, client, http.MethodGet, at("/"+hex.EncodeToString(nonce)))) {
	case verdictUnknown:
		res.Errors = len(decoys)
		log.Warn("decoy conflict check could not reach the upstream; decoys stay disabled until a probe succeeds",
			"component", "deception", "upstream", base.Host)
		return res
	case verdictServed:
		for _, d := range decoys {
			res.Served[d.Key()] = "upstream answers unknown paths (catch-all), so decoys cannot be told apart from real routes"
		}
		log.Warn("upstream answers unknown paths; all decoys disabled for it", "component", "deception", "upstream", base.Host)
		return res
	}

	type job struct {
		d     *Decoy
		paths []string
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < probeWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				methods := j.d.Methods
				if len(methods) == 0 {
					methods = []string{http.MethodGet}
				}
				state, reason := verdictClear, ""
			paths:
				for _, path := range j.paths {
					for _, m := range methods {
						v := classify(probe(ctx, client, m, at(path)))
						switch v {
						case verdictServed:
							state, reason = verdictServed, "upstream serves "+m+" "+path
							break paths
						case verdictUnknown:
							state = verdictUnknown
						}
					}
				}
				mu.Lock()
				switch state {
				case verdictServed:
					res.Served[j.d.Key()] = reason
					log.Warn("decoy disabled because the upstream serves it", "component", "deception", "decoy", j.d.Path, "reason", reason)
				case verdictClear:
					res.Clear[j.d.Key()] = true
				default:
					res.Errors++
				}
				mu.Unlock()
			}
		}()
	}
	for _, d := range decoys {
		p := NormalisePath(d.Path)
		paths := []string{p}
		switch {
		case d.Match == MatchExact:
			for _, suf := range VariantSuffixes {
				paths = append(paths, p+suf)
			}
		case p == "/":
			continue
		default:
			root := strings.TrimSuffix(p, "/")
			paths = []string{root, root + "/", root + "/index.html"}
		}
		select {
		case jobs <- job{d: d, paths: paths}:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	if res.Errors > 0 {
		log.Warn("decoy conflict check was inconclusive for some decoys; they stay disabled until a retry succeeds",
			"component", "deception", "upstream", base.Host, "pending", res.Errors)
	}
	return res
}

func probe(ctx context.Context, c *http.Client, method, u string) int {
	req, err := http.NewRequestWithContext(ctx, method, u, http.NoBody)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; health-check)")
	resp, err := c.Do(req)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode
}
