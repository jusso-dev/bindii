package bouncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Cloudflare syncs a Cloudflare account-level IP list (Lists API). The
// token needs only "Account Filter Lists Edit" on the account; reference
// the list from a WAF custom rule such as
// (ip.src in $bindii_blocked) with action Block.
type Cloudflare struct {
	Account string
	ListID  string
	Token   string
	BaseURL string // https://api.cloudflare.com/client/v4
	HTTP    *http.Client
	// Limit is the list's item capacity (plan dependent).
	Limit int
	// Comment tags items Bindii manages; items without it are left alone.
	Comment string
	Log     *slog.Logger     // the default one if nil
	Now     func() time.Time // time.Now if nil

	// refused are the addresses that the list did not take, and until when they
	// are left out. They are remembered for a day longer: if one of them is refused
	// again, it is for the address, even if nothing else was sent.
	refused map[string]time.Time
}

// Name implements CloudTarget.
func (c *Cloudflare) Name() string { return "cloudflare" }

// Max implements CloudTarget.
func (c *Cloudflare) Max() int { return c.Limit }

// Accepts implements CloudTarget: Cloudflare IP lists hold single
// addresses and CIDRs from /8 to /32 (IPv4) and /12 to /128 (IPv6).
func (c *Cloudflare) Accepts(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() >= 8
	}
	return p.Bits() >= 12
}

type cfEnvelope struct {
	Success    bool            `json:"success"`
	Errors     []cfError       `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Cursors struct {
			After string `json:"after"`
		} `json:"cursors"`
	} `json:"result_info"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfItem struct {
	ID      string `json:"id,omitempty"`
	IP      string `json:"ip,omitempty"`
	Comment string `json:"comment,omitempty"`
}

// errRefused is returned if Cloudflare does not take what it was sent.
var errRefused = errors.New("refused")

const (
	// refusedFor is how long an address that was refused is left out.
	refusedFor = 10 * time.Minute
	// maxSearch is how many more calls a sync makes to find what is refused.
	maxSearch = 30
)

// errRateLimited is returned for HTTP 429.
var errRateLimited = errors.New("rate limited")

func (c *Cloudflare) do(ctx context.Context, method, path string, q url.Values, body any) (*cfEnvelope, error) {
	u := strings.TrimRight(c.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("%w (retry after %s)", errRateLimited, resp.Header.Get("Retry-After"))
	}
	var env cfEnvelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&env); err != nil {
		return nil, fmt.Errorf("cloudflare %s %s: status %d: %w", method, path, resp.StatusCode, err)
	}
	if !env.Success || resp.StatusCode >= 300 {
		msgs := make([]string, 0, len(env.Errors))
		for _, e := range env.Errors {
			msgs = append(msgs, strconv.Itoa(e.Code)+" "+e.Message)
		}
		if resp.StatusCode == http.StatusBadRequest {
			return nil, fmt.Errorf("cloudflare %s %s: %w: %s", method, path, errRefused, strings.Join(msgs, "; "))
		}
		return nil, fmt.Errorf("cloudflare %s %s: status %d: %s", method, path, resp.StatusCode, strings.Join(msgs, "; "))
	}
	return &env, nil
}

func (c *Cloudflare) itemsPath() string {
	return "/accounts/" + url.PathEscape(c.Account) + "/rules/lists/" + url.PathEscape(c.ListID) + "/items"
}

// list returns the items Bindii manages (by comment), keyed by CIDR, and
// the addresses other items hold (the operator's own entries).
func (c *Cloudflare) list(ctx context.Context) (ours map[string]string, others map[string]bool, err error) {
	out := map[string]string{}
	others = map[string]bool{}
	cursor := ""
	for page := 0; page < 10000; page++ {
		q := url.Values{"per_page": {"500"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		env, err := c.do(ctx, http.MethodGet, c.itemsPath(), q, nil)
		if err != nil {
			return nil, nil, err
		}
		var items []cfItem
		if err := json.Unmarshal(env.Result, &items); err != nil {
			return nil, nil, fmt.Errorf("decoding list items: %w", err)
		}
		for _, it := range items {
			switch {
			case it.IP == "":
			case it.Comment == c.Comment:
				out[canonical(it.IP)] = it.ID
			default:
				others[canonical(it.IP)] = true
			}
		}
		cursor = env.ResultInfo.Cursors.After
		if cursor == "" {
			return out, others, nil
		}
	}
	return out, others, errors.New("too many list pages")
}

// wait polls a bulk operation until it completes.
func (c *Cloudflare) wait(ctx context.Context, env *cfEnvelope) error {
	var r struct {
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(env.Result, &r) != nil || r.OperationID == "" {
		return nil
	}
	path := "/accounts/" + url.PathEscape(c.Account) + "/rules/lists/bulk_operations/" + url.PathEscape(r.OperationID)
	delay := 500 * time.Millisecond
	for {
		st, err := c.do(ctx, http.MethodGet, path, nil, nil)
		if err != nil {
			return err
		}
		var s struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		_ = json.Unmarshal(st.Result, &s)
		switch s.Status {
		case "completed":
			return nil
		case "failed":
			return fmt.Errorf("cloudflare bulk operation: %w: %s", errRefused, s.Error)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 10*time.Second)
	}
}

// Sync implements CloudTarget. Only items carrying Bindii's comment are
// added or removed; other items in the list are never touched.
//
// Additions are applied before removals (lists accept overlapping
// entries), so a wider prefix replacing narrower ones leaves no gap.
// Addresses the operator already lists under another comment are left to
// the operator: Bindii neither re-adds (which would overwrite the
// comment) nor removes them, and they count against the list capacity.
func (c *Cloudflare) Sync(ctx context.Context, want []string) error {
	have, others, err := c.list(ctx)
	if err != nil {
		return err
	}
	cur := make([]string, 0, len(have))
	for k := range have {
		cur = append(cur, k)
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	maps.DeleteFunc(c.refused, func(_ string, until time.Time) bool { return now().Sub(until) > 24*time.Hour })
	filtered := make([]string, 0, len(want))
	for _, w := range want {
		if !now().Before(c.refused[w]) && !others[w] {
			filtered = append(filtered, w)
		}
	}
	if room := c.Limit - len(others); c.Limit > 0 && len(filtered) > room {
		filtered = filtered[:max(room, 0)]
	}
	add, remove := diff(cur, filtered)
	// Add what fits in the spare capacity first (no gap), then remove,
	// then add the rest: a full list never rejects the batch, so the sync
	// always converges.
	first := len(add)
	if c.Limit > 0 {
		first = min(first, max(c.Limit-len(others)-len(have), 0))
	}
	refused := c.post(ctx, add[:first])
	if refused != nil && !errors.Is(refused, errRefused) {
		return refused
	}
	// What is refused keeps no block that was lifted in the list, only what it would
	// have replaced.
	var wider []netip.Prefix
	for _, w := range want {
		_, no := c.refused[w]
		if p, err := netip.ParsePrefix(w); err == nil && !p.IsSingleIP() && (no || refused != nil && slices.Contains(add[:first], w)) {
			wider = append(wider, p)
		}
	}
	remove = slices.DeleteFunc(remove, func(k string) bool {
		p, err := netip.ParsePrefix(k)
		return err == nil && slices.ContainsFunc(wider, func(w netip.Prefix) bool { return w.Contains(p.Addr()) && w.Bits() < p.Bits() })
	})
	if err := c.remove(ctx, have, remove); err != nil {
		return err
	}
	return errors.Join(refused, c.post(ctx, add[first:]))
}

// post adds addresses. Cloudflare takes all of a batch or nothing, so one address
// that it does not accept would keep the others out, each time again.
func (c *Cloudflare) post(ctx context.Context, add []string) error {
	log, now := c.Log, time.Now
	if log == nil {
		log = slog.Default()
	}
	if c.Now != nil {
		now = c.Now
	}
	var refused []string
	taken, search, failed := 0, maxSearch, error(nil)
	var try func(batch []string, known bool) error
	try = func(batch []string, known bool) error {
		items := make([]cfItem, 0, len(batch))
		for _, k := range batch {
			items = append(items, cfItem{IP: cfValue(k), Comment: c.Comment})
		}
		env, err := c.do(ctx, http.MethodPost, c.itemsPath(), nil, items)
		if err == nil {
			err = c.wait(ctx, env)
		}
		switch {
		case err == nil:
			taken += len(batch)
			for _, k := range batch {
				delete(c.refused, k)
			}
			return nil
		case !errors.Is(err, errRefused):
			return err
		case failed == nil:
			failed = err
		}
		if len(batch) == 1 || known && search < 2 {
			refused = append(refused, batch...)
			return nil
		}
		if search -= 2; search < 0 {
			return err
		}
		if err := try(batch[:len(batch)/2], known); err != nil {
			return err
		}
		return try(batch[len(batch)/2:], known)
	}
	// Those that were refused before come last, and in another order each time: they
	// keep no new one out, however many they are.
	var fresh, known []string
	for _, k := range add {
		if _, no := c.refused[k]; no {
			known = append(known, k)
		} else {
			fresh = append(fresh, k)
		}
	}
	rand.Shuffle(len(known), func(i, j int) { known[i], known[j] = known[j], known[i] })
	err := error(nil)
	for batch := range slices.Chunk(fresh, 1000) {
		if err = try(batch, false); err != nil {
			break
		}
	}
	for batch := range slices.Chunk(known, 1000) {
		if err != nil {
			break
		}
		err = try(batch, true)
	}
	// What was found is remembered even if the search ends early.
	var out []string
	for _, k := range refused {
		if c.refused == nil {
			c.refused = map[string]time.Time{}
		}
		if _, again := c.refused[k]; again || taken > 0 {
			c.refused[k] = now().Add(refusedFor)
			out = append(out, k)
		} else { // perhaps nothing at all is accepted now
			c.refused[k] = now()
		}
	}
	if len(out) > 0 {
		log.Warn("cloudflare does not accept some addresses; they are left out for now", "refused", out, "error", failed.Error())
	}
	if err == nil && len(out) < len(refused) {
		err = failed
	}
	return err
}

func (c *Cloudflare) remove(ctx context.Context, have map[string]string, remove []string) error {
	for i := 0; i < len(remove); i += 1000 {
		j := min(i+1000, len(remove))
		items := make([]cfItem, 0, j-i)
		for _, k := range remove[i:j] {
			items = append(items, cfItem{ID: have[k]})
		}
		env, err := c.do(ctx, http.MethodDelete, c.itemsPath(), nil, map[string]any{"items": items})
		if err != nil {
			return err
		}
		if err := c.wait(ctx, env); err != nil {
			return err
		}
	}
	return nil
}

// cfValue writes single addresses without a prefix length, as Cloudflare
// stores them.
func cfValue(cidr string) string {
	if strings.HasSuffix(cidr, "/32") && !strings.Contains(cidr, ":") {
		return strings.TrimSuffix(cidr, "/32")
	}
	if strings.HasSuffix(cidr, "/128") {
		return strings.TrimSuffix(cidr, "/128")
	}
	return cidr
}
