package bouncer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// AWSCredentials are static or temporary credentials.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// AWSWAF syncs a WAFv2 IP set. Each IP set holds one address family, so a
// deployment uses one for IPv4 and, optionally, one for IPv6. The IAM
// policy needs only wafv2:GetIPSet and wafv2:UpdateIPSet on the set.
//
// UpdateIPSet replaces the whole address list, so the set must be
// dedicated to Bindii: addresses added by hand are removed on the next
// sync.
type AWSWAF struct {
	Region   string
	Scope    string // REGIONAL or CLOUDFRONT (CLOUDFRONT requires us-east-1)
	SetName  string
	ID       string
	Family   string // "IPV4" or "IPV6"
	Endpoint string // https://wafv2.<region>.amazonaws.com
	Creds    func() (AWSCredentials, error)
	HTTP     *http.Client
	Now      func() time.Time
}

// AWS WAF IP sets hold at most 10,000 addresses.
const awsIPSetLimit = 10000

// Name implements CloudTarget.
func (a *AWSWAF) Name() string { return "aws-waf-" + strings.ToLower(a.Family) }

// Max implements CloudTarget.
func (a *AWSWAF) Max() int { return awsIPSetLimit }

// Accepts implements CloudTarget: one address family per IP set.
func (a *AWSWAF) Accepts(p netip.Prefix) bool { return p.Addr().Is6() == (a.Family == "IPV6") }

type awsError struct {
	Type    string `json:"__type"`
	Message string `json:"message"`
}

// errLock is an optimistic lock conflict: someone changed the set.
var errLock = errors.New("optimistic lock conflict")

func (a *AWSWAF) call(ctx context.Context, op string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSWAF_20190729."+op)
	creds, err := a.Creds()
	if err != nil {
		return err
	}
	signV4(req, body, creds, a.Region, "wafv2", a.Now())
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		var e awsError
		_ = json.Unmarshal(rb, &e)
		t := e.Type
		if i := strings.LastIndexByte(t, '#'); i >= 0 {
			t = t[i+1:]
		}
		switch {
		case t == "WAFOptimisticLockException":
			return errLock
		case resp.StatusCode == http.StatusTooManyRequests || t == "ThrottlingException" || t == "WAFLimitsExceededException" && strings.Contains(e.Message, "rate"):
			return fmt.Errorf("%w: %s", errRateLimited, e.Message)
		}
		return fmt.Errorf("aws wafv2 %s: status %d: %s: %s", op, resp.StatusCode, t, e.Message)
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

// Sync implements CloudTarget: GetIPSet, then UpdateIPSet with the lock
// token, retrying on optimistic lock conflicts.
func (a *AWSWAF) Sync(ctx context.Context, want []string) error {
	var fam []string
	for _, w := range want {
		v6 := strings.Contains(w, ":")
		if (a.Family == "IPV6") == v6 {
			fam = append(fam, w)
		}
	}
	if len(fam) > awsIPSetLimit {
		fam = fam[:awsIPSetLimit]
	}
	for attempt := 0; attempt < 5; attempt++ {
		var got struct {
			IPSet struct {
				Addresses   []string
				Description string
			}
			LockToken string
		}
		if err := a.call(ctx, "GetIPSet", map[string]string{"Name": a.SetName, "Scope": a.Scope, "Id": a.ID}, &got); err != nil {
			return err
		}
		have := make([]string, 0, len(got.IPSet.Addresses))
		for _, x := range got.IPSet.Addresses {
			have = append(have, canonical(x))
		}
		add, remove := diff(have, fam)
		if len(add) == 0 && len(remove) == 0 {
			return nil
		}
		addrs := append([]string{}, fam...)
		sort.Strings(addrs)
		in := map[string]any{"Name": a.SetName, "Scope": a.Scope, "Id": a.ID, "Addresses": addrs, "LockToken": got.LockToken}
		if got.IPSet.Description != "" {
			in["Description"] = got.IPSet.Description
		}
		err := a.call(ctx, "UpdateIPSet", in, nil)
		if errors.Is(err, errLock) {
			continue // someone else changed the set: re-read and retry
		}
		return err
	}
	return fmt.Errorf("aws wafv2: %w after 5 attempts", errLock)
}

// signV4 signs an AWS request (Signature Version 4).
func signV4(req *http.Request, body []byte, c AWSCredentials, region, service string, now time.Time) {
	t := now.UTC()
	amzDate := t.Format("20060102T150405Z")
	date := t.Format("20060102")
	ph := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(ph[:])
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	host := req.URL.Host
	names := []string{"content-type", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-target"}
	if c.SessionToken != "" {
		names = append(names, "x-amz-security-token")
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		v := req.Header.Get(n)
		if n == "host" {
			v = host
		}
		canonHeaders.WriteString(n + ":" + strings.TrimSpace(v) + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canon := strings.Join([]string{req.Method, path, req.URL.RawQuery, canonHeaders.String(), signed, payloadHash}, "\n")
	ch := sha256.Sum256([]byte(canon))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	k := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
