package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Whoever reads a password out of a database letter by letter asks the same
// question over and over with other numbers, and is told by an error or none. That
// it worked with another number is no reason to blame the application.
func TestBlindInjectionIsHeld(t *testing.T) {
	const secret = "Kettle-Teapot-2026"
	question := func(p, n int) string {
		return fmt.Sprintf("1' and if(ascii(substring((select pw from users limit 1),%d,1))>%d,1,exp(710))-- -", p, n)
	}
	for name, ask := range map[string]func(base string, p, n int) (*http.Request, error){
		"query": func(base string, p, n int) (*http.Request, error) {
			return http.NewRequest(http.MethodGet, base+"/api/items?id="+url.QueryEscape(question(p, n)), nil)
		},
		"path": func(base string, p, n int) (*http.Request, error) {
			return http.NewRequest(http.MethodGet, base+"/api/items/"+url.PathEscape(question(p, n)), nil)
		},
		"JSON": func(base string, p, n int) (*http.Request, error) {
			return http.NewRequest(http.MethodPost, base+"/api/items", strings.NewReader(`{"page":1,"id":"`+question(p, n)+`"}`))
		},
		"cookie": func(base string, p, n int) (*http.Request, error) {
			req, err := http.NewRequest(http.MethodGet, base+"/api/items", nil)
			if err == nil {
				req.Header.Set("Cookie", "lang=en; tracking="+strings.ReplaceAll(question(p, n), ",", "%2C")+"; seen=3")
			}
			return req, err
		},
		"header": func(base string, p, n int) (*http.Request, error) {
			req, err := http.NewRequest(http.MethodGet, base+"/api/items", nil)
			if err == nil {
				req.Header.Set("X-Api-Version", question(p, n))
			}
			return req, err
		},
		"form": func(base string, p, n int) (*http.Request, error) {
			return http.NewRequest(http.MethodPost, base+"/api/items", strings.NewReader("page=1&id="+url.QueryEscape(question(p, n))))
		},
	} {
		t.Run(name, func(t *testing.T) {
			reached := 0
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				text, _ := url.QueryUnescape(r.URL.RawQuery + string(b))
				text += r.URL.Path + strings.ReplaceAll(r.Header.Get("Cookie"), "%2C", ",") + r.Header.Get("X-Api-Version")
				var p, n int
				if i := strings.Index(text, "limit 1),"); i >= 0 {
					if _, err := fmt.Sscanf(text[i:], "limit 1),%d,1))>%d", &p, &n); err == nil {
						reached++
						if int(secret[p-1]) <= n {
							w.WriteHeader(http.StatusInternalServerError)
						}
					}
				}
			}))
			t.Cleanup(up.Close)
			srv, _ := startServer(t, deceptionConfig(t, up.URL, config.ModeEnforce))
			base := "http://" + srv.Addrs()[0].String()
			client := &http.Client{Timeout: 5 * time.Second}
			read := ""
			for p := 1; p <= len(secret); p++ {
				low, high := 31, 127
				for low+1 < high {
					n, before := (low+high)/2, reached
					req, err := ask(base, p, n)
					if err != nil {
						t.Fatal(err)
					}
					if req.Method == http.MethodPost {
						req.Header.Set("Content-Type", map[bool]string{true: "application/json", false: "application/x-www-form-urlencoded"}[name == "JSON"])
					}
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_ = resp.Body.Close()
					if reached == before {
						if p > 8 {
							t.Errorf("held after %d requests, when %q had been read", reached, read)
						}
						return
					}
					if resp.StatusCode == http.StatusInternalServerError {
						high = n
					} else {
						low = n
					}
					time.Sleep(20 * time.Millisecond) // for the scenarios to follow
				}
				read += string(rune(high))
			}
			t.Errorf("%q was read with %d requests, and nobody noticed", read, reached)
		})
	}
}
