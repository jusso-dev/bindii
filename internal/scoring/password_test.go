package scoring

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHasPasswordField(t *testing.T) {
	for text, want := range map[string]bool{
		`{"user":"a","password":"b"}`:        true,
		`{"user": "a", "newPassword" : "b"}`: true,
		`{'pwd':'b'}`:                        true,
		`user=a&user%5Bpassword%5D=b`:        true,
		`user=a&user[password]=b`:            true,
		`mot_de_passe=b`:                     true,
		`contraseña=b`:                       true,
		`{"query":"mutation { login(name: \"a\", password: \"b\") { id"`:  true,
		`{"query":"mutation($p: String!)","variables":{"Password":"b"}}`:  true,
		`data=%7B%22password%22%3A%22b%22%7D`:                             true,
		"--x\r\nContent-Disposition: form-data; name=\"passwd\"\r\n\r\nb": true,
		`<login><Password>b</Password></login>`:                           true,
		`<wsse:Password Type="x">b</wsse:Password>`:                       true,
		"{\"password\"\t:\n\"b\"}":                                        true,
		`{"user":"a","pass":"b"}`:                                         true,
		`{"passenger":"a","bypass":"b"}`:                                  false,
		`12:password is what`:                                             false,
		`{"pin":"1234"}`:                                                  true,
		`user_pin=1234`:                                                   true,
		`{"pinCode":1234}`:                                                true,
		`{"totp":"123456"}`:                                               true,
		`otp=123456`:                                                      true,
		`{"otp_code":"123456"}`:                                           true,
		``:                                                                false,
		`{"pinned":false,"text":"b"}`:                                     false,
		`{"shipping":"b","opinion":"c"}`:                                  false,
		`spin=1&hotpot=2`:                                                 false,
		`{"text":"ask Kim for the wifi password, then mail the passwords"}`:    false,
		`q=how+to+reset+my+password`:                                           false,
		`{"text":"my pin is lost"}`:                                            false,
		`{"text":"` + strings.Repeat("x", maxSignInText) + `","password":"b"}`: false,
	} {
		if got := hasPasswordField(text); got != want {
			t.Errorf("%.90q: %t", text, got)
		}
	}
}

// A machine whose password has expired sends the same credentials with each
// request, and new data. Someone who guesses sends others.
func TestExpiredCredentialsScoreNothing(t *testing.T) {
	for _, guesses := range []bool{false, true} {
		sim, best := newSim(t), 0.0
		for i := range 90 {
			c := client("198.51.100.4", "shipper")
			enc := []string{"plain", "%2541%2542", "<!-- x -->", "UN/**/ION"}[i%4] // log lines have anything in them
			ev := Event{Client: c, Method: "POST", ContentType: "application/json"}
			password := "expired"
			if guesses {
				password = fmt.Sprint("guess-", i)
			}
			ev.SetBasicAuth("shipper", password)
			ev.SetText("/loki/api/v1/push", "", []byte(fmt.Sprintf(`{"line":"%s %c%c %s"}`, enc, 'a'+i%26, 'a'+i/26, strings.Repeat("y", i%7))))
			ev.SetStatus(401)
			best = max(best, sim.step(ev, 650*time.Millisecond).Score)
		}
		t.Logf("guesses=%t: score %.0f", guesses, best)
		if (best >= DefaultSettings().Thresholds.Challenge) != guesses {
			t.Errorf("guesses=%t: score %.0f", guesses, best)
		}
	}
}
