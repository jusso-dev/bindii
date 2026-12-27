package scoring

import (
	"fmt"
	"slices"
)

// Retries are the latest requests of a client that had a password and were
// answered as if all were well. Many applications say in the data of a 200 that
// a password is wrong, GraphQL always does, and Bindii does not read answers. But
// nobody sends the same request over and over with another password each time,
// except to find out which one is right. Once or twice says nothing, so it
// takes many to count.
type Retries struct {
	latest [8]retry
	n      int
}

type retry struct {
	request uint32 // all but the password
	typed   typedPassword
}

// Note records a request, and reports whether it was sent before with another
// password. A password that somebody still types, in a form that is checked at
// each key, is no other one.
func (r *Retries) Note(ev *Event) bool {
	c := &ev.credentials
	if c.password == 0 || c.long || ev.ByBindii || ev.Status < 200 || ev.Status >= 300 || ev.Created() {
		return false
	}
	request := hash32(fmt.Sprint(ev.Method, ev.Path, c.rest))
	if c.users[0] != 0 && signInPage.MatchString(ev.Path) { // whatever else is new each time
		request = hash32(fmt.Sprint(ev.Method, ev.Path, c.users))
	}
	i := slices.IndexFunc(r.latest[:], func(x retry) bool { return x.request == request })
	if i < 0 {
		x := retry{request: request}
		x.typed.goesOn(ev, false)
		r.latest[r.n%len(r.latest)] = x
		r.n++
		return false
	}
	typed := &r.latest[i].typed
	same := typed.value == c.typed
	return !typed.goesOn(ev, same) && !same
}

// longestPassword is more than anybody guesses at. What is longer has been
// encrypted by the page, and is new each time.
const longestPassword = 64

// Passwords returns how many different ones there are for one user in a request,
// up to 16, if there is more than one. A list of users with a password for each
// has as many users, and a page with settings has another name for each password.
func (ev *Event) Passwords() int { return int(ev.credentials.several) }

// Credential returns what Guess does, whatever the answer says.
func (ev *Event) Credential() uint64 { return ev.guess() }
