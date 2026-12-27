package scoring

import (
	"hash/maphash"
	"math/bits"
	"slices"
	"sync"
)

// Crowds tells visitors who happen to have the same browser from somebody who
// goes on from one address after another. Of the former, one or another mistypes
// a password, but most get on well where they do. The addresses of the latter do
// not.
type Crowds struct {
	mu       sync.Mutex
	seed     maphash.Seed
	max      int
	cur, old map[uint64][]hostFare // by fingerprint and endpoint, the latest host last
}

// hostFare tells how the latest requests of a host went, at most four: one bit
// for each, which is set if the application accepted it, the latest lowest.
type hostFare struct {
	host uint32
	n    uint8
	well uint8
}

const (
	// crowdHosts is how many hosts are remembered for a fingerprint at an endpoint.
	// crowdWell of the others have to get on well there for them to be a crowd, and
	// half of them at least.
	crowdHosts = 16
	crowdWell  = 3
	// maxCrowds bounds the pairs of a fingerprint and an endpoint. At least the
	// latest of them are remembered, and at most twice as many.
	maxCrowds = 16384
)

// NewCrowds returns an empty memory.
func NewCrowds() *Crowds { return &Crowds{seed: maphash.MakeSeed(), max: maxCrowds} }

// Note records how a request went, and reports whether most others with the same
// fingerprint get on well at the endpoint. rejected may say more than the event,
// which does not know another password for the same user.
func (c *Crowds) Note(ev *Event, endpoint uint64, rejected bool) bool {
	if ev.Client.CorrelationKey == "" || !ev.Client.IP.IsValid() || ev.ByBindii {
		return false
	}
	host := uint32(maphash.String(c.seed, ev.HostName())) // #nosec G115 -- a hash
	key := maphash.Comparable(c.seed, struct {
		fingerprint string
		endpoint    uint64
	}{ev.Client.CorrelationKey, endpoint})
	c.mu.Lock()
	defer c.mu.Unlock()
	hosts, ok := c.cur[key]
	if !ok {
		hosts = c.old[key]
	}
	own, others, well := hostFare{host: host}, len(hosts), 0
	at := slices.IndexFunc(hosts, func(f hostFare) bool { return f.host == host })
	for i, f := range hosts {
		if i != at && f.gotOn() {
			well++
		}
	}
	if at >= 0 {
		own, others = hosts[at], others-1
	}
	if rejected || ev.Status >= 200 && ev.Status < 400 {
		if own.n, own.well = min(own.n+1, 4), own.well<<1&0xf; !rejected {
			own.well |= 1
		}
		if at < 0 && len(hosts) >= crowdHosts {
			at = 0
		}
		if at >= 0 {
			hosts = slices.Delete(hosts, at, at+1)
		}
		if hosts = append(hosts, own); !ok && len(c.cur) >= c.max || c.cur == nil {
			c.cur, c.old = map[uint64][]hostFare{}, c.cur
		}
		c.cur[key] = hosts
	}
	return well >= crowdWell && 2*well >= others
}

// gotOn reports whether the latest was accepted, or half of them were: behind one
// address may be an office, where somebody has always just mistyped something.
func (f hostFare) gotOn() bool { return f.well&1 == 1 || 2*bits.OnesCount8(f.well) >= int(f.n) }
