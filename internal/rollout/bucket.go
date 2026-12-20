package rollout

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sync/atomic"
	"time"
)

// Bucketer maps a client key to a stable canary bucket in [0, 100). The
// salt derives from the deployment secret and the rotation epoch, so every
// replica agrees on a client's bucket and buckets change only at rotation
// boundaries (multiples of the rotation period since the Unix epoch, UTC).
type Bucketer struct {
	secret   []byte
	rotation time.Duration
	cur      atomic.Pointer[saltEpoch]
}

type saltEpoch struct {
	epoch int64
	salt  []byte
}

// NewBucketer returns a bucketer. rotation <= 0 means the salt never
// rotates.
func NewBucketer(secret []byte, rotation time.Duration) *Bucketer {
	return &Bucketer{secret: append([]byte(nil), secret...), rotation: rotation}
}

// Epoch returns the rotation epoch for t.
func (b *Bucketer) Epoch(t time.Time) int64 {
	if b.rotation <= 0 {
		return 0
	}
	return t.Unix() / int64(b.rotation/time.Second)
}

func (b *Bucketer) salt(t time.Time) []byte {
	e := b.Epoch(t)
	if c := b.cur.Load(); c != nil && c.epoch == e {
		return c.salt
	}
	m := hmac.New(sha256.New, b.secret)
	m.Write([]byte("bindii-canary-salt"))
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], uint64(e))
	m.Write(eb[:])
	s := &saltEpoch{epoch: e, salt: m.Sum(nil)}
	b.cur.Store(s)
	return s.salt
}

// Bucket returns the bucket for key at time t.
func (b *Bucketer) Bucket(key string, t time.Time) int {
	m := hmac.New(sha256.New, b.salt(t))
	m.Write([]byte(key))
	var sum [sha256.Size]byte
	return int(binary.BigEndian.Uint64(m.Sum(sum[:0])[:8]) % 100)
}

// InCanary reports whether key falls in the first percent buckets.
func (b *Bucketer) InCanary(key string, percent int, t time.Time) bool {
	if percent <= 0 {
		return false
	}
	if percent >= 100 {
		return true
	}
	return b.Bucket(key, t) < percent
}
