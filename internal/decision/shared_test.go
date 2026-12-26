package decision

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Two processes may use one data directory: replicas with a shared volume, or
// an old and a new pod during an upgrade. They number their decisions alike,
// and one must not change what the other decided about somebody else.
func TestTwoProcessesOneDirectory(t *testing.T) {
	ctx := context.Background()
	first, end := modeltest.Seeds(t, 40)
	for seed := first; seed < end; seed++ {
		rng := rand.New(rand.NewPCG(uint64(seed), 0))
		dir := t.TempDir()
		open := func() (*DB, *Store) {
			db, err := OpenDB(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			decs, next, err := db.Load(time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return db, NewStore(Options{Persister: db, Initial: decs, NextID: next})
		}
		content := func(s *Store) map[string]string {
			decs, err := s.List(ctx, Filter{})
			if err != nil {
				t.Fatal(err)
			}
			m := map[string]string{}
			for _, d := range decs {
				k := d.Value + " " + d.Action
				if m[k] != "" {
					t.Errorf("%s is there twice", k)
				}
				m[k] = d.ExpiresAt.Format(time.RFC3339Nano)
			}
			return m
		}
		want := map[string]string{}
		for round := range 3 {
			var dbs [2]*DB
			var stores [2]*Store
			for i := range dbs {
				dbs[i], stores[i] = open()
				if got := content(stores[i]); !maps.Equal(got, want) {
					t.Fatalf("seed %d, round %d: process %d restored\n%v, want\n%v", seed, round, i, got, want)
				}
			}
			for range rng.IntN(20) {
				i := rng.IntN(2)
				// Each has clients of its own: 1 to 5, and 6 to 10.
				ip := fmt.Sprintf("192.0.2.%d", 1+i*5+rng.IntN(5))
				action := []string{"challenge", "block"}[rng.IntN(2)]
				if rng.IntN(4) == 0 {
					decs, _ := stores[i].List(ctx, Filter{})
					for _, d := range decs {
						if d.Value == ip && d.Action == action {
							if _, err := stores[i].Delete(ctx, d.ID); err != nil {
								t.Fatal(err)
							}
							delete(want, ip+" "+action)
						}
					}
				} else {
					d, err := stores[i].Add(ctx, Decision{Scope: ScopeIP, Value: ip, Action: action, Origin: OriginManual,
						CreatedAt: time.Now().Truncate(time.Microsecond).Add(time.Duration(i)), // never at the same time as the other
						ExpiresAt: time.Now().Add(time.Duration(1+rng.IntN(100)) * time.Minute)})
					if err != nil {
						t.Fatal(err)
					}
					want[ip+" "+action] = d.ExpiresAt.Format(time.RFC3339Nano)
				}
				if rng.IntN(5) == 0 {
					time.Sleep(time.Millisecond) // for the first write to happen
				}
			}
			last := rng.IntN(2)
			for _, i := range []int{1 - last, last} {
				if err := dbs[i].Close(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
		db, s := open()
		if got := content(s); !maps.Equal(got, want) {
			t.Fatalf("seed %d: restored\n%v, want\n%v", seed, got, want)
		}
		if err := db.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// Both may decide the same about one client. One decision is left.
func TestTwoProcessesDecideTheSame(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, d := range []Decision{
		dec(ScopeIP, "192.0.2.1", "block", OriginScenario, 3*time.Hour, now),
		dec(ScopeIP, "192.0.2.1", "block", OriginManual, time.Hour, now),
		dec(ScopeIP, "192.0.2.1", "block", OriginScenario, 2*time.Hour, now),
	} {
		d.ID = int64(i + 1)
		db.Upsert(d)
	}
	if err := db.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time there is one row
		db, err := OpenDB(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		decs, next, err := db.Load(now)
		if err != nil {
			t.Fatal(err)
		}
		s := NewStore(Options{Persister: db, Initial: decs, NextID: next})
		got, _ := s.List(ctx, Filter{})
		if len(got) != 1 || got[0].Origin != OriginManual {
			t.Errorf("restored %+v", got)
		}
		if _, err := s.Delete(ctx, got[0].ID); err != nil {
			t.Fatal(err)
		}
		if s.Len() != 0 {
			t.Error("a deleted decision still applies")
		}
		if _, err := s.Add(ctx, got[0]); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
