package decision

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

// A write that failed and was made good later is history, not a fault.
func TestFailingEndsWithTheNextGoodWrite(t *testing.T) {
	db, err := OpenDB(t.TempDir(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	table := func(from, to string) {
		if _, err := db.SQL().ExecContext(context.Background(), "ALTER TABLE "+from+" RENAME TO "+to); err != nil {
			t.Fatal(err)
		}
	}
	write := func(id int64) {
		db.Upsert(Decision{ID: id, Scope: ScopeIP, Value: "192.0.2.1", Action: ActionBlock, Origin: OriginManual, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
	}
	wait := func(failing bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); (db.Failing() != nil) != failing; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("failing: %v, want %v", db.Failing(), failing)
			}
		}
	}
	table("decisions", "gone")
	write(1)
	wait(true)
	table("gone", "decisions")
	write(2)
	wait(false)
	if db.Failed() == 0 {
		t.Error("the failures are not counted any more")
	}
	if decs, _, err := db.Load(time.Now()); err != nil || len(decs) != 2 {
		t.Errorf("%d decisions saved, %v; want both", len(decs), err)
	}
}
