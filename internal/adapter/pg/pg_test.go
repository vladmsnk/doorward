package pg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/rules"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// open returns a database in a fresh schema of DOORWARD_TEST_POSTGRES_DSN.
func open(t *testing.T) (*DB, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DOORWARD_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := fmt.Sprintf("t_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+name+" CASCADE") })
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	db, err := Open(ctx, dsn+sep+"search_path="+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	scoped, err := pgxpool.New(ctx, dsn+sep+"search_path="+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scoped.Close)
	return db, scoped
}

func gap(i int) *record.Gap { return &record.Gap{Missed: int64(i), From: "a", To: "b"} }

func TestAppendScanVerify(t *testing.T) {
	db, _ := open(t)
	ctx := context.Background()
	j := journal.New(db, time.Now)
	for i := 0; i < 2500; i++ {
		if err := j.Append(ctx, gap(i)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := j.Verify(ctx)
	if err != nil || n != 2500 {
		t.Fatalf("verify: %d %v", n, err)
	}
	var kinds int
	_ = j.Scan(ctx, 2400, []string{record.KindGap}, func([]byte) error { kinds++; return nil })
	if kinds != 100 {
		t.Fatalf("scan after 2400: %d", kinds)
	}
	_ = j.Scan(ctx, 0, []string{record.KindDecision}, func([]byte) error { kinds = -1; return nil })
	if kinds == -1 {
		t.Fatal("kind filter ignored")
	}
	if _, err := db.Get(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing: %v", err)
	}
}

func TestConcurrentWritersKeepOneChain(t *testing.T) {
	db, _ := open(t)
	ctx := context.Background()
	j := journal.New(db, time.Now)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if err := j.Append(ctx, gap(i)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	n, err := j.Verify(ctx)
	if err != nil || n != 320 {
		t.Fatalf("verify: %d %v", n, err)
	}
}

func TestDatabaseRefusesChanges(t *testing.T) {
	db, raw := open(t)
	ctx := context.Background()
	j := journal.New(db, time.Now)
	if err := j.Append(ctx, gap(1)); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"UPDATE doorward_journal SET line = 'x'",
		"DELETE FROM doorward_journal",
		"TRUNCATE doorward_journal",
	} {
		_, err := raw.Exec(ctx, stmt)
		if err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", stmt, err)
		}
	}
	if n, err := j.Verify(ctx); err != nil || n != 1 {
		t.Fatalf("after refused changes: %d %v", n, err)
	}
}

func TestRefusesALineThatIsNotARecord(t *testing.T) {
	db, _ := open(t)
	err := db.Append(context.Background(), func(int64, string) ([]byte, error) { return []byte(`{"x":1}`), nil })
	if err == nil {
		t.Fatal("stored a line that is not a record")
	}
}

func TestProposals(t *testing.T) {
	db, _ := open(t)
	ctx := context.Background()
	p := db.Proposals()
	x := rules.Proposal{Digest: "d1", Created: time.Now().UTC().Truncate(time.Second), Payload: []byte(`{}`), Proposer: "guardian", Status: rules.StatusPending, Problems: []string{"a", "b"}}
	if err := p.Save(ctx, x); err != nil {
		t.Fatal(err)
	}
	if err := p.SetStatus(ctx, "d1", rules.StatusAccepted); err != nil {
		t.Fatal(err)
	}
	x.Status = rules.StatusPending
	_ = p.Save(ctx, x)
	got, err := p.Get(ctx, "d1")
	if err != nil || got.Status != rules.StatusAccepted || len(got.Problems) != 2 {
		t.Fatalf("an accepted proposal went back to pending: %v %+v", err, got)
	}
	if _, err := p.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if list, _ := p.List(ctx); len(list) != 1 {
		t.Fatal(list)
	}
}

func TestOpenWhileAppendingRunsNoDDL(t *testing.T) {
	db, _ := open(t)
	ctx := context.Background()
	j := journal.New(db, time.Now)
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	var path string
	_ = db.pool.QueryRow(ctx, "SHOW search_path").Scan(&path)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	stop := make(chan struct{})
	done := make(chan error)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
				if err := j.Append(ctx, gap(1)); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	for i := 0; i < 20; i++ {
		other, err := Open(ctx, dsn+sep+"search_path="+path)
		if err != nil {
			t.Fatal(err)
		}
		other.Close()
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestWithdrawalsHaveTheirOwnConnections (W-3): calls that wait to be
// recorded hold every other connection.
func TestWithdrawalsHaveTheirOwnConnections(t *testing.T) {
	db, _ := open(t)
	j, urgent := journal.New(db, time.Now), journal.New(db.Urgent(), time.Now)
	ctx := context.Background()
	if err := j.Append(ctx, gap(1)); err != nil {
		t.Fatal(err)
	}
	goOn, held := make(chan struct{}), make(chan struct{}, 1)
	var wg sync.WaitGroup
	for range 4 * db.pool.Config().MaxConns {
		wg.Go(func() {
			_ = db.Append(ctx, func(seq int64, hash string) ([]byte, error) {
				select {
				case held <- struct{}{}:
				default:
				}
				<-goOn
				return record.Seal(gap(1), seq, hash, time.Now())
			})
		})
	}
	<-held
	for end := time.Now().Add(5 * time.Second); db.pool.Stat().AcquiredConns() < db.pool.Config().MaxConns && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	limited, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := j.Scan(limited, 0, nil, func([]byte) error { return nil }); err == nil {
		t.Error("the test does not hold every connection")
	}
	limited, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	n := 0
	if err := urgent.Scan(limited, 0, nil, func([]byte) error { n++; return nil }); err != nil || n != 1 {
		t.Errorf("%d records, %v", n, err)
	}
	close(goOn)
	wg.Wait()
	if n, err := urgent.Verify(ctx); err != nil || n != int64(4*db.pool.Config().MaxConns)+1 {
		t.Errorf("%d records, %v", n, err)
	}
}
