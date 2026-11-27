package journal_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestAppendExportVerify(t *testing.T) {
	s := &memstore.Store{}
	j := journal.New(s, func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) })
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		g := &record.Gap{Missed: int64(i), From: "a", To: "b"}
		if err := j.Append(ctx, g); err != nil || g.Seq != int64(i+1) {
			t.Fatalf("%v seq %d", err, g.Seq)
		}
	}
	var out bytes.Buffer
	if err := j.Export(ctx, &out); err != nil || bytes.Count(out.Bytes(), []byte("\n")) != 3 {
		t.Fatalf("export: %v %q", err, out.String())
	}
	if n, err := j.Verify(ctx); n != 3 || err != nil {
		t.Fatalf("verify: %d %v", n, err)
	}
}

func TestAppendFailureIsReturned(t *testing.T) {
	boom := errors.New("down")
	j := journal.New(&memstore.Store{Fail: boom}, time.Now)
	if err := j.Append(context.Background(), &record.Gap{}); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}
