package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// longJob is built step by step while the caller waits, and is aborted
// when the caller's connection closes.
const (
	longJob   = "nightly-tests"
	longSteps = 40
	stepTime  = 500 * time.Millisecond
)

type build struct {
	mu            sync.Mutex
	number, steps int
	result        string
}

var long build

func (b *build) set(change func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	change()
}

func (b *build) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fmt.Sprintf(`{"fullName":%q,"lastBuild":{"number":%d,"result":%q,"stepsDone":%d,"steps":%d}}`, longJob, b.number, b.result, b.steps, longSteps)
}

func runLong(w http.ResponseWriter, r *http.Request, id json.RawMessage) {
	long.set(func() { long.number, long.steps, long.result = long.number+1, 0, "RUNNING" })
	w.Header().Set("Content-Type", "text/event-stream")
	flush := http.NewResponseController(w).Flush
	for step := 1; step <= longSteps; step++ {
		select {
		case <-r.Context().Done():
			long.set(func() { long.result = "ABORTED" })
			return
		case <-time.After(stepTime):
		}
		long.set(func() { long.steps = step })
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\",\"data\":\"step %d of %d\"}}\n\n", step, longSteps)
		_ = flush()
	}
	long.set(func() { long.result = "SUCCESS" })
	fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"all steps done\"}]}}\n\n", id)
}
