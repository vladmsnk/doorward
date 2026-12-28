// Command load sends one MCP tool call over and over and prints the rate and the latency as JSON.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	url := flag.String("url", "", "MCP endpoint")
	args := flag.String("params", "", "params of tools/call")
	want := flag.String("want", "", "text every answer must contain, whatever its status")
	workers := flag.Int("c", 1, "calls at once")
	warm := flag.Duration("warm", time.Second, "time before measuring")
	length := flag.Duration("for", 5*time.Second, "time measured")
	flag.Parse()

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: *workers}, Timeout: 30 * time.Second}
	var id, wrong atomic.Int64
	var mu sync.Mutex
	var all []time.Duration
	begin := time.Now().Add(*warm)
	end := begin.Add(*length)
	var wg sync.WaitGroup
	for range *workers {
		wg.Go(func() {
			var mine []time.Duration
			for time.Now().Before(end) {
				body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":%s}`, id.Add(1), *args)
				req, _ := http.NewRequest("POST", *url, bytes.NewReader([]byte(body)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("MCP-Protocol-Version", "2025-11-25")
				req.Header.Set("Authorization", "Bearer "+os.Getenv("TOKEN"))
				start := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					wrong.Add(1)
					continue
				}
				text, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				took := time.Since(start)
				if !strings.Contains(fmt.Sprint(resp.StatusCode, " ", string(text)), *want) {
					wrong.Add(1)
				}
				if start.After(begin) {
					mine = append(mine, took)
				}
			}
			mu.Lock()
			all = append(all, mine...)
			mu.Unlock()
		})
	}
	wg.Wait()
	slices.Sort(all)
	at := func(q float64) float64 {
		return float64(all[int(q*float64(len(all)-1))].Microseconds()) / 1000
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"calls": len(all), "wrong": wrong.Load(),
		"per_s": int(float64(len(all)) / length.Seconds()), "p50_ms": at(.5), "p95_ms": at(.95), "p99_ms": at(.99)})
}
