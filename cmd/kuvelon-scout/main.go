package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Event struct {
	SchemaVersion int      `json:"schema_version"`
	EventID       string   `json:"event_id"`
	RunID         string   `json:"run_id"`
	TS            string   `json:"ts"`
	Tool          string   `json:"tool"`
	ToolVersion   string   `json:"tool_version"`
	WatchID       string   `json:"watch_id"`
	ScopeStatus   string   `json:"scope_status"`
	HTTPStatus    *int     `json:"http_status"`
	RetryAfterSec *float64 `json:"retry_after_sec"`
	FindingsCount int      `json:"findings_count"`
	PipelineDone  bool     `json:"pipeline_done"`
	IsArchived    bool     `json:"is_archived"`
}

func main() {
	target := flag.String("t", "", "target host")
	list := flag.String("l", "", "target list file")
	out := flag.String("o", "", "output file")
	_ = flag.Bool("jsonl", true, "jsonl output")
	silent := flag.Bool("silent", false, "silent")
	_ = flag.String("config", "", "config toml")
	scope := flag.String("scope", "", "scope toml")
	rate := flag.Float64("rate", 1, "rps max 1")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout")
	verbose := flag.Bool("v", false, "verbose")
	flag.Parse()
	if *rate > 1 || *rate <= 0 {
		fmt.Fprintln(os.Stderr, "rate exceeds hard cap 1 rps/host")
		os.Exit(2)
	}
	if !*silent {
		fmt.Fprintln(os.Stderr, "Kuvelon Scout by EazyWhale\nSignature~ 🐳")
	}
	allow := map[string]bool{}
	if *scope != "" {
		b, err := os.ReadFile(*scope)
		if err != nil {
			fail(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "allowlist") {
				for _, p := range strings.Split(l, "\"") {
					if strings.Contains(p, ".") {
						allow[strings.TrimPrefix(p, "*.")] = true
					}
				}
			}
		}
	}
	targets := []string{}
	if *target != "" {
		targets = append(targets, *target)
	}
	if *list != "" {
		f, err := os.Open(*list)
		if err != nil {
			fail(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			t := strings.TrimSpace(sc.Text())
			if t != "" {
				targets = append(targets, t)
			}
		}
		f.Close()
	}
	w := bufio.NewWriter(os.Stdout)
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fail(err)
		}
		defer f.Close()
		w = bufio.NewWriter(f)
	}
	defer w.Flush()
	enc := json.NewEncoder(w)
	client := &http.Client{Timeout: *timeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(allow) > 0 && !allowed(r.URL.Hostname(), allow) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	run := fmt.Sprintf("%d", time.Now().UnixNano())
	interval := time.Duration(float64(time.Second) / *rate)
	for i, t := range targets {
		if i > 0 {
			time.Sleep(interval)
		}
		host := t
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			host = u.Hostname()
		}
		status := "UNKNOWN"
		if len(allow) > 0 {
			if allowed(host, allow) {
				status = "SCOPED_OK"
			} else {
				status = "OUT_OF_SCOPE"
			}
		}
		var code *int
		var retry *float64
		if status != "OUT_OF_SCOPE" {
			u := t
			if !strings.HasPrefix(u, "http") {
				u = "https://" + u
			}
			req, _ := http.NewRequest("GET", u, nil)
			req.Header.Set("User-Agent", "Kuvelon/0.1 by EazyWhale")
			resp, err := client.Do(req)
			if err == nil {
				c := resp.StatusCode
				code = &c
				if c == 429 {
					v := parseRetry(resp.Header.Get("Retry-After"))
					retry = &v
				}
				resp.Body.Close()
			} else if *verbose {
				fmt.Fprintln(os.Stderr, "***")
			}
		}
		h := sha256.Sum256([]byte("kuvelon-scout|" + host + "|" + status))
		ev := Event{1, hex.EncodeToString(h[:]), run, time.Now().UTC().Format(time.RFC3339), "kuvelon-scout", "0.1.0", "watch-0000", status, code, retry, 0, true, false}
		if err := enc.Encode(ev); err != nil {
			fail(err)
		}
	}
}
func allowed(host string, allow map[string]bool) bool {
	for a := range allow {
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}
func parseRetry(s string) float64 {
	var v float64
	fmt.Sscanf(s, "%f", &v)
	if v <= 0 {
		v = 60
	}
	return v
}
func fail(e error) { fmt.Fprintln(os.Stderr, "***"); os.Exit(1) }
