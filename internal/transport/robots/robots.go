package robots

import (
	"strings"
	"sync"
	"time"
)

type Rules struct{ Disallow []string }

func Parse(body string) Rules {
	var r Rules
	for _, ln := range strings.Split(body, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(strings.ToLower(ln), "disallow:") {
			r.Disallow = append(r.Disallow, strings.TrimSpace(ln[9:]))
		}
	}
	return r
}
func (r Rules) Allowed(path string) bool {
	for _, d := range r.Disallow {
		if d != "" && strings.HasPrefix(path, d) {
			return false
		}
	}
	return true
}

type Cache struct {
	mu sync.Mutex
	m  map[string]entry
}
type entry struct {
	r  Rules
	at time.Time
}

func NewCache() *Cache { return &Cache{m: map[string]entry{}} }
func (c *Cache) Get(host string) (Rules, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[host]
	return e.r, ok && time.Since(e.at) < 24*time.Hour
}
func (c *Cache) Put(host string, r Rules) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[host] = entry{r, time.Now()}
}
