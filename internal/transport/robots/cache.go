package robots

import (
	"container/list"
	"errors"
	"strings"
	"sync"
	"time"
)

// ErrInvalidCacheConfig dikembalikan saat TTL atau batas entri cache tidak valid.
var ErrInvalidCacheConfig = errors.New("invalid robots cache config")

type cacheEntry struct {
	host  string
	rules Rules
	at    time.Time
}

// Cache menyimpan hasil parse robots.txt per host di memori dengan TTL dan batas entri LRU.
type Cache struct {
	mu         sync.Mutex
	items      map[string]*list.Element
	order      *list.List
	ttl        time.Duration
	maxEntries int
	nowFn      func() time.Time
}

// NewCache mewajibkan ttl dan maxEntries dari caller/config agar tidak ada angka runtime hardcode.
func NewCache(ttl time.Duration, maxEntries int) (*Cache, error) {
	if ttl <= 0 || maxEntries <= 0 {
		return nil, ErrInvalidCacheConfig
	}
	return &Cache{
		items:      make(map[string]*list.Element),
		order:      list.New(),
		ttl:        ttl,
		maxEntries: maxEntries,
		nowFn:      time.Now,
	}, nil
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// Get mengambil aturan robots.txt bila belum kedaluwarsa dan memperbarui posisi LRU.
func (c *Cache) Get(host string) (Rules, bool) {
	key := normalizeHost(host)

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return Rules{}, false
	}
	entry := elem.Value.(*cacheEntry)
	if c.nowFn().Sub(entry.at) >= c.ttl {
		c.removeElementLocked(elem)
		return Rules{}, false
	}
	c.order.MoveToFront(elem)
	return entry.rules, true
}

// Put menyimpan aturan robots.txt host; membersihkan entri kedaluwarsa dan menyingkirkan LRU bila penuh.
func (c *Cache) Put(host string, r Rules) {
	key := normalizeHost(host)
	if key == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFn()
	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*cacheEntry)
		entry.rules = r
		entry.at = now
		c.order.MoveToFront(elem)
		return
	}

	if len(c.items) >= c.maxEntries {
		c.purgeExpiredLocked(now)
	}
	for len(c.items) >= c.maxEntries {
		tail := c.order.Back()
		if tail == nil {
			break
		}
		c.removeElementLocked(tail)
	}

	entry := &cacheEntry{host: key, rules: r, at: now}
	c.items[key] = c.order.PushFront(entry)
}

// Len mengembalikan jumlah entri yang saat ini tersimpan di cache.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *Cache) purgeExpiredLocked(now time.Time) {
	for elem := c.order.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*cacheEntry)
		if now.Sub(entry.at) >= c.ttl {
			c.removeElementLocked(elem)
		}
		elem = prev
	}
}

func (c *Cache) removeElementLocked(elem *list.Element) {
	entry := elem.Value.(*cacheEntry)
	delete(c.items, entry.host)
	c.order.Remove(elem)
}
