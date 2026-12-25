package decoy

import (
	"net/netip"
	"sync"
	"time"
)

const (
	ttlCacheTTL    = 20 * time.Minute
	ttlForgetAfter = 5 * time.Minute
)

type ttlEntry struct {
	ttl       int
	hopCount  int
	settled   bool
	workedAt  time.Time
	failedAt  time.Time
	updatedAt time.Time
}

// TTLCache caches measured hop counts and optimal decoy TTLs per destination
// prefix (/24 for IPv4, /48 for IPv6), mirroring xray-core's ttlCache.
type TTLCache struct {
	mu      sync.Mutex
	entries map[string]*ttlEntry
}

func NewTTLCache() *TTLCache {
	return &TTLCache{entries: make(map[string]*ttlEntry)}
}

func prefixKey(host string) string {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if addr.Is4() {
		p, _ := addr.Prefix(24)
		return p.String()
	}
	p, _ := addr.Prefix(48)
	return p.String()
}

func (c *TTLCache) Get(host string) (ttl int, hopCount int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := prefixKey(host)
	e, exists := c.entries[key]
	if !exists {
		return 0, 0, false
	}
	if time.Since(e.updatedAt) > ttlCacheTTL {
		delete(c.entries, key)
		return 0, 0, false
	}
	if !e.failedAt.IsZero() && time.Since(e.failedAt) < ttlForgetAfter {
		return 0, e.hopCount, false
	}
	return e.ttl, e.hopCount, e.ttl > 0
}

func (c *TTLCache) Set(host string, ttl, hopCount int, settled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[prefixKey(host)] = &ttlEntry{
		ttl:       ttl,
		hopCount:  hopCount,
		settled:   settled,
		updatedAt: time.Now(),
	}
}

func (c *TTLCache) ReportWorked(host string, ttl int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := prefixKey(host)
	e := c.entries[key]
	if e == nil {
		e = &ttlEntry{}
		c.entries[key] = e
	}
	e.ttl = ttl
	e.settled = true
	e.workedAt = time.Now()
	e.failedAt = time.Time{}
	e.updatedAt = time.Now()
}

func (c *TTLCache) ReportFailed(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := prefixKey(host)
	if e := c.entries[key]; e != nil {
		e.failedAt = time.Now()
		e.settled = false
	}
}
