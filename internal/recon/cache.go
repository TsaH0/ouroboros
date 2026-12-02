package recon

import (
	"sync"
	"time"
)

const (
	defaultCacheTTL     = 15 * time.Minute
	defaultCacheMaxSize = 64
)

type cacheEntry struct {
	summary  *ReconSummary
	storedAt time.Time
}

// Cache stores recon results during the session with a TTL and entry cap so
// repeated lookups are fast without growing unboundedly or serving stale data.
type Cache struct {
	mu      sync.RWMutex
	results map[string]cacheEntry
	ttl     time.Duration
	maxSize int
}

// NewCache creates a session-scoped recon cache with default TTL and capacity.
func NewCache() *Cache {
	return &Cache{
		results: make(map[string]cacheEntry),
		ttl:     defaultCacheTTL,
		maxSize: defaultCacheMaxSize,
	}
}

// Get retrieves a non-expired cached result for a target.
func (c *Cache) Get(target string) (*ReconSummary, bool) {
	c.mu.RLock()
	entry, ok := c.results[target]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if c.ttl > 0 && time.Since(entry.storedAt) > c.ttl {
		c.mu.Lock()
		// Re-check under the write lock: a Set between RUnlock and Lock may
		// have stored a fresh entry that must not be deleted.
		if cur, ok := c.results[target]; ok && time.Since(cur.storedAt) > c.ttl {
			delete(c.results, target)
		}
		c.mu.Unlock()
		return nil, false
	}
	return entry.summary, true
}

// Set stores a recon summary for a target, evicting the oldest entry if full.
func (c *Cache) Set(target string, summary *ReconSummary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	summary.CreatedAt = now
	if _, exists := c.results[target]; !exists && c.maxSize > 0 && len(c.results) >= c.maxSize {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range c.results {
			if oldestKey == "" || v.storedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.storedAt
			}
		}
		if oldestKey != "" {
			delete(c.results, oldestKey)
		}
	}
	c.results[target] = cacheEntry{summary: summary, storedAt: now}
}

// Clear removes all cached results.
func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.results = make(map[string]cacheEntry)
}

// Size returns the number of cached targets.
func (c *Cache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.results)
}
