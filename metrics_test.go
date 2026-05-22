package main

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestRecordMavenMetrics(t *testing.T) {
	atomic.StoreUint64(&mavenHits, 0)
	atomic.StoreUint64(&mavenMisses, 0)
	atomic.StoreUint64(&mavenPutSuccess, 0)
	atomic.StoreUint64(&mavenPutErrors, 0)

	recordMavenMetrics("GET", 200)
	recordMavenMetrics("GET", 404)
	recordMavenMetrics("PUT", 201)
	recordMavenMetrics("PUT", 500)

	if got := atomic.LoadUint64(&mavenHits); got != 1 {
		t.Fatalf("mavenHits = %d, want 1", got)
	}
	if got := atomic.LoadUint64(&mavenMisses); got != 1 {
		t.Fatalf("mavenMisses = %d, want 1", got)
	}
	if got := atomic.LoadUint64(&mavenPutSuccess); got != 1 {
		t.Fatalf("mavenPutSuccess = %d, want 1", got)
	}
	if got := atomic.LoadUint64(&mavenPutErrors); got != 1 {
		t.Fatalf("mavenPutErrors = %d, want 1", got)
	}
}

func TestResyncCacheMetricsCorrectsCounters(t *testing.T) {
	setupTest(t)

	atomic.StoreUint64(&totalFiles, 99)
	atomic.StoreUint64(&totalBytes, 99)

	if err := os.MkdirAll(filepath.Join(config.CacheDir, "team-a"), 0755); err != nil {
		t.Fatalf("failed to create cache dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(config.CacheDir, "team-a", "one"), []byte("abc"), 0644); err != nil {
		t.Fatalf("failed to write cache file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(config.CacheDir, "team-a", "two"), []byte("defg"), 0644); err != nil {
		t.Fatalf("failed to write cache file: %v", err)
	}

	resyncCacheMetrics()

	if got := atomic.LoadUint64(&totalFiles); got != 2 {
		t.Fatalf("totalFiles = %d, want 2", got)
	}
	if got := atomic.LoadUint64(&totalBytes); got != 7 {
		t.Fatalf("totalBytes = %d, want 7", got)
	}
}
