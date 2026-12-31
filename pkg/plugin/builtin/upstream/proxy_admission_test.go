package upstream

import (
	"net/url"
	"sync"
	"testing"
)

func TestHostAdmissionIsolatesUpstreams(t *testing.T) {
	admission := newHostAdmission(1, 4)
	releaseA, ok := admission.TryAcquire("API.example:443")
	if !ok {
		t.Fatal("first host A request should be admitted")
	}
	if _, ok := admission.TryAcquire("api.example:443"); ok {
		t.Fatal("second request to host A should be rejected at capacity")
	}
	releaseB, ok := admission.TryAcquire("worker.example:443")
	if !ok {
		t.Fatal("host B should remain available while host A is saturated")
	}
	releaseA()
	releaseB()
	if got := admission.Snapshot()["active"]; got != 0 {
		t.Fatalf("expected no active leases, got %d", got)
	}
}

func TestHostAdmissionBoundsTrackedHosts(t *testing.T) {
	admission := newHostAdmission(2, 1)
	release, ok := admission.TryAcquire("one.example:443")
	if !ok {
		t.Fatal("first host should be admitted")
	}
	if _, ok := admission.TryAcquire("two.example:443"); ok {
		t.Fatal("new host must be rejected after host-key bound is reached")
	}
	release()
	if got := admission.Snapshot()["tracked_hosts"]; got != 0 {
		t.Fatalf("released host should be removed, got %d tracked hosts", got)
	}
	releaseSecond, ok := admission.TryAcquire("two.example:443")
	if !ok {
		t.Fatal("host should be admitted after a prior host is fully released")
	}
	releaseSecond()
}

func TestHostAdmissionReleaseIsIdempotent(t *testing.T) {
	admission := newHostAdmission(1, 2)
	release, ok := admission.TryAcquire("one.example:443")
	if !ok {
		t.Fatal("request should be admitted")
	}
	release()
	release()
	if got := admission.Snapshot()["active"]; got != 0 {
		t.Fatalf("release must decrement exactly once, got active=%d", got)
	}
}

func TestHostAdmissionConcurrentLimit(t *testing.T) {
	const limit = 8
	admission := newHostAdmission(limit, 2)
	var wg sync.WaitGroup
	var mu sync.Mutex
	releases := make([]func(), 0, limit)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if release, ok := admission.TryAcquire("shared.example:443"); ok {
				mu.Lock()
				releases = append(releases, release)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(releases) != limit {
		t.Fatalf("expected exactly %d admitted requests, got %d", limit, len(releases))
	}
	for _, release := range releases {
		release()
	}
	if got := admission.Snapshot()["active"]; got != 0 {
		t.Fatalf("expected all leases released, got %d", got)
	}
}

func TestHostAdmissionLimitCanIncreaseAndDecrease(t *testing.T) {
	admission := newHostAdmission(1, 2)
	release, ok := admission.TryAcquire("one.example:443")
	if !ok {
		t.Fatal("first request should be admitted")
	}
	admission.SetLimit(2)
	releaseSecond, ok := admission.TryAcquire("one.example:443")
	if !ok {
		t.Fatal("increased limit should admit another request")
	}
	admission.SetLimit(1)
	if _, ok := admission.TryAcquire("one.example:443"); ok {
		t.Fatal("decreased limit should reject new work while above limit")
	}
	release()
	releaseSecond()
}

func TestUpstreamAuthorityKeyNormalizesDefaultPorts(t *testing.T) {
	for _, raw := range []string{"http://EXAMPLE.com/path", "http://example.com:80/other"} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := upstreamAuthorityKey(parsed); got != "example.com:80" {
			t.Errorf("authority key for %q = %q, want example.com:80", raw, got)
		}
	}
	httpsURL, err := url.Parse("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := upstreamAuthorityKey(httpsURL); got != "example.com:443" {
		t.Fatalf("HTTPS authority key = %q, want example.com:443", got)
	}
}

func TestHostAdmissionSnapshotDistinguishesRejectionReasons(t *testing.T) {
	admission := newHostAdmission(1, 1)
	release, ok := admission.TryAcquire("one.example:443")
	if !ok {
		t.Fatal("first request should be admitted")
	}
	if _, ok := admission.TryAcquire("one.example:443"); ok {
		t.Fatal("same-host request should be rejected at capacity")
	}
	if _, ok := admission.TryAcquire("two.example:443"); ok {
		t.Fatal("new host should be rejected at registry capacity")
	}
	if _, ok := admission.TryAcquire(""); ok {
		t.Fatal("empty authority should be rejected")
	}

	snapshot := admission.Snapshot()
	for key, want := range map[string]int{
		"rejected": 3,
		"rejected_capacity": 1,
		"rejected_registry_capacity": 1,
		"rejected_invalid_authority": 1,
	} {
		if got := snapshot[key]; got != want {
			t.Errorf("%s = %d, want %d", key, got, want)
		}
	}
	release()
}

func TestUpstreamProxyDiagnosticsExposeAggregateAdmissionState(t *testing.T) {
	proxy := NewUpstreamProxyPlugin(nil)
	proxy.hostAdmission.SetLimit(1)
	release, ok := proxy.hostAdmission.TryAcquire("api.example:443")
	if !ok {
		t.Fatal("first request should be admitted")
	}
	defer release()
	if _, ok := proxy.hostAdmission.TryAcquire("api.example:443"); ok {
		t.Fatal("second request should be rejected")
	}

	diagnostics := proxy.Diagnostics()
	if got := diagnostics["status"]; got != "saturated" {
		t.Fatalf("diagnostics status = %v, want saturated", got)
	}
	warnings, ok := diagnostics["warning_codes"].([]string)
	if !ok || len(warnings) == 0 || warnings[0] != "upstream_bulkhead_saturated" {
		t.Fatalf("unexpected warning codes: %#v", diagnostics["warning_codes"])
	}
	admissionSnapshot, ok := diagnostics["upstream_admission"].(map[string]int)
	if !ok || admissionSnapshot["rejected_capacity"] != 1 {
		t.Fatalf("unexpected admission diagnostics: %#v", diagnostics["upstream_admission"])
	}
}
