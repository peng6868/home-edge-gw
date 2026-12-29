package main

import "testing"

func names(rs []probeResult) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSortProbeFastestFirstFailedLast(t *testing.T) {
	in := []probeResult{
		{Name: "a", Status: "failed"},
		{Name: "b", Mbps: 5, Status: "ok"},
		{Name: "c", Status: "untested"},
		{Name: "d", Mbps: 50, Status: "ok"},
	}
	got := names(sortProbe(in, "a"))
	want := []string{"d", "b", "c", "a"}
	if !eq(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSortProbeStickyWithin20Pct(t *testing.T) {
	in := []probeResult{
		{Name: "cur", Mbps: 45, Status: "ok"},
		{Name: "fast", Mbps: 50, Status: "ok"},
	}
	got := names(sortProbe(in, "cur"))
	if !eq(got, []string{"cur", "fast"}) {
		t.Fatalf("sticky failed: %v", got)
	}
}

func TestSortProbeStickyYieldsWhenMuchSlower(t *testing.T) {
	in := []probeResult{
		{Name: "cur", Mbps: 10, Status: "ok"},
		{Name: "fast", Mbps: 50, Status: "ok"},
	}
	got := names(sortProbe(in, "cur"))
	if !eq(got, []string{"fast", "cur"}) {
		t.Fatalf("should switch: %v", got)
	}
}

func TestSortProbeFailedCurrentFirstNotSticky(t *testing.T) {
	in := []probeResult{
		{Name: "cur", Status: "failed"},
		{Name: "ok1", Mbps: 3, Status: "ok"},
	}
	got := names(sortProbe(in, "cur"))
	if !eq(got, []string{"ok1", "cur"}) {
		t.Fatalf("failed must not stay first: %v", got)
	}
}
