package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExplicitEmptyHiddenImmediately(t *testing.T) {
	st := &ccState{Visible: true}
	if r := updateVisibility(st, 0, 0, 0, 100); r != "explicit_empty" || st.Visible {
		t.Fatalf("reason=%s visible=%v", r, st.Visible)
	}
}

func TestStaleHiddenAfterTwoRoundsAndRestored(t *testing.T) {
	st := &ccState{Visible: true}
	if r := updateVisibility(st, 0, 0, 1, 100); r != "first_empty_round_grace" || !st.Visible {
		t.Fatalf("round1 reason=%s visible=%v", r, st.Visible)
	}
	if r := updateVisibility(st, 0, 0, 1, 200); r != "two_empty_rounds" || st.Visible {
		t.Fatalf("round2 reason=%s visible=%v", r, st.Visible)
	}
	if r := updateVisibility(st, 2, 0, 1, 300); r != "healthy" || !st.Visible || st.EmptyRounds != 0 || st.LastSuccess != 300 {
		t.Fatalf("restore reason=%s visible=%v empty=%d last=%d", r, st.Visible, st.EmptyRounds, st.LastSuccess)
	}
}

func TestProvisionalNewCandidatesStayVisibleNoSuccess(t *testing.T) {
	st := &ccState{Visible: false, EmptyRounds: 3}
	if r := updateVisibility(st, 0, 2, 0, 100); r != "provisional_new_candidates" || !st.Visible || st.LastSuccess != 0 {
		t.Fatalf("reason=%s visible=%v last=%d", r, st.Visible, st.LastSuccess)
	}
}

func TestPublishFeedHidesAndNeverEmpties(t *testing.T) {
	tmp := t.TempDir()
	oldDir, oldFeed, oldDomain, oldUUID, oldCountry := dir, feedDir, domain, uuid, country
	defer func() { dir, feedDir, domain, uuid, country = oldDir, oldFeed, oldDomain, oldUUID, oldCountry }()
	dir, feedDir = tmp, tmp
	domain, uuid = "example.test", "00000000-0000-4000-8000-000000000000"
	country = []string{"JP", "KR", "AR"}

	fs := feedState{}
	fs.get("JP").Visible = true
	fs.get("KR").Visible = true
	fs.get("AR").Visible = false
	publishFeed(fs)
	b, err := os.ReadFile(filepath.Join(tmp, "list.txt"))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := base64.StdEncoding.DecodeString(string(b))
	if !strings.Contains(string(plain), "#KR-Home") || strings.Contains(string(plain), "#AR-Home") {
		t.Fatalf("feed content wrong: %s", plain)
	}

	// All hidden -> previous feed kept untouched.
	for _, cc := range country {
		fs.get(cc).Visible = false
	}
	publishFeed(fs)
	b2, _ := os.ReadFile(filepath.Join(tmp, "list.txt"))
	if string(b2) != string(b) {
		t.Fatal("feed was emptied/changed on all-hidden round")
	}
}

func TestFeedStateRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	oldDir := dir
	defer func() { dir = oldDir }()
	dir = tmp
	fs := feedState{}
	updateVisibility(fs.get("UA"), 0, 0, 1, 123)
	saveFeedState(fs)
	got := loadFeedState()
	if got.get("UA").EmptyRounds != 1 || !got.get("UA").Visible {
		t.Fatalf("roundtrip lost state: %+v", got.get("UA"))
	}
}

func TestQualityScoreOrdering(t *testing.T) {
	fast := qualityScore(200, 400, 50_000_000)
	slow := qualityScore(900, 3000, 2_000_000)
	unmeasured := qualityScore(0, 0, 0)
	if !(fast < slow) {
		t.Fatalf("fast %v should beat slow %v", fast, slow)
	}
	if !(fast < unmeasured) {
		t.Fatalf("measured fast %v should beat unmeasured %v", fast, unmeasured)
	}
	if qualityScore(200, 0, 0) >= qualityScore(900, 0, 0) {
		t.Fatal("lower delay should score better")
	}
}
