package grypejson

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseMatchesUsesRelatedIDs(t *testing.T) {
	b := []byte(`{"matches":[
	 {"vulnerability":{"id":"GHSA-xxxx","namespace":"github:language:php","fix":{"versions":["8.4.27"],"state":"fixed"}},
	  "relatedVulnerabilities":[{"id":"CVE-2026-109618"}],
	  "matchDetails":[{"type":"cpe-match"}],
	  "artifact":{"name":"php-cli","version":"8.4.26"}},
	 {"vulnerability":{"id":"CVE-2099-0001"},"artifact":{"name":"openssl","version":"3.0.0"}}]}`)
	hits, err := ParseMatches(b, []string{"CVE-2026-109618", "CVE-2026-109619"})
	if err != nil {
		t.Fatal(err)
	}
	h := hits[Key{"php-cli", "8.4.26"}]
	if len(h) != 1 || h[0].CVE != "CVE-2026-109618" || h[0].FixVersions[0] != "8.4.27" || h[0].MatchedBy != "cpe-match" {
		t.Fatalf("got %+v", hits)
	}
	if _, ok := hits[Key{"openssl", "3.0.0"}]; ok {
		t.Fatal("unrelated CVE must be ignored")
	}
}

func TestParseMatchesNeedsMatches(t *testing.T) {
	tracked := []string{"CVE-2026-109618"}
	for _, bad := range []string{`{"unrelated":true}`, `null`, `{"matches":null}`, `{"matches":{}}`} {
		if _, err := ParseMatches([]byte(bad), tracked); err == nil {
			t.Errorf("%s: accepted as a completed scan", bad)
		}
	}
	hits, err := ParseMatches([]byte(`{"matches":[]}`), tracked)
	if err != nil || len(hits) != 0 {
		t.Fatalf("a scan with no matches must parse: %v", err)
	}
}

func TestParseSearchLoose(t *testing.T) {
	b := []byte(`[{"vulnerability":{"id":"CVE-2026-109618"},"packages":[
	  {"os":{"name":"ubuntu","version":"24.04"},"package":{"name":"php8.3","ecosystem":"deb"},"namespace":"ubuntu:distro:ubuntu:24.04",
	   "detail":{"ranges":[{"version":{"constraint":"< 8.3.6-0ubuntu0.24.04.13"},"fix":{"version":"8.3.6-0ubuntu0.24.04.13","state":"fixed"}}]}},
	  {"os":{"name":"debian","version":"12"},"package":{"name":"php8.2"},"detail":{}}]}]`)
	got, err := ParseSearch(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].OS != "ubuntu" || got[0].FixVersion != "8.3.6-0ubuntu0.24.04.13" || got[1].Package != "php8.2" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseStatus(t *testing.T) {
	s, err := ParseStatus([]byte(`{"schemaVersion":"v6.1.10","built":"2026-10-30T06:23:28Z","path":"/x"}`))
	if err != nil || s.Built.IsZero() {
		t.Fatalf("got %+v, %v", s, err)
	}
}

// Grype moves what a user's ignore rules filter out to ignoredMatches. The package is
// still affected, so those count.
func TestIgnoredMatchesCount(t *testing.T) {
	const cve = "CVE-2026-109618"
	b := []byte(`{"matches":[],"ignoredMatches":[{"vulnerability":{"id":"` + cve + `","fix":{"versions":["8.2.35-1~deb12u1"],"state":"fixed"}},
		"artifact":{"name":"php8.2-fpm","version":"8.2.30-1~deb12u1"},"appliedIgnoreRules":[{"fix-state":"fixed"}]}]}`)
	hits, err := ParseMatches(b, []string{cve})
	if err != nil {
		t.Fatal(err)
	}
	if h := hits[Key{"php8.2-fpm", "8.2.30-1~deb12u1"}]; len(h) != 1 || h[0].CVE != cve {
		t.Fatalf("got %+v", hits)
	}
}

func TestLoadBuilt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grype.json")
	for content, want := range map[string]string{
		`{"matches":[],"descriptor":{"db":{"status":{"built":"2026-09-01T06:00:00Z"}}}}`: "2026-09-01T06:00:00Z",
		`{"matches":[]}`: "0001-01-01T00:00:00Z",
		`not JSON`:       "0001-01-01T00:00:00Z",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := LoadBuilt(path).Format(time.RFC3339); got != want {
			t.Errorf("%s: got %s, want %s", content, got, want)
		}
	}
}

func TestFeedOf(t *testing.T) {
	st := FeedOf([]FeedEntry{{Package: "PHP", FixVersion: "7.4.33-8"}, {Package: "php", FixVersion: "8.2.35-1"}, {Package: "php"}, {}})
	if got := st["php"]; len(st) != 1 || len(got) != 2 {
		t.Fatalf("got %v", st)
	}
}
