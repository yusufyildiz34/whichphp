package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/yusufyildiz34/whichphp/internal/advisory"
)

// known is php.net's list as whichphp knows it, with changes on top.
func known(changes map[string]release) map[string]release {
	out := map[string]release{"8.1.34": {Date: "18 Dec 2025", Tags: []string{"security"}}}
	for _, v := range advisory.Security {
		out[fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])] = release{Date: "17 Dec 2026", Tags: []string{"security"}}
	}
	for v, r := range changes {
		out[v] = r
	}
	return out
}

func TestIssue(t *testing.T) {
	last := advisory.Security[[2]int{8, 4}]
	next := fmt.Sprintf("8.4.%d", last[2]+1)
	after := fmt.Sprintf("8.4.%d", last[2]+2)
	security := release{Date: "14 Jan 2027", Tags: []string{"security"}}
	for name, c := range map[string]struct {
		changes map[string]release
		title   string
	}{
		"nothing new":                       {nil, ""},
		"a bug-fix release":                 {map[string]release{next: {Tags: []string{""}}}, ""},
		"a security release":                {map[string]release{next: security}, "New PHP releases: " + next},
		"a bug-fix release after it":        {map[string]release{next: security, after: {}}, "New PHP releases: " + next},
		"an old branch":                     {map[string]release{"8.1.35": security}, ""},
		"a new branch, not called security": {map[string]release{"8.99.0": {}}, "New PHP releases: 8.99.0"},
		"a new major version":               {map[string]release{"9.0.0": {}, next: security}, "New PHP releases: 9.0.0, " + next},
	} {
		title, body, _ := strings.Cut(issue(known(c.changes)), "\n")
		if title != c.title || (body == "") != (c.title == "") {
			t.Errorf("%s: %q, want %q", name, title, c.title)
		}
	}
}

// The text goes into a public issue, so nothing but versions and dates comes from the list.
func TestIssueQuotesNothingElse(t *testing.T) {
	list, err := parse([]byte(`{"8.99.0":{"date":"[x](https://evil.example) @someone","tags":["security","<b>"]},"8.99.1 @someone":{},"8.99.2\\n":{}}`))
	if err != nil || len(list) != 1 {
		t.Fatalf("got %v, %v", list, err)
	}
	if s := issue(list); strings.Contains(s, "evil") || strings.Contains(s, "@") || strings.Contains(s, "<b>") || !strings.Contains(s, "date unknown") {
		t.Error(s)
	}
	for _, bad := range []string{`[]`, `<html>`, `{"8.99.0":[]}`, `null`, `{}`, `{"error":"rate limited"}`} {
		if _, err := parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

type php map[string]string // php.net's answer per major version

func (p php) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, p[r.URL.Query().Get("version")]
	if body == "" {
		body = `{"error":"Unknown version"}`
	} else if body == "down" {
		status = http.StatusBadGateway
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// Silence must mean that whichphp is up to date, never that php.net's answer was no good.
func TestRun(t *testing.T) {
	list := func(m map[string]release) string {
		b, _ := json.Marshal(m)
		return string(b)
	}
	cut := known(nil)
	last := advisory.Security[[2]int{8, 6}]
	delete(cut, fmt.Sprintf("8.6.%d", last[2]))
	nine := `{"9.0.0":{"date":"18 Nov 2027","tags":[]}}`
	for name, c := range map[string]struct {
		net    php
		title  string
		failed bool
	}{
		"up to date":        {php{"8": list(known(nil))}, "", false},
		"PHP 9":             {php{"8": list(known(nil)), "9": nine}, "New PHP releases: 9.0.0", false},
		"down":              {php{"8": "down"}, "", true},
		"PHP 8 not listed":  {php{}, "", true},
		"a list cut short":  {php{"8": list(cut)}, "", true},
		"an error for next": {php{"8": list(known(nil)), "9": `{"error":"rate limited"}`}, "", true},
	} {
		got, err := run(http.Client{Transport: c.net})
		if title, _, _ := strings.Cut(got, "\n"); title != c.title || (err != nil) != c.failed {
			t.Errorf("%s: %q, %v", name, title, err)
		}
	}
	// Once whichphp knows PHP 9, it must keep watching 8.
	before := maps.Clone(advisory.Security)
	defer func() { advisory.Security = before }()
	advisory.Security = maps.Clone(before)
	eight := known(map[string]release{"8.4.99": {Date: "1 Dec 2027", Tags: []string{"security"}}})
	advisory.Security[[2]int{9, 0}] = [3]int{9, 0, 0}
	got, err := run(http.Client{Transport: php{"8": list(eight), "9": nine}})
	if err != nil || !strings.HasPrefix(got, "New PHP releases: 8.4.99\n") || !strings.Contains(got, "PHP 8.4.99 (1 Dec 2027)") {
		t.Errorf("with PHP 9 known: %v\n%s", err, got)
	}
}

func TestLongTitle(t *testing.T) {
	many := map[string]release{}
	for i := range 40 {
		many[fmt.Sprintf("8.99.%d", i)] = release{}
	}
	title, body, _ := strings.Cut(issue(many), "\n")
	if len(title) > 256 || !strings.HasSuffix(title, " and 30 more") || !strings.Contains(body, "- PHP 8.99.0 ") {
		t.Errorf("%d: %s", len(title), title)
	}
}
