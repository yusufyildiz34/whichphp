// Command php-releases compares php.net's release list with what whichphp knows. When PHP
// has shipped a security release or a branch that internal/advisory lacks, it prints an
// issue, the title on the first line and the text after it:
//
//	go run ./scripts/php-releases
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/yusufyildiz34/whichphp/internal/advisory"
	"github.com/yusufyildiz34/whichphp/internal/phpver"
)

const releasesURL = "https://www.php.net/releases/index.php?json&max=100&version="

// release is an entry of php.net's list, which is keyed by version.
type release struct {
	Date string   `json:"date"`
	Tags []string `json:"tags"`
}

func main() {
	issue, err := run(http.Client{Timeout: 30 * time.Second})
	if err != nil {
		fmt.Fprintln(os.Stderr, "php-releases:", err)
		os.Exit(1)
	}
	fmt.Print(issue)
}

func run(client http.Client) (string, error) {
	var majors []int
	for branch := range advisory.Security {
		if !slices.Contains(majors, branch[0]) {
			majors = append(majors, branch[0])
		}
	}
	majors = append(majors, slices.Max(majors)+1)
	all := map[string]release{}
	for _, major := range majors {
		list, err := fetch(client, fmt.Sprint(releasesURL, major))
		if err != nil {
			return "", err
		}
		for v, r := range list {
			all[v] = r
		}
	}
	// A list without the releases whichphp knows is cut short, and may lack newer ones too.
	for _, v := range advisory.Security {
		if s := phpver.FormatTriple(v); all[s].Date == "" {
			return "", fmt.Errorf("php.net's list lacks PHP %s", s)
		}
	}
	return issue(all), nil
}

func fetch(client http.Client, url string) (map[string]release, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return parse(b)
}

// parse reads php.net's list. A major version that doesn't exist yet is
// {"error":"Unknown version"}, an empty list; any other error is one.
func parse(b []byte) (map[string]release, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("php.net's release list: %w", err)
	}
	if e, ok := raw["error"]; ok && string(e) != `"Unknown version"` || len(raw) == 0 {
		return nil, fmt.Errorf("php.net's release list: %.200s", b)
	}
	out := map[string]release{}
	for v, r := range raw {
		if !versionRE.MatchString(v) {
			continue
		}
		var rel release
		if err := json.Unmarshal(r, &rel); err != nil {
			return nil, fmt.Errorf("php.net's entry for %s: %w", v, err)
		}
		out[v] = rel
	}
	return out, nil
}

var (
	versionRE = regexp.MustCompile(`^\d{1,2}\.\d{1,2}\.\d{1,3}$`)
	dateRE    = regexp.MustCompile(`^\d{1,2} [A-Z][a-z]{2} \d{4}$`)
)

// issue describes the releases whichphp doesn't know, or is "" when there are none: the
// security releases above each branch's in advisory.Security, and every release of a
// branch newer than all of them. Older branches that aren't listed are end-of-life.
func issue(all map[string]release) string {
	newest := [2]int{}
	for b := range advisory.Security {
		if b[0] > newest[0] || b[0] == newest[0] && b[1] > newest[1] {
			newest = b
		}
	}
	var missing []phpver.Version
	for s, r := range all {
		v, ok := phpver.Parse(s)
		if !ok {
			continue
		}
		b := v.Branch()
		known, listed := advisory.Security[b]
		switch {
		case listed && slices.Contains(r.Tags, "security") && phpver.Less(known, v.Triple()),
			!listed && (b[0] > newest[0] || b[0] == newest[0] && b[1] > newest[1]):
			missing = append(missing, v)
		}
	}
	if len(missing) == 0 {
		return ""
	}
	sort.Slice(missing, func(i, j int) bool { return phpver.Less(missing[j].Triple(), missing[i].Triple()) })
	names := make([]string, len(missing))
	var list strings.Builder
	for i, v := range missing {
		names[i] = v.Raw
		date := all[v.Raw].Date
		if !dateRE.MatchString(date) {
			date = "date unknown"
		}
		b := v.Branch()
		fmt.Fprintf(&list, "- PHP %s (%s): [changelog](https://www.php.net/ChangeLog-%d.php#%s), [NEWS](https://github.com/php/php-src/blob/php-%s/NEWS)", v.Raw, date, b[0], v.Raw, v.Raw)
		if known, ok := advisory.Security[b]; ok {
			fmt.Fprintf(&list, ". whichphp knows %s\n", phpver.FormatTriple(known))
		} else {
			list.WriteString(". whichphp doesn't know the branch\n")
		}
	}
	// GitHub takes titles of up to 256 characters.
	title := strings.Join(names[:min(len(names), 10)], ", ")
	if more := len(names) - 10; more > 0 {
		title += fmt.Sprintf(" and %d more", more)
	}
	return "New PHP releases: " + title + "\n" + `php.net lists releases that whichphp doesn't know. Until it does, the site, the README and every installed copy can say OK about PHP that lacks these fixes.

` + list.String() + `
What to do, today if a fix is critical:

- [ ] Read NEWS and PHP's advisories. Per CVE: affected versions, first fixed release of each branch, affected SAPIs, severity, changed defaults.
- [ ] Update ` + "`Security`, `SecurityReleased` and, for a new branch, `branchEOL`" + ` in internal/advisory/advisory.go. Add an ` + "`Advisory`" + ` for each CVE that should get a verdict.
- [ ] Check the README, site/index.html and docs/ask-your-host.md for statements that are no longer true.
- [ ] Look for packagers' and distros' fixed builds (internal/advisory/packagers.csv).
- [ ] Release, then run the index. For the rebuild-lag numbers, run it every six hours for three days.
`
}
