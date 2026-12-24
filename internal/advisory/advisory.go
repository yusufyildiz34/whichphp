// Package advisory holds the facts whichphp's verdicts rest on: the CVEs, the affected
// ranges, the first fixed releases and which distro releases still get security updates.
//
// Sources (checked December 24, 2026):
//   - PHP release announcements and NEWS for October 21, November 19 and December 17, 2026.
//   - NVD CPE ranges, analyzed October 28–29, 2026: CVE-2026-109618 from 7.3.0,
//     CVE-2026-109619 from 5.4.0.
//   - PHP's advisories for the November CVEs: GHSA-658j-r8rw-q6mx (CVE-2026-115560),
//     GHSA-fm2m-fjf5-v3cp (CVE-2026-126714) and GHSA-g3vh-838c-65v7 (CVE-2026-129481).
//   - endoflife.date and the distros' own lifecycle pages for support dates.
package advisory

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Advisory is what whichphp knows about one CVE.
type Advisory struct {
	ID string
	// Group is what the CVE is called in reports: "PHP2Shell", "PHP sessions".
	Group string
	// Severity is the CVSS v4.0 base score that PHP, the CVE Numbering Authority, gave.
	Severity string
	// Released is when the first releases with the fix were published.
	Released time.Time
	// RangeStart is the first affected version.
	RangeStart [3]int
	// Fixed is the first upstream release with the fix, per branch. A branch older than
	// all of them gets no upstream fix; a newer one has had the fix from its start.
	Fixed map[[2]int][3]int
	// FixedRC is the first release candidate with the fix, for a branch that was in
	// pre-release when it shipped. 0 means that every one of them predates the fix.
	FixedRC map[[2]int]int
	// InBackports is set when the backports of an earlier fix carried the bug into
	// branches below RangeStart. There a distro or packager that names the CVE is right.
	InBackports bool
}

var (
	october  = time.Date(2026, 10, 21, 13, 30, 0, 0, time.UTC)
	november = time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)

	novemberFixed = map[[2]int][3]int{
		{8, 2}: {8, 2, 36}, {8, 3}: {8, 3, 37}, {8, 4}: {8, 4, 28}, {8, 5}: {8, 5, 13}, {8, 6}: {8, 6, 0},
	}
	octoberFixed = map[[2]int][3]int{
		{8, 2}: {8, 2, 35}, {8, 3}: {8, 3, 36}, {8, 4}: {8, 4, 27}, {8, 5}: {8, 5, 12}, {8, 6}: {8, 6, 0},
	}
)

// UploadProgressCVE is the CVE whose fix turned session.upload_progress.enabled off by
// default: PHP with the fix has another compiled default than PHP without it.
const UploadProgressCVE = "CVE-2026-115560"

// Advisories are the CVEs whichphp gives verdicts for, oldest fix first.
var Advisories = []Advisory{
	{ID: "CVE-2026-109618", Group: "PHP2Shell", Severity: "9.2", Released: october, RangeStart: [3]int{7, 3, 0},
		Fixed: octoberFixed, FixedRC: map[[2]int]int{{8, 6}: 4}},
	{ID: "CVE-2026-109619", Group: "PHP2Shell", Severity: "9.2", Released: october, RangeStart: [3]int{5, 4, 0},
		Fixed: octoberFixed, FixedRC: map[[2]int]int{{8, 6}: 4}},
	{ID: UploadProgressCVE, Group: "PHP sessions", Severity: "9.2", Released: november, RangeStart: [3]int{5, 4, 0},
		Fixed: novemberFixed, FixedRC: map[[2]int]int{{8, 6}: 0}},
	{ID: "CVE-2026-126714", Group: "PHP sessions", Severity: "9.2", Released: november, RangeStart: [3]int{4, 1, 0},
		Fixed: novemberFixed, FixedRC: map[[2]int]int{{8, 6}: 0}},
	{ID: "CVE-2026-129481", Group: "PHP sessions", Severity: "9.2", Released: november, RangeStart: [3]int{8, 3, 0},
		Fixed: novemberFixed, FixedRC: map[[2]int]int{{8, 6}: 0}, InBackports: true},
}

// CVEs are the IDs of Advisories, in the same order.
var CVEs = func() []string {
	out := make([]string, len(Advisories))
	for i, a := range Advisories {
		out[i] = a.ID
	}
	return out
}()

// ByID returns the advisory for a CVE.
func ByID(cve string) (Advisory, bool) {
	for _, a := range Advisories {
		if a.ID == cve {
			return a, true
		}
	}
	return Advisory{}, false
}

// Affects reports whether some PHP of the branch is affected.
func (a Advisory) Affects(branch [2]int) bool {
	start := [2]int{a.RangeStart[0], a.RangeStart[1]}
	return !branchLess(branch, start)
}

// FixedReleases lists the first fixed release of each affected branch, newest first:
// "8.6.0, 8.5.13, 8.4.28 or 8.3.37".
func (a Advisory) FixedReleases() string {
	fixed := map[[2]int][3]int{}
	for b, v := range a.Fixed {
		if a.Affects(b) {
			fixed[b] = v
		}
	}
	return releaseList(fixed)
}

// Security is the newest release of each supported branch that fixes security bugs, and
// SecurityReleased is the day they came out. A build below its branch's lacks fixes, even
// when it is fixed for every CVE in Advisories.
var (
	Security = map[[2]int][3]int{
		{8, 2}: {8, 2, 37}, {8, 3}: {8, 3, 38}, {8, 4}: {8, 4, 29}, {8, 5}: {8, 5, 14}, {8, 6}: {8, 6, 1},
	}
	SecurityReleased = time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
)

// branchEOL is the last day PHP fixes security bugs in a branch.
var branchEOL = map[[2]int]time.Time{
	{8, 2}: date(2026, 12, 31), {8, 3}: date(2027, 12, 31), {8, 4}: date(2028, 12, 31),
	{8, 5}: date(2029, 12, 31), {8, 6}: date(2030, 12, 31),
}

// BranchEnded reports whether PHP no longer fixes security bugs in a branch, and since
// when, for the branches that Security covers.
func BranchEnded(branch [2]int, now time.Time) (since time.Time, ended bool) {
	end, ok := branchEOL[branch]
	return end, ok && !now.Before(end.AddDate(0, 0, 1))
}

func releaseList(fixed map[[2]int][3]int) string {
	branches := make([][2]int, 0, len(fixed))
	for b := range fixed {
		branches = append(branches, b)
	}
	sort.Slice(branches, func(i, j int) bool { return branchLess(branches[j], branches[i]) })
	out := make([]string, len(branches))
	for i, b := range branches {
		v := fixed[b]
		out[i] = fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
	}
	if len(out) < 2 {
		return strings.Join(out, "")
	}
	return strings.Join(out[:len(out)-1], ", ") + " or " + out[len(out)-1]
}

func branchLess(a, b [2]int) bool { return a[0] < b[0] || a[0] == b[0] && a[1] < b[1] }

func date(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// DistroFeeds are distros whose security data Grype's database carries.
var DistroFeeds = map[string]bool{
	"debian": true, "ubuntu": true, "alpine": true, "rhel": true, "centos": true,
	"almalinux": true, "rocky": true, "amzn": true, "ol": true, "wolfi": true,
	"chainguard": true, "sles": true, "opensuse-leap": true, "photon": true,
	"mariner": true, "azurelinux": true,
}

// supportEnds is the last day each distro release gets security updates without a paid
// extension. A release that isn't listed is end-of-life when it is older than the newest
// one listed, and unknown when it is newer.
var supportEnds = map[string]map[string]time.Time{
	"debian":    {"12": date(2028, 6, 30), "13": date(2030, 6, 30)}, // with LTS
	"centos":    {"9": date(2027, 5, 31), "10": date(2030, 5, 31)},  // Stream
	"ubuntu":    {"22.04": date(2027, 6, 1), "24.04": date(2029, 5, 31), "26.04": date(2031, 5, 29), "26.10": date(2027, 7, 15)},
	"alpine":    {"3.21": date(2026, 11, 1), "3.22": date(2027, 5, 1), "3.23": date(2027, 11, 1), "3.24": date(2028, 6, 1), "3.25": date(2028, 11, 1)},
	"rhel":      {"8": date(2029, 5, 31), "9": date(2032, 5, 31), "10": date(2035, 5, 31)},
	"almalinux": {"8": date(2029, 5, 31), "9": date(2032, 5, 31), "10": date(2035, 5, 31)},
	"rocky":     {"8": date(2029, 5, 31), "9": date(2032, 5, 31), "10": date(2035, 5, 31)},
	"ol":        {"8": date(2029, 7, 31), "9": date(2032, 6, 30), "10": date(2035, 6, 30)},
	"amzn":      {"2023": date(2029, 6, 30)},
}

var rolling = map[string]bool{"wolfi": true, "chainguard": true, "arch": true, "opensuse-tumbleweed": true}

// DistroSupport is whether a distro release still gets security updates.
type DistroSupport int

const (
	SupportUnknown DistroSupport = iota
	Supported
	EndOfLife
)

// Support reports whether the given distro release receives security updates at now.
func Support(id, versionID string, now time.Time) DistroSupport {
	if rolling[id] {
		return Supported
	}
	releases, ok := supportEnds[id]
	if !ok || versionID == "" {
		return SupportUnknown
	}
	release := NormalizeRelease(id, versionID)
	if end, ok := releases[release]; ok {
		if now.Before(end.AddDate(0, 0, 1)) {
			return Supported
		}
		return EndOfLife
	}
	for known := range releases {
		if releaseLess(release, known) {
			return EndOfLife
		}
	}
	return SupportUnknown
}

// releaseLess orders dotted release numbers. One that isn't a number is never less, so
// it ends up unknown.
func releaseLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, errA := strconv.Atoi(as[i])
		y, errB := strconv.Atoi(bs[i])
		if errA != nil || errB != nil {
			return false
		}
		if x != y {
			return x < y
		}
	}
	return len(as) < len(bs)
}

// NormalizeRelease reduces a distro version to the granularity its support policy uses:
// "3.22.1" → "3.22" for Alpine, "12.8" → "12" for Debian and the RHEL family.
func NormalizeRelease(id, versionID string) string {
	switch id {
	case "alpine":
		return firstN(versionID, 2)
	case "debian", "rhel", "almalinux", "rocky", "ol", "centos", "cloudlinux":
		return firstN(versionID, 1)
	}
	return versionID
}

func firstN(v string, n int) string {
	parts := 0
	for i, r := range v {
		if r == '.' {
			parts++
			if parts == n {
				return v[:i]
			}
		}
	}
	return v
}
