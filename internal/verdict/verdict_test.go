package verdict

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yusufyildiz34/whichphp/internal/advisory"
	"github.com/yusufyildiz34/whichphp/internal/grypejson"
	"github.com/yusufyildiz34/whichphp/internal/syftjson"
)

const (
	cve18 = "CVE-2026-109618"
	cve19 = "CVE-2026-109619"
)

var now = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

func TestByVersion(t *testing.T) {
	cases := []struct {
		version string
		cve     string
		want    Verdict
	}{
		{"8.4.26", cve18, Vulnerable}, // official-prefix
		{"8.4.27", cve18, Fixed},      // official-fixed
		{"8.5.11", cve19, Vulnerable},
		{"8.5.12", cve19, Fixed},
		{"8.3.35", cve18, Vulnerable},
		{"8.3.36", cve18, Fixed},
		{"8.2.34", cve18, Vulnerable},
		{"8.2.35", cve18, Fixed},
		{"8.1.34", cve18, VulnerableEOL}, // eol-branch
		{"7.4.33", cve19, VulnerableEOL},
		{"5.6.40", cve18, NotAffected},     // 109618 starts at 7.3.0
		{"5.6.40", cve19, VulnerableEOL},   // 109619 starts at 5.4.0
		{"8.2.29-2", cve18, Vulnerable},    // packaging-suffix
		{"The PHP Group", cve18, Unknown},  // php-group-string
		{"8.4.26-dev", cve18, Vulnerable},  // prerelease below the fix
		{"8.4.27RC1", cve18, Unknown},      // prerelease at the fix: unproven
		{"8.4.27-1.devuan1", cve18, Fixed}, // distro-dev-suffix
		{"8.6.0RC3", cve18, Vulnerable},
		{"8.6.0RC4", cve18, Fixed},
		{"8.6.0", cve18, Fixed},
		{"8.6.0-dev", cve18, Unknown},
		{"8.7.0", cve18, Fixed},
	}
	for _, c := range cases {
		got, why := ByVersion(c.version, c.cve)
		if got != c.want {
			t.Errorf("ByVersion(%q, %s) = %s (%s), want %s", c.version, c.cve, got, why, c.want)
		}
	}
}

// listing is security data that lists every CVE for these source packages, fixed in the
// first build of every branch that the tests use.
func listing(packages ...string) map[string]grypejson.FeedStatus {
	out := map[string]grypejson.FeedStatus{}
	for _, cve := range advisory.CVEs {
		out[cve] = grypejson.FeedStatus{}
		for _, p := range packages {
			out[cve][p] = []string{"8.1.2-1ubuntu2.28", "8.2.30-1", "8.3.6-0ubuntu0.24.04.13", "8.4.20-1"}
			if !strings.Contains(p, ".") { // Alpine's names have no dot
				out[cve][p] = []string{"8.2.16-r0", "8.3.24-r1", "8.4.20-r0", "8.5.0-r0"}
			}
		}
	}
	return out
}

type art struct {
	name, version, typ, purl, cpe, path string
}

func doc(t *testing.T, distro, distroVer, created string, files map[string]string, arts ...art) *syftjson.Document {
	t.Helper()
	type cpe struct {
		CPE string `json:"cpe"`
	}
	type loc struct {
		Path string `json:"path"`
	}
	type a struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Type      string `json:"type"`
		PURL      string `json:"purl"`
		CPEs      []cpe  `json:"cpes"`
		Locations []loc  `json:"locations"`
	}
	type f struct {
		Location loc    `json:"location"`
		Contents string `json:"contents"`
	}
	cfg, _ := json.Marshal(map[string]any{"created": created, "config": map[string]any{"Cmd": []string{"apache2-foreground"}}})
	md, _ := json.Marshal(map[string]any{"userInput": "example:test", "architecture": "amd64", "config": cfg})
	raw := map[string]any{
		"descriptor": map[string]string{"name": "syft", "version": "1.55.0"},
		"distro":     map[string]string{"id": distro, "versionID": distroVer},
		"source":     map[string]any{"type": "image", "metadata": json.RawMessage(md)},
	}
	as := []a{} // Syft writes an empty array, not null, when it finds nothing
	for _, x := range arts {
		item := a{Name: x.name, Version: x.version, Type: x.typ, PURL: x.purl, Locations: []loc{{x.path}}}
		if x.cpe != "" {
			item.CPEs = []cpe{{x.cpe}}
		}
		as = append(as, item)
	}
	raw["artifacts"] = as
	var fs []f
	for p, c := range files {
		fs = append(fs, f{Location: loc{p}, Contents: base64.StdEncoding.EncodeToString([]byte(c))})
	}
	raw["files"] = fs
	b, _ := json.Marshal(raw)
	d, err := syftjson.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func official(version string) art {
	return art{"php-cli", version, "binary", "pkg:generic/php-cli@" + version, "cpe:2.3:a:php:php:" + version + ":*:*:*:*:*:*:*", "/usr/local/bin/php"}
}

func TestOfficialPrefixImage(t *testing.T) {
	d := doc(t, "debian", "13.7", "2026-10-01T00:00:00Z", nil, official("8.4.26"))
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if r.Verdicts[cve18] != Vulnerable || r.Action != ActionNeeded || r.Action.ExitCode() != 1 {
		t.Fatalf("got %v / %s", r.Verdicts, r.Action)
	}
	if r.Settings["session.upload_progress.enabled"].Effective != "unknown" {
		t.Fatalf("without file contents the setting must be unknown, got %+v", r.Settings)
	}
	if r.Image.BuiltBeforeFix == nil || !*r.Image.BuiltBeforeFix {
		t.Fatal("image created Oct 1 should be built before the fix")
	}
}

func TestOfficialFixedWithMitigationFile(t *testing.T) {
	files := map[string]string{"/usr/local/etc/php/conf.d/mitigate.ini": "session.upload_progress.enabled = 0\n"}
	d := doc(t, "debian", "13.7", "2026-11-22T00:00:00Z", files, official("8.4.28"))
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if r.Verdicts[cve18] != Fixed || r.Action != ActionOK || r.Settings["session.upload_progress.enabled"].Effective != "off" {
		t.Fatalf("got %v / %s / %+v", r.Verdicts, r.Action, r.Settings)
	}
}

func ubuntuBackport() art {
	return art{"php8.3-cli", "8.3.6-0ubuntu0.24.04.13", "deb", "pkg:deb/ubuntu/php8.3-cli@8.3.6-0ubuntu0.24.04.13?distro=ubuntu-24.04&upstream=php8.3", "", "/var/lib/dpkg/status"}
}

func TestUbuntuBackport(t *testing.T) {
	d := doc(t, "ubuntu", "24.04", "2026-10-25T00:00:00Z", nil, ubuntuBackport())
	feed := listing("php8.3")
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Hits: map[grypejson.Key][]grypejson.Hit{}, Feed: feed, Now: now})
	if r.Verdicts[cve18] != FixedByDistroBackport || r.Action != ActionOK {
		t.Fatalf("got %v / %s", r.Verdicts, r.Action)
	}
}

// A backport counts as confirmed only when the feed is known to cover the CVE; VEX
// output relies on this to avoid claiming "fixed" from the absence of a match.
func TestBackportConfirmation(t *testing.T) {
	d := doc(t, "ubuntu", "24.04", "2026-10-25T00:00:00Z", nil, ubuntuBackport())
	listed := listing("php8.3")
	cases := []struct {
		name        string
		in          Inputs
		verdict     Verdict
		unconfirmed bool
	}{
		{"feed checked", Inputs{Doc: d, GrypeRan: true, Feed: listed, Now: now}, FixedByDistroBackport, false},
		{"feed not checked", Inputs{Doc: d, GrypeRan: true, Now: now}, FixedByDistroBackport, true},
		{"database stale", Inputs{Doc: d, GrypeRan: true, Now: now, DBBuilt: now.Add(-10 * 24 * time.Hour), MaxDBAge: 7 * 24 * time.Hour}, DataStale, false},
	}
	for _, c := range cases {
		res := Evaluate(c.in).PHP[0].CVEs[cve18]
		if res.Verdict != c.verdict || res.Unconfirmed != c.unconfirmed {
			t.Errorf("%s: got %s, unconfirmed %v", c.name, res.Verdict, res.Unconfirmed)
		}
	}
}

func TestUbuntuFeedDoesNotListCVE(t *testing.T) {
	d := doc(t, "ubuntu", "24.04", "2026-10-25T00:00:00Z", nil, ubuntuBackport())
	feed := listing("php8.2") // for another branch
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Feed: feed, Now: now})
	if r.Verdicts[cve18] != NeedsVendorConfirmation || r.Action != ActionUnknown || r.Action.ExitCode() != 2 {
		t.Fatalf("got %v / %s", r.Verdicts, r.Action)
	}
}

func TestDistroMatchIsVulnerable(t *testing.T) {
	a := art{"php8.2-fpm", "8.2.29-1~deb12u1", "deb", "", "", "/var/lib/dpkg/status"}
	d := doc(t, "debian", "12.12", "2026-10-25T00:00:00Z", nil, a)
	hits := map[grypejson.Key][]grypejson.Hit{
		{Name: a.name, Version: a.version}: {{CVE: cve18, FixVersions: []string{"8.2.35-1~deb12u1"}}},
	}
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Hits: hits, Now: now})
	if r.PHP[0].CVEs[cve18].Verdict != Vulnerable || r.PHP[0].SAPI != "fpm" {
		t.Fatalf("got %+v", r.PHP[0])
	}
}

func TestEOLDistroPredatingFix(t *testing.T) {
	a := art{"php7.3-cli", "7.3.27-1~deb10u1", "deb", "", "", "/var/lib/dpkg/status"}
	d := doc(t, "debian", "10.1", "2021-03-01T00:00:00Z", nil, a)
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if r.Verdicts[cve18] != VulnerableEOL || r.Distro.Support != "end-of-life" {
		t.Fatalf("got %v / %+v", r.Verdicts, r.Distro)
	}
}

func TestSuryBuildFollowsUpstream(t *testing.T) {
	a := art{"php8.3-cli", "8.3.35-1+ubuntu24.04.1+deb.sury.org+1", "deb", "", "", "/var/lib/dpkg/status"}
	d := doc(t, "ubuntu", "24.04", "2026-10-15T00:00:00Z", nil, a)
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if r.PHP[0].Source != SourceThirdParty || r.PHP[0].Provider != "Sury" || r.Verdicts[cve18] != Vulnerable {
		t.Fatalf("got %+v / %v", r.PHP[0], r.Verdicts)
	}
}

// packages.sury.org's own builds carry no "deb.sury.org". Taken for Debian's package,
// an unfixed 8.3.35 got FIXED_BY_DISTRO_BACKPORT: Debian 12 ships no php8.3, so its
// security data, which does list the CVEs, had no match for it.
func TestSuryDebianRepositoryBuild(t *testing.T) {
	a := art{"php8.3-fpm", "8.3.35-1+0~20261001.55+debian12~1.gbp1a2b3c", "deb", "", "", "/var/lib/dpkg/status"}
	d := doc(t, "debian", "12.12", "2026-10-15T00:00:00Z", nil, a)
	feed := listing("php8.2")
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Feed: feed, Now: now})
	if r.PHP[0].Provider != "Sury" || r.Verdicts[cve18] != Vulnerable || r.Action != ActionNeeded {
		t.Fatalf("got %+v / %v / %s", r.PHP[0], r.Verdicts, r.Action)
	}
}

func TestMultiSAPI(t *testing.T) {
	fpm := art{"php-fpm", "8.4.26", "binary", "pkg:generic/php-fpm@8.4.26", "cpe:2.3:a:php:php:8.4.26:*:*:*:*:*:*:*", "/usr/local/sbin/php-fpm"}
	d := doc(t, "debian", "13.7", "2026-10-25T00:00:00Z", nil, official("8.4.27"), fpm)
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if len(r.PHP) != 2 || r.Verdicts[cve18] != Vulnerable || r.Action != ActionNeeded {
		t.Fatalf("got %d PHPs, %v / %s", len(r.PHP), r.Verdicts, r.Action)
	}
}

func TestStaleDatabase(t *testing.T) {
	d := doc(t, "ubuntu", "24.04", "2026-10-25T00:00:00Z", nil, ubuntuBackport())
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, DBBuilt: now.Add(-10 * 24 * time.Hour), MaxDBAge: 7 * 24 * time.Hour, Now: now})
	if r.Verdicts[cve18] != DataStale || r.Action != ActionUnknown {
		t.Fatalf("got %v / %s", r.Verdicts, r.Action)
	}
}

func TestNoGrypeMeansUnknownForDistro(t *testing.T) {
	d := doc(t, "ubuntu", "24.04", "2026-10-25T00:00:00Z", nil, ubuntuBackport())
	r := Evaluate(Inputs{Doc: d, GrypeRan: false, Now: now})
	if r.Verdicts[cve18] != Unknown {
		t.Fatalf("got %v", r.Verdicts)
	}
}

func TestBitnamiDuplicateMerged(t *testing.T) {
	a1 := art{"php", "8.4.10-2", "bitnami", "pkg:bitnami/php@8.4.10-2", "cpe:2.3:a:php:php:8.4.10-2:*:*:*:*:*:*:*", "/opt/bitnami/.bitnami_components.json"}
	a2 := art{"php", "8.4.10-2", "bitnami", "pkg:bitnami/php@8.4.10-2", "cpe:2.3:*:php:php:8.4.10:*:*:*:*:*:*:*", "/opt/bitnami/php/.spdx-php.spdx"}
	d := doc(t, "debian", "12.11", "2025-07-23T00:00:00Z", nil, a1, a2)
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if len(r.PHP) != 1 || len(r.PHP[0].Paths) != 2 || r.Verdicts[cve18] != Vulnerable {
		t.Fatalf("got %+v / %v", r.PHP, r.Verdicts)
	}
}

func TestNoPHP(t *testing.T) {
	d := doc(t, "debian", "13.7", "2026-10-25T00:00:00Z", nil)
	r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now})
	if r.Action != ActionNoPHP || r.Action.ExitCode() != 0 {
		t.Fatalf("got %s", r.Action)
	}
}

func TestFailOnMitigation(t *testing.T) {
	const ini = "/usr/local/etc/php/conf.d/docker-php-ext-sodium.ini"
	for _, c := range []struct {
		version, ini, setting string
		action                Action
	}{
		// PHP turned upload progress off by default in the November 19 releases.
		{"8.4.28", "extension=sodium\n", "off", ActionOK},
		{"8.4.28", "session.upload_progress.enabled = 1\n", "on", ActionNeeded},
		{"8.4.27", "extension=sodium\n", "on", ActionNeeded},
	} {
		d := doc(t, "debian", "13.7", "2026-11-25T00:00:00Z", map[string]string{ini: c.ini}, official(c.version))
		r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now, FailOnMitigation: true})
		if got := r.Settings["session.upload_progress.enabled"]; got.Effective != c.setting || r.Action != c.action {
			t.Errorf("%s with %q: %+v, action %s; want %s, %s", c.version, c.ini, got, r.Action, c.setting, c.action)
		}
	}
}

// The compiled default of a backport isn't known, and a php-cli next to the server's
// PHP doesn't decide it.
func TestUploadDefault(t *testing.T) {
	php := func(sapi, version, source string, v Verdict) PHP {
		return PHP{Name: "php", Version: version, SAPI: sapi, Source: source, CVEs: map[string]CVEResult{advisory.UploadProgressCVE: {Verdict: v}}}
	}
	fixed, old := php("fpm", "8.4.28", SourceUpstream, Fixed), php("cli", "8.4.27", SourceUpstream, Vulnerable)
	backport := php("fpm", "8.3.6-0ubuntu0.24.04.15", SourceDistro, FixedByDistroBackport)
	for want, builds := range map[string][]PHP{"off": {fixed, old}, "on": {old}, "unknown": {fixed, backport}} {
		if got := UploadDefault(builds); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// Each CVE has its own fixed releases, affected range and pre-releases.
func TestByVersionPerCVE(t *testing.T) {
	const nov, late = "CVE-2026-126714", "CVE-2026-129481"
	for _, c := range []struct {
		version, cve string
		want         Verdict
	}{
		{"8.4.27", cve18, Fixed}, {"8.4.27", nov, Vulnerable}, {"8.4.28", nov, Fixed},
		{"8.2.35", nov, Vulnerable}, {"8.2.35", late, NotAffected}, {"8.3.36", late, Vulnerable},
		{"7.4.33", nov, VulnerableEOL}, {"7.4.33", late, NotAffected},
		{"8.6.0RC5", cve18, Fixed}, {"8.6.0RC5", nov, Vulnerable}, {"8.6.0RC5", late, Vulnerable}, {"8.6.0RC5", advisory.UploadProgressCVE, Vulnerable}, {"8.6.0", nov, Fixed},
		{"8.6.1RC1", cve18, Unknown},  // was VULNERABLE: "predates RC4"
		{"8.7.0-dev", cve18, Unknown}, // was FIXED, whenever it was built
	} {
		if got, why := ByVersion(c.version, c.cve); got != c.want {
			t.Errorf("ByVersion(%q, %s) = %s (%s), want %s", c.version, c.cve, got, why, c.want)
		}
	}
}

// PHP packages of Wolfi, Amazon Linux and SUSE were not recognized, so an image with
// one got NO_PHP and exit code 0.
func TestDistroPackageNames(t *testing.T) {
	for _, c := range []struct{ distro, release, typ, name, sapi string }{
		{"wolfi", "20230201", "apk", "php-8.4", "cli"},
		{"wolfi", "20230201", "apk", "php-8.4-fpm", "fpm"},
		{"wolfi", "20230201", "apk", "php-8.4-apache", "apache-module"},
		{"amzn", "2023", "rpm", "php8.3-fpm", "fpm"},
		{"amzn", "2023", "rpm", "php8.3-modphp", "apache-module"},
		{"sles", "15.7", "rpm", "php8-cli", "cli"},
		{"sles", "15.7", "rpm", "php8-fpm", "fpm"},
		{"sles", "15.7", "rpm", "apache2-mod_php8", "apache-module"},
		{"rhel", "10.1", "rpm", "php8.4-fpm", "fpm"},
		{"rhel", "9.6", "rpm", "php84-php", "apache-module"},
		{"debian", "12", "deb", "libphp8.2-embed", "embedded"},
	} {
		php := Find(doc(t, c.distro, c.release, "", nil, art{c.name, "8.3.20-1", c.typ, "", "", "/db"}))
		if len(php) != 1 || php[0].SAPI != c.sapi {
			t.Errorf("%s %s: %+v, want one build, %s", c.distro, c.name, php, c.sapi)
		}
	}
	for _, name := range []string{"php84", "php8", "php8-mbstring", "php8.3-common", "php-composer2", "php8-pear"} {
		if php := Find(doc(t, "sles", "15.7", "", nil, art{name, "8.3.20-1", "rpm", "", "", "/db"})); len(php) != 0 {
			t.Errorf("%s isn't PHP itself: %+v", name, php)
		}
	}
}

// Security data for one PHP branch says nothing about another, so no match there
// proves no backport. Each of these got a confirmed one.
func TestFeedCoversOnlyItsBranch(t *testing.T) {
	feed := func(name string, fixes ...string) map[string]grypejson.FeedStatus {
		out := listing()
		for _, st := range out {
			st[name] = fixes
		}
		return out
	}
	for _, c := range []struct {
		distro, release string
		a               art
		feed            map[string]grypejson.FeedStatus
		want            Verdict
	}{
		{"debian", "12", art{"php8.4-fpm", "8.4.21-1~deb13u1", "deb", "pkg:deb/debian/php8.4-fpm@8.4.21?upstream=php8.4", "", "/db"}, feed("php8.2", "8.2.35-1~deb12u1"), NeedsVendorConfirmation},
		// Every module stream's package is called php.
		{"almalinux", "8.10", art{"php-fpm", "8.0.30-1.module_el8.8.0+1+a", "rpm", "", "", "/db"}, feed("php", "0:7.4.33-8.module+el8.10.0", "0:8.2.35-1.module+el8.10.0"), NeedsVendorConfirmation},
		{"almalinux", "8.10", art{"php-fpm", "8.2.30-9.module_el8.10.0+1+a", "rpm", "", "", "/db"}, feed("php", "0:7.4.33-8.module+el8.10.0", "0:8.2.30-9.module+el8.10.0"), FixedByDistroBackport},
		// Older than the fix without a match: something hid the package from Grype.
		{"debian", "12", art{"php8.2-fpm", "8.2.29-1~deb12u1", "deb", "", "", "/db"}, feed("php8.2", "8.2.35-1~deb12u1"), Unknown},
		{"debian", "12", art{"php8.2-fpm", "2:8.2.29-1~custom1", "deb", "", "", "/db"}, feed("php8.2", "8.2.35-1~deb12u1"), Unknown},
		{"ubuntu", "24.04", art{"php8.3-fpm", "2:8.3.6-1~custom1", "deb", "", "", "/db"}, feed("php8.3", "8.3.6-0ubuntu0.24.04.13"), Unknown},
		{"ubuntu", "24.04", art{"php8.3-fpm", "8.3.6-1~custom1", "deb", "", "", "/db"}, feed("php8.3", "8.3.6-0ubuntu0.24.04.13"), Unknown},
		{"rhel", "9.9", art{"php-fpm", "8.2.34-1.module+el9.8.0+1+a", "rpm", "", "", "/db"}, feed("php", "0:8.2.35-1.module+el9.8.0+2+b"), Unknown},
		{"rhel", "9.9", art{"php-fpm", "8.0.30-7.el9_8", "rpm", "", "", "/db"}, feed("php", "0:8.0.30-8.el9_8.1"), Unknown},
		{"rhel", "8.10", art{"php-fpm", "7.4.33+custom-1.el8_10", "rpm", "", "", "/db"}, feed("php", "0:7.4.33-8.module+el8.10.0+2+b"), Unknown},
		{"rhel", "8.10", art{"php-fpm", "7.4.33-9.el8", "rpm", "", "", "/db"}, feed("php", "0:7.4.33-8.module+el8.10.0+2+b"), Unknown},
		{"rhel", "9.9", art{"php-fpm", "8.0.30-8.el10_0", "rpm", "", "", "/db"}, feed("php", "0:8.0.30-8.el9_8.1"), Unknown},
		{"ubuntu", "24.04", art{"php8.3-fpm", "8.3.6+custom-0ubuntu0.24.04.1", "deb", "", "", "/db"}, feed("php8.3", "8.3.6-0ubuntu0.24.04.13"), Unknown},
		{"ubuntu", "24.04", art{"php8.3-fpm", "8.3.6-0ubuntu1", "deb", "", "", "/db"}, feed("php8.3", "8.3.6-0ubuntu0.24.04.13"), Unknown},
		{"rhel", "9.9", art{"php-fpm", "8.0.30-9.el9_8.1", "rpm", "", "", "/db"}, feed("php", "0:8.0.30-8.el9_9.2"), Unknown},
		{"rhel", "9.8", art{"php-fpm", "8.0.30-8.el9_8.1", "rpm", "", "", "/db"}, feed("php", "0:8.0.30-8.el9_8.1", "0:8.0.30-8.el9_8.2"), Unknown},
		// Extended support of an older minor release says nothing about a later one.
		{"rhel", "9.9", art{"php-fpm", "8.0.30-8.el9_8.1", "rpm", "", "", "/db"}, feed("php", "0:8.0.30-3.el9_6.3", "0:8.0.30-8.el9_9.2"), Unknown},
		{"rhel", "9.6", art{"php-fpm", "8.0.30-3.el9_6.3", "rpm", "", "", "/db"}, feed("php", "0:8.0.30-3.el9_6.3", "0:8.0.30-8.el9_9.2"), FixedByDistroBackport},
		// AlmaLinux's build number is lower than Red Hat's for the same release.
		{"almalinux", "8.10", art{"php-fpm", "7.4.33-9.module_el8.10.0+4385+9e3d9df0", "rpm", "", "", "/db"}, feed("php", "0:7.4.33-9.module+el8.10.0+25371+681fa571"), FixedByDistroBackport},
		{"ubuntu", "24.04", art{"php8.3-fpm", "8.3.6-0ubuntu0.24.04.1", "deb", "", "", "/db"}, feed("php8.3"), NeedsVendorConfirmation},
		{"sles", "15.7", art{"php8-fpm", "8.3.20-150700.3.9.1", "rpm", "pkg:rpm/sles/php8-fpm@8.3.20?upstream=php8-fpm-8.3.20-150700.3.9.1.src.rpm", "", "/db"}, feed("php8-fpm", "0:8.3.20-150700.3.9.1"), FixedByDistroBackport},
	} {
		d := doc(t, c.distro, c.release, "2026-12-01T00:00:00Z", nil, c.a)
		r := Evaluate(Inputs{Doc: d, GrypeRan: true, Feed: c.feed, Now: now})
		if res := r.PHP[0].CVEs[cve18]; res.Verdict != c.want {
			t.Errorf("%s %s: %s (%s), want %s", c.distro, c.a.name, res.Verdict, res.Why, c.want)
		}
	}
}

func TestBehindSecurityRelease(t *testing.T) {
	for _, c := range []struct {
		version string
		fail    bool
		behind  string
		action  Action
	}{
		{"8.4.28", false, "8.4.29", ActionOK},
		{"8.4.28", true, "8.4.29", ActionNeeded},
		{"8.4.29", true, "", ActionOK},
		{"8.7.0", true, "", ActionOK},
	} {
		d := doc(t, "debian", "13.7", "2026-12-20T00:00:00Z", nil, official(c.version))
		r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now, FailOnBehind: c.fail})
		if r.PHP[0].Behind != c.behind || r.Action != c.action {
			t.Errorf("%s, fail %v: behind %q, %s; want %q, %s", c.version, c.fail, r.PHP[0].Behind, r.Action, c.behind, c.action)
		}
	}
	// A distro keeps the old version number, which says nothing about later fixes.
	if r := Evaluate(Inputs{Doc: doc(t, "ubuntu", "24.04", "", nil, ubuntuBackport()), Now: now}); r.PHP[0].Behind != "" {
		t.Errorf("distro package: behind %q", r.PHP[0].Behind)
	}
}

// Without proof that the distro's data covers the CVE, no match isn't a fix.
func TestUnconfirmedBackportIsUnknown(t *testing.T) {
	d := doc(t, "ubuntu", "24.04", "2026-12-01T00:00:00Z", nil, ubuntuBackport())
	if r := Evaluate(Inputs{Doc: d, GrypeRan: true, Now: now}); r.Action != ActionUnknown {
		t.Errorf("got %s, want UNKNOWN", r.Action)
	}
}

// FPM pools say nothing about an Apache module in the same image.
func TestPoolsDontCoverOtherSAPIs(t *testing.T) {
	files := map[string]string{"/etc/php/8.4/fpm/pool.d/www.conf": "[www]\nphp_admin_flag[session.upload_progress.enabled] = off\n"}
	fpm := art{"php-fpm", "8.4.27", "binary", "pkg:generic/php-fpm@8.4.27", "", "/usr/sbin/php-fpm"}
	module := art{"libphp", "8.4.27", "binary", "pkg:generic/php@8.4.27", "", "/usr/lib/apache2/modules/libphp.so"}
	for want, arts := range map[string][]art{"off-in-fpm-pool": {fpm}, "on": {fpm, module}} {
		r := Evaluate(Inputs{Doc: doc(t, "debian", "13.7", "", files, arts...), GrypeRan: true, Now: now})
		if s := r.Settings["session.upload_progress.enabled"]; s.Effective != want {
			t.Errorf("%d builds: %+v, want %s", len(arts), s, want)
		}
	}
}
