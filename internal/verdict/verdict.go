// Package verdict turns an SBOM, vulnerability matches and configuration into
// per-CVE verdicts for every PHP found in an image.
package verdict

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yusufyildiz34/whichphp/internal/advisory"
	"github.com/yusufyildiz34/whichphp/internal/grypejson"
	"github.com/yusufyildiz34/whichphp/internal/phpini"
	"github.com/yusufyildiz34/whichphp/internal/phpver"
	"github.com/yusufyildiz34/whichphp/internal/pkgver"
	"github.com/yusufyildiz34/whichphp/internal/syftjson"
)

// Verdict is the answer for one CVE.
type Verdict string

const (
	Fixed                   Verdict = "FIXED"
	FixedByDistroBackport   Verdict = "FIXED_BY_DISTRO_BACKPORT"
	FixedByVendorBackport   Verdict = "FIXED_BY_VENDOR_BACKPORT"
	Vulnerable              Verdict = "VULNERABLE"
	VulnerableEOL           Verdict = "VULNERABLE_EOL"
	NeedsVendorConfirmation Verdict = "NEEDS_VENDOR_CONFIRMATION"
	Unknown                 Verdict = "UNKNOWN"
	DataStale               Verdict = "DATA_STALE"
	NotAffected             Verdict = "NOT_AFFECTED"
)

var rank = map[Verdict]int{
	VulnerableEOL: 7, Vulnerable: 6, DataStale: 5, Unknown: 5, NeedsVendorConfirmation: 4,
	FixedByDistroBackport: 2, FixedByVendorBackport: 2, Fixed: 1, NotAffected: 0,
}

// IsVulnerable reports whether the verdict calls for action.
func (v Verdict) IsVulnerable() bool { return v == Vulnerable || v == VulnerableEOL }

// IsUncertain reports whether the verdict lacks enough evidence either way.
func (v Verdict) IsUncertain() bool {
	return v == Unknown || v == NeedsVendorConfirmation || v == DataStale
}

// Worse returns the more severe of two verdicts.
func Worse(a, b Verdict) Verdict {
	if a == "" || rank[b] > rank[a] {
		return b
	}
	return a
}

// Install sources.
const (
	SourceUpstream   = "upstream-build"
	SourceDistro     = "distro"
	SourceThirdParty = "third-party"
)

// CVEResult is the verdict for one CVE on one PHP binary or package.
type CVEResult struct {
	Verdict Verdict `json:"verdict"`
	Why     string  `json:"why"`
	Grype   bool    `json:"grypeMatched"`
	// Unconfirmed marks a FIXED_BY_DISTRO_BACKPORT that rests only on the absence of
	// a Grype match, without confirming that the distro's feed covers the CVE.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// PHP is one PHP binary or package found in the image.
type PHP struct {
	Name     string               `json:"name"`
	Version  string               `json:"version"`
	Type     string               `json:"type"`
	PURL     string               `json:"purl,omitempty"`
	Source   string               `json:"source"`
	Provider string               `json:"provider,omitempty"`
	SAPI     string               `json:"sapi"`
	Paths    []string             `json:"paths"`
	CVEs     map[string]CVEResult `json:"cves"`
	// Behind is the newest security release of the branch, when an upstream build is
	// older than it.
	Behind string `json:"behindSecurityRelease,omitempty"`
}

// Distro describes the image's Linux distribution.
type Distro struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Support string `json:"support"`
}

// Image describes what was scanned.
type Image struct {
	Input string `json:"input"`
	// SourceType is Syft's source type: "image", "directory" or "file".
	SourceType string `json:"sourceType,omitempty"`
	// Tags and RepoDigests come from the image metadata. A repo digest
	// (repo@sha256:...) shows which registry the image was pulled from.
	Tags           []string `json:"tags,omitempty"`
	RepoDigests    []string `json:"repoDigests,omitempty"`
	ImageID        string   `json:"imageID,omitempty"`
	ManifestDigest string   `json:"manifestDigest,omitempty"`
	Architecture   string   `json:"architecture,omitempty"`
	Created        string   `json:"created,omitempty"`
	// BuiltBeforeFix is true when the image was created before the fixed releases of
	// at least one CVE; MissedFix is the day the first of those came out.
	BuiltBeforeFix *bool  `json:"builtBeforeFix,omitempty"`
	MissedFix      string `json:"missedFix,omitempty"`
	ServingHint    string `json:"servingHint,omitempty"`
	// Base is the image this one was built on, when its configuration shows it.
	Base *BaseImage `json:"base,omitempty"`
	// ReadRetried is the cause when Syft's first download of the image was cut off
	// and the image was read a second time.
	ReadRetried string `json:"readRetried,omitempty"`
}

// Action is the overall outcome, which also sets the exit code.
type Action string

const (
	ActionOK      Action = "OK"
	ActionNeeded  Action = "ACTION_NEEDED"
	ActionUnknown Action = "UNKNOWN"
	ActionNoPHP   Action = "NO_PHP"
)

// ExitCode maps an action to the CLI exit code.
func (a Action) ExitCode() int {
	switch a {
	case ActionNeeded:
		return 1
	case ActionUnknown:
		return 2
	}
	return 0
}

// Report is the full result for one image.
type Report struct {
	Tool     string                    `json:"tool"`
	Version  string                    `json:"version"`
	Image    Image                     `json:"image"`
	Distro   Distro                    `json:"distro"`
	PHP      []PHP                     `json:"php"`
	Verdicts map[string]Verdict        `json:"verdicts"`
	Settings map[string]phpini.Setting `json:"settings"`
	Data     DataInfo                  `json:"data"`
	Action   Action                    `json:"action"`
	Notes    []string                  `json:"notes,omitempty"`
	// ConfigFiles are the PHP configuration files read from the image, by path, so
	// whichphp cluster can work the settings out again with the files a pod mounts
	// over them. Nil when the SBOM has no file contents.
	ConfigFiles map[string]string `json:"-"`
}

// DataInfo records where the vulnerability data came from.
type DataInfo struct {
	GrypeUsed    bool   `json:"grypeUsed"`
	GrypeDBBuilt string `json:"grypeDBBuilt,omitempty"`
	FeedChecked  bool   `json:"feedCoverageChecked"`
}

// Inputs is everything Evaluate needs.
type Inputs struct {
	Doc      *syftjson.Document
	Input    string
	GrypeRan bool
	Hits     map[grypejson.Key][]grypejson.Hit
	DBBuilt  time.Time
	MaxDBAge time.Duration
	Now      time.Time
	// Feed says, per CVE, whether the image's distro security data lists it (from
	// `grype db search --distro`); nil means feed coverage wasn't checked.
	Feed             map[string]grypejson.FeedStatus
	FailOnMitigation bool
	FailOnBehind     bool
	ToolVersion      string
	// ContentCaptured is true when the SBOM was produced with whichphp's config-file
	// globs, so an image with no matching files really has none.
	ContentCaptured bool
}

var (
	debRE = regexp.MustCompile(`^(php\d+(\.\d+)?-(cli|fpm|cgi|litespeed)|libapache2-mod-php\d+(\.\d+)?|libphp\d+(\.\d+)?-embed)$`)
	// Alpine's "php84-fpm" and Wolfi's "php-8.4-fpm".
	apkRE = regexp.MustCompile(`^php(\d{0,2}|-\d+\.\d+)(-fpm|-cgi|-apache2?|-embed|-litespeed|-frankenphp)?$`)
	// The RHEL family's "php-fpm", Software Collections' "php84-php-fpm", Amazon Linux's
	// "php8.4-fpm" and SUSE's "php8-fpm" and "apache2-mod_php8".
	rpmRE = regexp.MustCompile(`^(php(-(cli|fpm|cgi|embedded|litespeed))?|php\d+-php(-(cli|fpm|cgi|embedded|litespeed))?|php\d+(\.\d+)?-(cli|fpm|cgi|modphp|embed|embedded|fastcgi|litespeed)|php\d+\.\d+|apache2-mod_php\d+)$`)
	// cPanel's EasyApache 4 builds, as rpm and deb, and CloudLinux's builds of them.
	// "ea-phpNN-php" holds the Apache module on 5.x and 7.x and is empty on 8.x;
	// "ea-phpNN" and "ea-php-cli" carry no PHP.
	eaRE = regexp.MustCompile(`^ea-php\d{2}-php-(cli|fpm|litespeed)$|^ea-php[57]\d-php$`)
	// CloudLinux's alt-php (PHP Selector, /opt/alt/phpNN), also built as deb and apk by
	// TuxCare. FPM was "alt-phpNN-fpm" before 2025 and is "alt-phpNN-php-fpm" since (it
	// is still "alt-phpNN-fpm" on Alpine); every subpackage of a build shares its release.
	altRE = regexp.MustCompile(`^alt-php\d{2}-(cli|fpm|php-fpm)$`)
)

// Find returns the PHP binaries and packages in the SBOM, merged by name and version.
func Find(doc *syftjson.Document) []PHP {
	byKey := map[string]*PHP{}
	var order []string
	for _, a := range doc.Artifacts {
		source := classify(a)
		if source == "" {
			continue
		}
		provider := ""
		if source == SourceDistro {
			if p := thirdParty(a); p != "" {
				source, provider = SourceThirdParty, p
			}
		}
		key := a.Type + "|" + a.Name + "|" + a.Version
		p := byKey[key]
		if p == nil {
			p = &PHP{Name: a.Name, Version: a.Version, Type: a.Type, PURL: a.PURL, Source: source, Provider: provider}
			byKey[key] = p
			order = append(order, key)
		}
		for _, path := range a.Paths() {
			if !contains(p.Paths, path) {
				p.Paths = append(p.Paths, path)
			}
		}
	}
	out := make([]PHP, 0, len(order))
	for _, k := range order {
		p := byKey[k]
		p.SAPI = sapi(p.Name, p.Paths)
		out = append(out, *p)
	}
	return out
}

func classify(a syftjson.Artifact) string {
	switch a.Type {
	case "deb":
		if debRE.MatchString(a.Name) || eaRE.MatchString(a.Name) || altRE.MatchString(a.Name) {
			return SourceDistro
		}
		return ""
	case "apk":
		if apkRE.MatchString(a.Name) || altRE.MatchString(a.Name) {
			return SourceDistro
		}
		return ""
	case "rpm":
		if rpmRE.MatchString(a.Name) || eaRE.MatchString(a.Name) || altRE.MatchString(a.Name) {
			return SourceDistro
		}
		return ""
	case "bitnami":
		if a.Name == "php" || a.Name == "php-fpm" {
			return SourceUpstream
		}
		return ""
	}
	if a.HasCPE(":a:php:php:") {
		return SourceUpstream
	}
	for _, prefix := range []string{"pkg:generic/php@", "pkg:generic/php-cli@", "pkg:generic/php-fpm@", "pkg:generic/php-cgi@"} {
		if strings.HasPrefix(a.PURL, prefix) {
			return SourceUpstream
		}
	}
	return ""
}

// Sury's builds carry "+deb.sury.org+1" on Launchpad (ppa:ondrej/php), a git-buildpackage
// snapshot suffix on packages.sury.org ("+0~20261021.82+debian12~1.gbp4e430a"), and
// "+freexian12.1+php+1" on the temporary arm repository of October 2026.
var suryRE = regexp.MustCompile(`deb\.sury\.org|\+0~\d{8}\.\d+\+(debian|ubuntu)[\d.]+~1\.gbp[0-9a-f]+|\+freexian[\d.]+\+php\+\d+`)

// thirdParty recognizes packages from repositories other than the distro's own, by the
// markers in their versions.
func thirdParty(a syftjson.Artifact) string {
	v := strings.ToLower(a.Version)
	switch {
	case a.Type == "deb" && suryRE.MatchString(v):
		return "Sury"
	// TuxCare's extended support rebuilds a distro's own package, or CloudLinux's alt-php,
	// for releases past their end of life.
	case tuxcareRE.MatchString(v):
		return "TuxCare"
	case (a.Type == "deb" || a.Type == "apk") && strings.HasPrefix(a.Name, "alt-php"):
		return "TuxCare alt-php"
	case strings.Contains(v, ".remi"):
		return "Remi"
	// GetPageSpeed's releases end in a plain ".el7", like the distro's own; only the
	// rpm Vendor tag tells them apart.
	// Its base packages and its Software Collections number their releases apart.
	case a.Type == "rpm" && strings.HasPrefix(a.Metadata.Vendor, "GetPageSpeed") && sclRE.MatchString(a.Name):
		return "GetPageSpeed SCL"
	case a.Type == "rpm" && strings.HasPrefix(a.Metadata.Vendor, "GetPageSpeed"):
		return "GetPageSpeed"
	// CloudLinux builds cPanel's packages under the same names, with epoch 1 and
	// ".elN.cloudlinux" releases that sort above every cPanel build. Its own system PHP
	// carries the same marker after the release of the distro build it rebuilt.
	case strings.Contains(v, ".cloudlinux") && strings.HasPrefix(a.Name, "ea-php"):
		return "CloudLinux ea-php"
	case strings.Contains(v, ".cloudlinux"):
		return "CloudLinux"
	case strings.Contains(v, ".cpanel"):
		return "cPanel"
	case a.Type == "rpm" && strings.HasPrefix(a.Name, "alt-php"):
		return "CloudLinux alt-php"
	// No distro ships ea-php, so one without a builder's marker comes from a builder
	// whichphp doesn't know, never from the distro's security data.
	case strings.HasPrefix(a.Name, "ea-php"):
		return "ea-php (unknown builder)"
	}
	return ""
}

func sapi(name string, paths []string) string {
	low := strings.ToLower(name + " " + strings.Join(paths, " "))
	switch {
	case strings.Contains(low, "fpm"):
		return "fpm"
	case strings.Contains(strings.ToLower(name), "embed"), strings.Contains(low, "frankenphp"):
		return "embedded"
	case strings.Contains(low, "libphp") || strings.Contains(low, "apache") || strings.Contains(low, "modphp"),
		strings.HasPrefix(name, "ea-php") && strings.HasSuffix(name, "-php"), sclModRE.MatchString(name):
		return "apache-module"
	case strings.Contains(low, "cgi"):
		return "cgi"
	case strings.Contains(low, "litespeed"):
		return "litespeed"
	}
	return "cli"
}

// ByVersion is the verdict for an upstream PHP version (a source build, or a
// third-party package that ships upstream releases).
func ByVersion(raw string, cve string) (Verdict, string) {
	v, ok := phpver.Parse(raw)
	if !ok {
		return Unknown, fmt.Sprintf("can't read a PHP version from %q", raw)
	}
	adv, ok := advisory.ByID(cve)
	if !ok {
		return Unknown, fmt.Sprintf("whichphp has no data on %s", cve)
	}
	t, b := v.Triple(), v.Branch()
	if phpver.Less(t, adv.RangeStart) {
		return NotAffected, fmt.Sprintf("%s is older than the first affected version, %s", v, phpver.FormatTriple(adv.RangeStart))
	}
	fixed, ok := adv.Fixed[b]
	if !ok {
		for known := range adv.Fixed {
			if b[0] < known[0] || b[0] == known[0] && b[1] < known[1] {
				return VulnerableEOL, fmt.Sprintf("PHP %d.%d is end-of-life and has no upstream fix", b[0], b[1])
			}
		}
		if v.IsPre() {
			return Unknown, fmt.Sprintf("%s is a pre-release; whether it includes the fix isn't proven", v)
		}
		return Fixed, fmt.Sprintf("%s is newer than every affected branch", v)
	}
	if phpver.Less(t, fixed) {
		return Vulnerable, fmt.Sprintf("%s is older than %s, the first fixed %d.%d release", v, phpver.FormatTriple(fixed), b[0], b[1])
	}
	if !v.IsPre() {
		return Fixed, fmt.Sprintf("%s is %s or later", v, phpver.FormatTriple(fixed))
	}
	first, during := adv.FixedRC[b]
	if !during || t != fixed || v.Pre != "rc" && v.Pre != "alpha" && v.Pre != "beta" {
		return Unknown, fmt.Sprintf("%s is a pre-release; whether it includes the fix isn't proven", v)
	}
	switch {
	case first == 0:
		return Vulnerable, fmt.Sprintf("%s predates %s, the first %d.%d release with the fix", v, phpver.FormatTriple(fixed), b[0], b[1])
	case v.Pre == "rc" && v.PreNum >= first:
		return Fixed, fmt.Sprintf("%s is RC%d or later, which includes the fix", v, first)
	}
	return Vulnerable, fmt.Sprintf("%s predates RC%d, the first %d.%d pre-release with the fix", v, first, b[0], b[1])
}

// Reproducible builds give images a placeholder creation date (1970 from Bazel, ko or
// Nix, 1980 from buildpacks) that says nothing about when their packages were installed.
// Docker images date from 2013 on, so an earlier date is taken as no date.
var placeholderDates = time.Date(2013, 1, 1, 0, 0, 0, 0, time.UTC)

// Evaluate builds the report.
func Evaluate(in Inputs) Report {
	doc := in.Doc
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	r := Report{
		Tool:     "whichphp",
		Version:  in.ToolVersion,
		Verdicts: map[string]Verdict{},
		Data:     DataInfo{GrypeUsed: in.GrypeRan, FeedChecked: in.Feed != nil},
	}
	if !in.DBBuilt.IsZero() {
		r.Data.GrypeDBBuilt = in.DBBuilt.UTC().Format(time.RFC3339)
	}

	// Image and distro.
	r.Image.Input = in.Input
	r.Image.SourceType = doc.Source.Type
	md, cfg := doc.Image()
	if md != nil {
		r.Image.Tags, r.Image.RepoDigests = md.Tags, md.RepoDigests
		r.Image.ImageID = md.ImageID
		r.Image.ManifestDigest = md.ManifestDigest
		r.Image.Architecture = md.Architecture
		if r.Image.Input == "" {
			r.Image.Input = md.UserInput
		}
	}
	builtBefore := func(advisory.Advisory) bool { return false }
	if t, ok := cfg.CreatedTime(); ok {
		r.Image.Created = t.UTC().Format(time.RFC3339)
		if !t.Before(placeholderDates) {
			builtBefore = func(a advisory.Advisory) bool { return t.Before(a.Released) }
			missed := false
			for _, a := range advisory.Advisories {
				if builtBefore(a) && !missed {
					missed = true
					r.Image.MissedFix = a.Released.Format("2006-01-02")
				}
			}
			r.Image.BuiltBeforeFix = &missed
		}
	}
	if cfg != nil {
		r.Image.ServingHint = servingHint(cfg.Config.Entrypoint, cfg.Config.Cmd)
	}
	support := advisory.Support(doc.Distro.ID, doc.Distro.VersionID, in.Now)
	r.Distro = Distro{ID: doc.Distro.ID, Version: doc.Distro.VersionID, Support: supportLabel(support)}

	dbStale := in.GrypeRan && !in.DBBuilt.IsZero() && in.MaxDBAge > 0 && in.Now.Sub(in.DBBuilt) > in.MaxDBAge
	if dbStale {
		r.Notes = append(r.Notes, fmt.Sprintf("Grype's database was built %s, more than %s ago. Run `grype db update` for current distro data.",
			in.DBBuilt.UTC().Format("2006-01-02"), in.MaxDBAge))
	}

	// PHP verdicts.
	r.PHP = Find(doc)
	unconfirmed := false
	for i := range r.PHP {
		p := &r.PHP[i]
		p.CVEs = map[string]CVEResult{}
		for _, a := range advisory.Advisories {
			res := judge(*p, a.ID, in, support, builtBefore(a), dbStale)
			p.CVEs[a.ID] = res
			r.Verdicts[a.ID] = Worse(r.Verdicts[a.ID], res.Verdict)
			unconfirmed = unconfirmed || res.Unconfirmed
		}
		p.Behind = behind(*p)
	}

	r.Image.Base = findBase(cfg, doc.Distro, r.PHP)
	if note := baseAdvice(r.Image.Base, r.PHP, in.Now); note != "" {
		r.Notes = append(r.Notes, note)
	}

	// Settings.
	files := doc.FileContents()
	ini := phpini.Evaluate(files, in.ContentCaptured || len(files) > 0, UploadDefault(r.PHP))
	r.Settings = ini.Settings
	r.Settings[phpini.UploadProgress] = OutsideFPM(r.Settings[phpini.UploadProgress], r.PHP)
	if ini.ContentSeen {
		r.ConfigFiles = files
	}
	hasBacktraces := false
	for _, p := range r.PHP {
		if v, ok := phpver.Parse(p.Version); ok && !phpver.Less(v.Triple(), [3]int{8, 5, 0}) {
			hasBacktraces = true
		}
	}
	if !hasBacktraces {
		delete(r.Settings, phpini.FatalErrorBacktraces)
	}

	// Overall action.
	switch {
	case len(r.PHP) == 0:
		r.Action = ActionNoPHP
		r.Settings = nil
	default:
		r.Action = ActionOK
		for _, v := range r.Verdicts {
			if v.IsVulnerable() {
				r.Action = ActionNeeded
			} else if v.IsUncertain() && r.Action == ActionOK {
				r.Action = ActionUnknown
			}
		}
		// No match proves a fix only when the distro's data is known to list the CVE.
		if unconfirmed && r.Action == ActionOK {
			r.Action = ActionUnknown
		}
		if s, ok := r.Settings[phpini.UploadProgress]; ok && s.Effective == "on" {
			r.Notes = append(r.Notes, uploadNote(r))
			if in.FailOnMitigation {
				r.Action = ActionNeeded
			}
		}
		if note := behindNote(r.PHP); note != "" {
			r.Notes = append(r.Notes, note)
			if in.FailOnBehind {
				r.Action = ActionNeeded
			}
		}
	}
	return r
}

func judge(p PHP, cve string, in Inputs, support advisory.DistroSupport, builtBeforeFix, dbStale bool) CVEResult {
	hits := in.Hits[grypejson.Key{Name: p.Name, Version: p.Version}]
	var hit *grypejson.Hit
	for i := range hits {
		if hits[i].CVE == cve {
			hit = &hits[i]
		}
	}
	res := CVEResult{Grype: hit != nil}

	switch p.Source {
	case SourceUpstream:
		res.Verdict, res.Why = ByVersion(p.Version, cve)
		return res
	case SourceThirdParty:
		res.Verdict, res.Why = byPackager(p, cve, distroKey(in.Doc.Distro), builtBeforeFix)
		return res
	}

	// Distro package.
	base, baseWhy := ByVersion(p.Version, cve)
	// The distro's data can list a fix that the build doesn't reach although Grype
	// reported no match: see below.
	st, checked := in.Feed[cve]
	fixes, listed := feedLists(st, p)
	missed := len(fixes) > 0 && !reaches(p, fixes)
	distro := strings.TrimSpace(in.Doc.Distro.ID + " " + in.Doc.Distro.VersionID)
	ext, extended := extendedBackport(p, cve, distroKey(in.Doc.Distro))
	switch {
	case base == Fixed || base == NotAffected && !(inBackports(cve) && (hit != nil || missed)):
		res.Verdict, res.Why = base, baseWhy
	case extended && distroItself[ext.Packager] && hit == nil && checked && !listed && in.GrypeRan && !dbStale && reaches(p, []string{ext.Fixed}):
		res.Verdict = FixedByDistroBackport
		res.Why = fmt.Sprintf("version %s looks old, but %s says that its updates from %s on aren't affected (%s)",
			p.Version, ext.Packager, ext.Fixed, ext.Source)
	case extended && !distroItself[ext.Packager] && pkgCompare(p.Type)(p.Version, ext.Fixed) >= 0:
		res.Verdict = FixedByVendorBackport
		res.Why = fmt.Sprintf("version %s looks old, but it is %s or later, %s's build with the fix for %s (%s)",
			p.Version, ext.Fixed, ext.Packager, nonEmpty(distro, "this distro"), ext.Source)
	case hit != nil:
		res.Verdict = Vulnerable
		res.Why = fmt.Sprintf("the %s security data lists this package as affected", nonEmpty(distro, "distro"))
		if len(hit.FixVersions) > 0 {
			res.Why += "; fixed in " + strings.Join(hit.FixVersions, ", ")
		} else {
			res.Why += "; no distro fix yet"
		}
	case extended && support == advisory.EndOfLife:
		res.Verdict = VulnerableEOL
		res.Why = fmt.Sprintf("%s is end-of-life, and this build is older than %s, %s's first build with the fix (%s)",
			distro, ext.Fixed, ext.Packager, ext.Source)
	case support == advisory.EndOfLife && builtBeforeFix:
		res.Verdict = VulnerableEOL
		res.Why = fmt.Sprintf("%s is end-of-life, so its security data no longer covers this package, and the image predates the fix", distro)
	case support == advisory.EndOfLife:
		res.Verdict = Unknown
		res.Why = fmt.Sprintf("%s is end-of-life; only a vendor backport could include the fix", distro)
	case !in.GrypeRan:
		res.Verdict = Unknown
		res.Why = "distro package; checking backports needs Grype's database (run without --no-grype)"
	case !advisory.DistroFeeds[in.Doc.Distro.ID]:
		res.Verdict = Unknown
		res.Why = fmt.Sprintf("no known security data for distro %q", nonEmpty(in.Doc.Distro.ID, "unknown"))
	default:
		switch {
		case checked && !listed:
			res.Verdict = NeedsVendorConfirmation
			res.Why = fmt.Sprintf("the %s security data in Grype's database doesn't list %s for this package, so the absence of a match proves nothing", distro, cve)
		case checked && len(fixes) == 0:
			res.Verdict = NeedsVendorConfirmation
			res.Why = fmt.Sprintf("the %s security data lists %s for this package without a fixed version, so the absence of a match proves nothing", distro, cve)
		// Grype reports every build below the fix unless its configuration hides the
		// package from it, by an exclude or another distro.
		case missed:
			res.Verdict = Unknown
			res.Why = fmt.Sprintf("version %s is older than %s, the first fixed one in the %s security data, but Grype reported no match; check Grype's configuration", p.Version, strings.Join(fixes, " or "), distro)
		case checked:
			res.Verdict = FixedByDistroBackport
			res.Why = fmt.Sprintf("version %s looks old, but the %s security data lists %s and has no open match for it", p.Version, distro, cve)
			res.Why += fmt.Sprintf(" (fixed in %s)", strings.Join(fixes, " or "))
		default:
			res.Verdict, res.Unconfirmed = FixedByDistroBackport, true
			res.Why = fmt.Sprintf("version %s looks old, but the %s security data has no open match for it (feed coverage not checked)", p.Version, distro)
		}
		if dbStale {
			res.Verdict, res.Unconfirmed = DataStale, false
			res.Why += "; Grype's database is out of date"
		}
	}
	if extended && (res.Verdict.IsVulnerable() || res.Verdict.IsUncertain()) && !strings.Contains(res.Why, ext.Fixed) {
		res.Why += fmt.Sprintf("; %s has a build with the fix, %s or later (%s)", ext.Packager, ext.Fixed, ext.Source)
	}
	return res
}

// sapiSuffixRE and modPHPRE find what a binary package's name adds to its PHP branch.
var (
	sapiSuffixRE = regexp.MustCompile(`-(cli|fpm|cgi|modphp|apache2?|embed|embedded|fastcgi|litespeed|frankenphp)$`)
	modPHPRE     = regexp.MustCompile(`^(libapache2-mod-|apache2-mod_)`)
)

// feedNames are the names a distro's security data can list a package under: its own, its
// source package's, and its name without the SAPI ("php8.3" for "php8.3-fpm"). Data for
// another branch says nothing about it: Debian 12's lists php8.2, not php8.4.
func feedNames(p PHP) []string {
	names := []string{p.Name, modPHPRE.ReplaceAllString(sapiSuffixRE.ReplaceAllString(p.Name, ""), "")}
	_, query, _ := strings.Cut(p.PURL, "?")
	if q, err := url.ParseQuery(query); err == nil {
		src, _, _ := strings.Cut(q.Get("upstream"), "@")
		// rpm names the source package's file: php8-8.3.38-150700.3.30.1.src.rpm.
		if file, ok := strings.CutSuffix(src, ".src.rpm"); ok {
			parts := strings.Split(file, "-")
			src = ""
			if len(parts) > 2 {
				src = strings.Join(parts[:len(parts)-2], "-")
			}
		}
		if src != "" {
			names = append(names, src)
		}
	}
	return names
}

// feedLists reports whether a distro's security data for a CVE covers a package's own PHP
// branch, and the fixed versions it gives for it. The RHEL family calls every module
// stream's package "php", so there only a fix in the same branch counts: data for the
// 8.2 stream says nothing about 8.0.
func feedLists(st grypejson.FeedStatus, p PHP) (fixes []string, listed bool) {
	v, ok := phpver.Parse(p.Version)
	for _, name := range feedNames(p) {
		all, found := st[strings.ToLower(name)]
		if !found {
			continue
		}
		for _, f := range all {
			if fv, parsed := phpver.Parse(f); ok && parsed && fv.Branch() == v.Branch() && !slices.Contains(fixes, f) {
				fixes = append(fixes, f)
			}
		}
		// "php8.3" and "php83" name their branch; "php" and "php8" don't.
		listed = listed || len(fixes) > 0 || branchNameRE.MatchString(name)
	}
	return fixes, listed
}

// moduleRE finds a module build in an rpm release. AlmaLinux and Rocky number theirs
// apart from Red Hat's, whose data covers them.
var moduleRE = regexp.MustCompile(`\.module[+_].*$`)

// seriesRE splits a distro's package version into its PHP version and the parts of its
// release that name the distro release the build belongs to: "el9" and "9" in
// "8.0.30-8.el9_9.2", "module" for a module's build.
var seriesRE = regexp.MustCompile(`^(?:\d+:)?([^-]+)-(?:\d+\.(module)?[+_.]?(el\d+)(?:[_.](\d+))?.*|.*)$`)

// sameSeries reports whether a build can be of the same series as a distro's fixed one:
// the same epoch and, for the same PHP version, the same spelling of it, the same EL
// release, a module like it or not, and Ubuntu's name in the same place. A rebuild by
// someone else ("8.1.2+custom-1ubuntu1", "8.0.30-42.el9") numbers its releases apart.
func sameSeries(p PHP, fix string) bool {
	a, b := seriesRE.FindStringSubmatch(p.Version), seriesRE.FindStringSubmatch(fix)
	x, ok1 := phpver.Parse(p.Version)
	y, ok2 := phpver.Parse(fix)
	if a == nil || b == nil || !ok1 || !ok2 || pkgver.CompareEpoch(p.Version, fix) != 0 || a[2] != b[2] || a[3] != b[3] {
		return false
	}
	if line := ubuntuLineRE.FindString(fix); line != "" && (!ubuntuRE.MatchString(p.Version) || !strings.HasPrefix(p.Version, line)) {
		return false
	}
	// An older minor release's build says nothing about a later one's fix.
	minor, _ := strconv.Atoi(a[4])
	if fixed, err := strconv.Atoi(b[4]); err == nil && a[4] != "" && minor < fixed {
		return false
	}
	if p.Type == "rpm" && b[3] != "" && b[2] == "" && b[4] != "" && a[4] == "" {
		return false // an update names its minor release: "8.el9_8.1", not "42.el9"
	}
	return x.Triple() != y.Triple() || a[1] == b[1]
}

// ubuntuLineRE finds what every Ubuntu update of a package keeps, "8.1.2-1ubuntu2." in
// "8.1.2-1ubuntu2.29".
var ubuntuLineRE = regexp.MustCompile(`^.*ubuntu(\d+\.)+`)

var ubuntuRE = regexp.MustCompile(`^[^-]+-\d+ubuntu\d+(\.\d+)*(\+esm\d+)?$`)

// reaches reports whether a package is at or above the fixed version its distro lists. Of
// several, the one for its own EL minor release counts, else the newest: an older minor
// release's extended support says nothing about a later one. Another unmarked rebuild
// that follows the distro's numbering can't be told apart.
func reaches(p PHP, fixes []string) bool {
	cmp := pkgCompare(p.Type)
	v, ok := phpver.Parse(p.Version)
	if cmp == nil || !ok {
		return false
	}
	need, own := "", false
	for _, fix := range fixes {
		a, b := seriesRE.FindStringSubmatch(p.Version), seriesRE.FindStringSubmatch(fix)
		same := a != nil && b != nil && a[4] != "" && a[3] == b[3] && a[4] == b[4]
		if need == "" || same && !own || same == own && cmp(fix, need) > 0 {
			need, own = fix, same
		}
	}
	f, ok := phpver.Parse(need)
	if !ok || phpver.Less(v.Triple(), f.Triple()) || !sameSeries(p, need) {
		return false
	}
	installed := p.Version
	if p.Type == "rpm" {
		installed, need = moduleRE.ReplaceAllString(installed, ""), moduleRE.ReplaceAllString(need, "")
	}
	return cmp(installed, need) >= 0
}

var branchNameRE = regexp.MustCompile(`\d\.?\d`)

// UploadDefault is the compiled default of session.upload_progress.enabled across the
// PHP builds that serve web traffic, or all of them when none does: "on" when one of
// them has it on. PHP's fix for CVE-2026-115560 turned it off, but a packager that
// backported the fix may have kept it on, so for a backport it is "unknown".
func UploadDefault(php []PHP) string {
	serving := false
	for _, p := range php {
		serving = serving || p.SAPI != "cli"
	}
	out := "off"
	for _, p := range php {
		if serving && p.SAPI == "cli" {
			continue
		}
		switch v, _ := ByVersion(p.Version, advisory.UploadProgressCVE); {
		case v == Fixed || v == NotAffected:
		case p.CVEs[advisory.UploadProgressCVE].Verdict.IsVulnerable(), p.Source == SourceUpstream && v.IsVulnerable():
			return "on"
		default:
			out = "unknown"
		}
	}
	return out
}

func inBackports(cve string) bool {
	a, _ := advisory.ByID(cve)
	return a.InBackports
}

// OutsideFPM corrects a setting that only FPM's pools turn off for an image that also has
// PHP serving without FPM.
func OutsideFPM(s phpini.Setting, php []PHP) phpini.Setting {
	for _, p := range php {
		if s.Effective == "off-in-fpm-pool" && p.SAPI != "cli" && p.SAPI != "fpm" {
			s.Effective = "on"
			s.Why = "turned off in every FPM pool, but this image also has PHP that serves without FPM"
		}
	}
	return s
}

func uploadNote(r Report) string {
	const setting = phpini.UploadProgress
	if v := r.Verdicts[advisory.UploadProgressCVE]; v.IsVulnerable() || v.IsUncertain() {
		return fmt.Sprintf("%s is on in this image. Until its PHP is fixed for %s, turn it off server-wide.", setting, advisory.UploadProgressCVE)
	}
	return fmt.Sprintf("%s is on in this image; fixed PHP turns it off by default. If you need it, everything that shares its sessions must use the same session.serialize_handler.", setting)
}

// behind returns the newest security release of an upstream build's branch when the
// build is older. A package can hold later fixes under an older version, so packages
// get no answer.
func behind(p PHP) string {
	v, ok := phpver.Parse(p.Version)
	if p.Source != SourceUpstream || !ok {
		return ""
	}
	newest, ok := advisory.Security[v.Branch()]
	if !ok || !phpver.Less(v.Triple(), newest) {
		return ""
	}
	return phpver.FormatTriple(newest)
}

func behindNote(php []PHP) string {
	var parts []string
	seen := map[string]bool{}
	for _, p := range php {
		if part := fmt.Sprintf("PHP %s is behind %s", p.Version, p.Behind); p.Behind != "" && !seen[part] {
			seen[part] = true
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("%s, a security release of %s that also fixes CVEs whichphp gives no verdict for.",
		strings.Join(parts, "; "), advisory.SecurityReleased.Format("January 2, 2006"))
}

// distroKey names a distro release the way packagers.csv does, for example "debian 10".
func distroKey(d syftjson.Distro) string {
	return strings.TrimSpace(d.ID + " " + advisory.NormalizeRelease(d.ID, d.VersionID))
}

// pkgCompare returns the version order of a package format, or nil for formats that
// packagers.csv doesn't cover.
func pkgCompare(typ string) func(a, b string) int {
	switch typ {
	case "deb":
		return pkgver.CompareDeb
	case "rpm":
		return pkgver.CompareRPM
	case "apk":
		return pkgver.CompareAPK
	}
	return nil
}

// pkgValid reports whether v is written in the package format's own syntax. Only apk
// rejects anything: apk-tools can't read a deb release such as "7.4.33-81" and compares
// two versions equal from the first character it can't read, so "7.4.33-1" would equal
// it. rpm and dpkg order every string.
func pkgValid(typ, v string) bool {
	return typ != "apk" || pkgver.ValidAPK(v)
}

// Rows of packagers.csv for a distro's own packages: from the distro itself, where its
// security data leaves out a CVE that its update for another one closed, and from
// packagers that extend a release's support after the distro's own ends, with
// builds that carry no marker of their own. Their packagers.csv rows are scoped to a
// distro release, and a build at or above the row's version can only have come from them.
var (
	distroExtenders = map[string]bool{"Freexian ELTS": true, "Ubuntu": true, "Red Hat": true}
	distroItself    = map[string]bool{"Ubuntu": true, "Red Hat": true}
)

// debianUpdateRE finds Debian's stable-update counter, "deb11u" in "7.4.33-1+deb11u14".
var debianUpdateRE = regexp.MustCompile(`deb\d+u`)

// sameDebianLine reports whether an installed version continues the same Debian package
// line as a fixed one: the same text up to the stable-update counter, "7.4.33-1+deb11u".
func sameDebianLine(installed, fixed string) bool {
	loc := debianUpdateRE.FindStringIndex(fixed)
	if loc == nil {
		return true
	}
	return strings.HasPrefix(strings.TrimPrefix(installed, "0:"), strings.TrimPrefix(fixed[:loc[1]], "0:"))
}

// extendedBackport finds the first fixed build of a distro package from a packager that
// extends the distro's support. A row applies only to versions in the same numbering
// and package format as its own: another repository's build of the branch, if it went
// unrecognized, could sort above the row and look fixed.
func extendedBackport(p PHP, cve, distro string) (advisory.Backport, bool) {
	v, ok := phpver.Parse(p.Version)
	cmp := pkgCompare(p.Type)
	if !ok || cmp == nil {
		return advisory.Backport{}, false
	}
	var first advisory.Backport
	found := false
	for _, b := range advisory.Backports {
		if !distroExtenders[b.Packager] || b.Distro != distro || b.Branch != v.Branch() || b.Fixed == "" || !b.Covers(cve) {
			continue
		}
		if distroItself[b.Packager] && !sameSeries(p, b.Fixed) {
			continue
		}
		if !sameDebianLine(p.Version, b.Fixed) || pkgver.CompareEpoch(p.Version, b.Fixed) > 0 || !pkgValid(p.Type, b.Fixed) {
			continue
		}
		if !found || cmp(b.Fixed, first.Fixed) < 0 {
			first, found = b, true
		}
	}
	return first, found
}

// elTagRE finds the EL dist tag in a release, "el8" in "2.el8.cloudlinux.1".
var elTagRE = regexp.MustCompile(`\.(el\d+)\.`)

// fixedFor returns a row's first fixed release for the installed version. A row can
// write the EL dist tag as "{el}" when the fix shows only after it: "2.el8.cloudlinux.1"
// is fixed and "2.el8.cloudlinux" isn't, and a row with a fixed tag would rank el9's
// unfixed build above el8's fixed one. A version without a tag can't be compared.
func fixedFor(row advisory.Backport, version string) (string, bool) {
	if !strings.Contains(row.Fixed, "{el}") {
		return row.Fixed, true
	}
	m := elTagRE.FindStringSubmatch(version)
	if m == nil {
		return "", false
	}
	return strings.ReplaceAll(row.Fixed, "{el}", m[1]), true
}

// Packagers whose builds of branches PHP still supports are upstream releases. The
// others, and all of them on end-of-life branches, backport fixes without changing the
// PHP version.
var rebasesSupported = map[string]bool{"Sury": true, "Remi": true, "cPanel": true, "GetPageSpeed": true, "GetPageSpeed SCL": true}

// byPackager judges a third-party build: by its upstream version where that settles it,
// otherwise by the packager's first fixed build in packagers.csv. builtBeforeFix says
// the image was created before the fixed releases, so it can't hold a backport either.
func byPackager(p PHP, cve, distro string, builtBeforeFix bool) (Verdict, string) {
	base, why := ByVersion(p.Version, cve)
	v, ok := phpver.Parse(p.Version)
	if !ok || base == Fixed || base == NotAffected && !inBackports(cve) {
		return base, fmt.Sprintf("%s build: %s", p.Provider, why)
	}
	b := v.Branch()
	cmp := packagerOrder(p.Provider, pkgCompare(p.Type))
	var first advisory.Backport
	found, exact, noFix := false, false, ""
	for _, row := range rowsFor(p.Provider, b, distro, cve) {
		if row.Fixed == "" {
			noFix = row.Source
			continue
		}
		fixed, ok := fixedFor(row, p.Version)
		same, sameBuild := sameLine(p, fixed)
		switch {
		case !ok || cmp == nil || !same || !sameDist(p.Version, fixed):
		// A build with a higher epoch than the row's comes from another line, or the row
		// lacks the epoch; either way the row doesn't order it.
		case pkgver.CompareEpoch(p.Version, fixed) > 0:
		// The row for the build's own distro build comes first, then the lowest.
		case !found || (sameBuild && !exact) || (sameBuild == exact && cmp(fixed, first.Fixed) < 0):
			row.Fixed = fixed
			first, found, exact = row, true, sameBuild
		}
	}
	switch {
	case base == NotAffected && !found:
		return base, fmt.Sprintf("%s build: %s", p.Provider, why)
	// Fixed only on the row's own distro build; another build of the same stream can
	// only show that a build is older.
	case found && exact && cmp(p.Version, first.Fixed) >= 0:
		return FixedByVendorBackport, fmt.Sprintf("version %s looks old, but %s backported the fix into %s and later builds (%s)",
			v, p.Provider, first.Fixed, first.Source)
	case found && cmp(p.Version, first.Fixed) < 0:
		return Vulnerable, fmt.Sprintf("%s's first PHP %d.%d build with the fix is %s; this build is older (%s)",
			p.Provider, b[0], b[1], first.Fixed, first.Source)
	case base == NotAffected:
		return NeedsVendorConfirmation, fmt.Sprintf("%s names %s for its PHP %d.%d builds, and whichphp can't tell whether this one has the fix (%s)", p.Provider, cve, b[0], b[1], first.Source)
	case noFix != "":
		return base, fmt.Sprintf("%s; %s published no fix for PHP %d.%d (%s)", why, p.Provider, b[0], b[1], noFix)
	case builtBeforeFix && base == VulnerableEOL:
		return base, fmt.Sprintf("%s; the image predates the fix, so it can't hold a %s backport either", why, p.Provider)
	case base == VulnerableEOL || !rebasesSupported[p.Provider]:
		return NeedsVendorConfirmation, fmt.Sprintf("%s backports fixes without changing the PHP version, and whichphp has no data on which of its PHP %d.%d builds fix %s; check the package changelog for the CVE ID",
			p.Provider, b[0], b[1], cve)
	}
	return base, fmt.Sprintf("%s ships upstream PHP %d.%d releases: %s", p.Provider, b[0], b[1], why)
}

// sclModRE matches the Apache module of a Software Collection, "php74-php".
var sclModRE = regexp.MustCompile(`^php\d+-php$`)

// sclRE matches a Software Collection's package name, "php74-php-cli".
var sclRE = regexp.MustCompile(`^php\d+-php`)

// distTagRE finds the dist tag in a package release: "el7" in "33.el7", "el9" in
// "8.el9_8.cloudlinux.2", "amzn2" in "40.amzn2". An EL8 module's "module_el8" isn't one.
var distTagRE = regexp.MustCompile(`(?:^|\.)(el\d+|amzn\d+|fc\d+)(?:[._]|$)`)

// sameDist reports whether a build has the dist tag of a row's fixed build, when the row
// names one. A packager that builds a branch for several distro releases numbers each
// on its own (GetPageSpeed's 7.0 is fixed from -43 on EL7 and from -49 on EL6), so its
// row for one release says nothing about another's builds.
func sameDist(installed, fixed string) bool {
	release := func(v string) string { return v[strings.LastIndexByte(v, '-')+1:] }
	m := distTagRE.FindStringSubmatch(release(fixed))
	if m == nil {
		return true
	}
	for _, t := range distTagRE.FindAllStringSubmatch(release(installed), -1) {
		if t[1] == m[1] {
			return true
		}
	}
	return false
}

// rowsFor returns the rows about a CVE for a packager's build. Rows for the build's distro release,
// "none" rows included, replace the general ones: the general rows describe other
// releases' builds.
func rowsFor(packager string, branch [2]int, distro, cve string) []advisory.Backport {
	var rows, scoped []advisory.Backport
	for _, r := range advisory.BackportsFor(packager, branch, distro) {
		if !r.Covers(cve) {
			continue
		}
		rows = append(rows, r)
		if r.Distro != "" {
			scoped = append(scoped, r)
		}
	}
	if len(scoped) > 0 {
		return scoped
	}
	return rows
}

// packagerOrder returns how a packager's builds sort. The builds of one line of a
// packager that marks its rebuilds differ in its own counter after the marker (then, on
// Alpine, in the apk revision), which alone orders them in any package format.
func packagerOrder(provider string, cmp func(a, b string) int) func(a, b string) int {
	l, ok := markedLines[provider]
	if !ok || cmp == nil {
		return cmp
	}
	return func(a, b string) int {
		ba, _ := l.parse(a)
		bb, _ := l.parse(b)
		if c := pkgver.CompareRPM(ba.counter, bb.counter); c != 0 {
			return c
		}
		return pkgver.CompareRPM(ba.revision, bb.revision)
	}
}

// tuxcareRE finds TuxCare's marker, which follows the release of the distro build it
// rebuilt: "5.4.16-48.el7.tuxcare.els21", "7.4.33-1+deb11u12+tuxcare.els2".
var tuxcareRE = regexp.MustCompile(`[.+]tuxcare\.`)

// A markedLine describes a packager that rebuilds a distro's own package and marks the
// build: the distro build it rebuilt comes before the marker, its own counter after it.
// Such a packager numbers the builds of each distro build on its own.
type markedLine struct {
	// build splits a version into the distro build ("base"), the counter's scheme
	// ("scheme"), the counter ("counter") and an apk revision ("rev"); a packager without
	// schemes or apk builds leaves those groups out.
	build *regexp.Regexp
	// rebuild finds what a rebuild of the same line changes in the distro build, and keep
	// is what of it stays: an EL8 module build, "+2709+673b459a" in
	// "1.module_el8.5.0+2709+673b459a".
	rebuild *regexp.Regexp
	keep    string
}

var markedLines = map[string]markedLine{
	// TuxCare: "5.4.16-48.el7.tuxcare.els21", "7.4.33-1+deb11u12+tuxcare.els2" and, on
	// Alpine, "8.2.16.tuxcare.els10-r0"; "ol.els" for Oracle Linux. It numbers each distro
	// release it extends on its own (CentOS 8.4 and 8.5, AlmaLinux 9.2 and 9.6), so a line
	// keeps its EL minor release and only an EL8 module build's "+2709+673b459a" changes.
	"TuxCare": {
		regexp.MustCompile(`^(?:0:)?(?P<base>.+)[.+]tuxcare\.(?P<scheme>(?:ol\.)?els)(?P<counter>\d+)(?:-r(?P<rev>\d+))?$`),
		regexp.MustCompile(`\+\d+\+[0-9a-f]+`), "",
	},
	// CloudLinux's system PHP: "1:8.0.30-8.el9_8.cloudlinux.2"; its first build of a
	// distro build has no counter, "1:8.0.30-1.module_el8.8.0+6722+42d2b711.cloudlinux".
	// It rebuilds a module stream for each new EL minor release and carries on the
	// counter (8.1.32-1's .cloudlinux.1 on el9.6.0, .cloudlinux.2 on el9.8.0), so the
	// minor release is part of the module build.
	"CloudLinux": {
		regexp.MustCompile(`^(?:0:)?(?P<base>.+)\.cloudlinux(?:\.(?P<counter>\d+))?$`),
		regexp.MustCompile(`(\.module_el\d+)[.\d]*\+\d+\+[0-9a-f]+`), "$1",
	},
}

// A lineBuild is a marked build split into its parts.
type lineBuild struct{ base, scheme, counter, revision string }

func (l markedLine) parse(v string) (lineBuild, bool) {
	m := l.build.FindStringSubmatch(v)
	if m == nil {
		return lineBuild{}, false
	}
	group := func(name string) string {
		if i := l.build.SubexpIndex(name); i >= 0 {
			return m[i]
		}
		return ""
	}
	return lineBuild{group("base"), group("scheme"), group("counter"), group("rev")}, true
}

// sameLine reports whether an installed build is on the line of a row's fixed build, and
// whether it is the same distro build. A packager that marks its rebuilds numbers each
// distro build on its own, and one distro key can cover several (CentOS 8.4 and 8.5,
// AlmaLinux 9.2 and 9.6), so its rows apply only to builds of the same distro build,
// less what a rebuild of the line changes. Such a build is on the line, but only the
// same distro build can show it fixed, in case two lines differ only there. A counter in
// another scheme, or with an apk revision where the row has none, can't be ordered. Any
// other packager's row must be written in the build's own package format.
func sameLine(p PHP, fixed string) (same, sameBuild bool) {
	l, marked := markedLines[p.Provider]
	if !marked {
		ok := pkgValid(p.Type, p.Version) && pkgValid(p.Type, fixed)
		return ok, ok
	}
	i, ok1 := l.parse(p.Version)
	f, ok2 := l.parse(fixed)
	if !ok1 || !ok2 || i.scheme != f.scheme || (i.revision == "") != (f.revision == "") {
		return false, false
	}
	if i.base == f.base {
		return true, true
	}
	return l.rebuild.ReplaceAllString(i.base, l.keep) == l.rebuild.ReplaceAllString(f.base, l.keep), false
}

func servingHint(entrypoint, cmd []string) string {
	s := strings.ToLower(strings.Join(append(append([]string{}, entrypoint...), cmd...), " ")) + " "
	if strings.TrimSpace(s) == "" {
		return ""
	}
	for _, h := range []struct{ pat, label string }{
		{"php-fpm", "php-fpm"}, {"apache2-foreground", "apache mod_php"}, {"httpd", "apache mod_php"},
		{"apache2", "apache mod_php"}, {"frankenphp", "frankenphp"}, {"rr ", "roadrunner"},
		{"/init", "supervised (s6)"}, {"supervisord", "supervised"}, {"php", "php cli or other"},
	} {
		if strings.Contains(s, h.pat) {
			return h.label
		}
	}
	return "unknown"
}

func supportLabel(s advisory.DistroSupport) string {
	switch s {
	case advisory.Supported:
		return "supported"
	case advisory.EndOfLife:
		return "end-of-life"
	}
	return "unknown"
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
