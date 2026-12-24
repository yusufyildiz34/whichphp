# Contributing to whichphp

Thank you for helping. whichphp is only useful if its verdicts can be trusted, so contributions follow a few rules.

## Ground rules

- **Defensive only.** No exploit code, payloads, proof-of-concept requests or instructions for attacking systems, in code, issues, tests or docs.
- **Evidence for every verdict.** A change that makes whichphp call something fixed or vulnerable needs a source: a vendor advisory, a package changelog, a distro security tracker or a reproducible test case. Blog and forum posts are welcome as pointers, but they are never the only basis for `FIXED`.
- **`UNKNOWN` beats a guess.** If the evidence isn't there, the right answer is `UNKNOWN` with a note about what's missing.
- **Never execute what you scan.** whichphp reads image layers and metadata. It doesn't run images or binaries, and it doesn't send traffic to anyone's servers.

## Good first contributions

- **Test cases** from real reports (see [testdata/cases](testdata/cases/README.md)).
- **Fixed-build data** for a packager whose fixes aren't in machine-readable feeds (see [Adding packager data](#adding-packager-data)). Include the source for each entry.
- **Images for the index.** Popular PHP images or tags that people pin.
- **Translations** of the [host page](docs/ask-your-host.md).

## Adding packager data

Packagers that backport fixes keep the old PHP version, so whichphp judges their builds by [`internal/advisory/packagers.csv`](internal/advisory/packagers.csv): per packager and PHP branch, the first package release with the fixes, or `none` where the packager said it published no fix. A row covers only the CVEs it names, `none` rows included, so a later CVE needs rows of its own. Without a row, a backporting packager's build of an end-of-life branch gets `NEEDS_VENDOR_CONFIRMATION` (or `VULNERABLE_EOL` when the image was created before the fix).

- **One row per packager, branch and distro release.** Leave `distro` empty unless the packager's releases differ by distro release (then write it as `debian 10`, `ubuntu 22.04`). Rows for apk builds always name their Alpine release (`alpine 3.23`), and only they are written as apk versions (`7.4.33-r13`).
- **The first fixed release, exactly as the package manager reports it,** with the epoch if the package has one (`1:7.4.33-31`, not `7.4.33-31`). A version without its epoch sorts below every version with one. Leave out the dist tag (`7.4.33-81`, not `7.4.33-81.el8`) unless the fix shows only after it; then write the tag as `{el}` (`1:8.2.34-2.{el}.cloudlinux.1`), and whichphp fills in the installed build's own. A packager that numbers each distro release apart and has no marker of its own, such as GetPageSpeed, is the exception: keep the dist tag (`7.0.33-43.el7`, `7.0.33-49.el6`), and the row applies only to builds that carry it.
- **The source is the packager's own statement:** an advisory, a changelog, a tracker entry or its repository metadata, and it must show the version and the CVE IDs. A pinned URL (a commit, an advisory ID) is better than a page that changes.
- **Name the build, not the meta package.** Packages that only pull PHP in can carry the CVE line in their changelog without containing PHP.
- **Add a test** in `internal/verdict/packager_test.go` with a real version string from the packager: one just below the row and one at it.

## Reporting a wrong verdict

Use the "Wrong verdict" issue template. Include the image reference and digest, the verdict whichphp gave, the verdict you expect, and your evidence.

## Naming third-party images

Before the public index or any post names a third-party image as vulnerable, we tell its maintainers. Please do the same in issues and pull requests: describe the problem first, and name the image once the maintainers have been told.

## Development and tests

whichphp needs Go 1.24 or later. Before you open a pull request, run:

```sh
gofmt -l .        # prints nothing when the code is formatted
go vet ./...
go test ./...     # CI adds -race, which on Linux and Windows needs cgo and a C compiler
```

On every pull request, CI also runs staticcheck, govulncheck, CodeQL, actionlint, shellcheck, zizmor and a short fuzzing pass over the parsers of untrusted input (Syft and Grype JSON, image references, registry headers, version strings, `php.ini` files, Kubernetes pod lists and ConfigMaps, `docker image inspect` output and the report files `whichphp diff` reads). Please get them all green. To fuzz a parser locally, for example: `go test ./internal/registry -run='^$' -fuzz=FuzzParseRef -fuzztime=1m`.

**Test policy:**

- New functionality in the Go code comes with tests in the Go test suite, and a bug fix comes with a test that fails without the fix.
- A change to a verdict rule also adds or updates a test case (see [testdata/cases](testdata/cases/README.md)).
- New code that parses data from images, SBOMs, Grype, registries or clusters gets a fuzz target, listed in the fuzz job in `.github/workflows/checks.yml`.

## Pull requests

- Keep each pull request focused on one change.
- Commits should explain *why*, not only *what*.

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
