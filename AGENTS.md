Use README.md files to understand program intent and structure. This is a fork
gloauth, renamed from a fork of glauth/glauth and developed as its own software: changes aren't meant to go
back upstream. Upstream changes can still be merged in when they're useful, so prefer
changes that don't needlessly rewrite upstream code.

The Go module is in `v3/` (module `github.com/wrouesnel/gloauth/v3`). The repository
root holds a separate module for the build system (`magefile.go`), joined by
`go.work`.

Build without CGO. Only the `pam` backend needs cgo, behind the `pam` build tag.

Backends live in `v3/pkg/backends/<name>`, register themselves by datastore name
from `init()`, and are imported by `v3/pkg/backends/all`.

The OpenID Connect provider is `v3/pkg/idp`, built on `github.com/zitadel/oidc/v3`'s
`op` package. It signs users in by binding to LDAP as them, and trusts any client ID
that is a host name under its domain, sending tokens only to that host.

## Build commands

Run all build commands from the repository root. `go run mage.go -l` lists every target.

* `go run mage.go binary` - build for the current platform into `bin/` and symlink it
  as `./gloauth`. Set `GO_BUILD_TAGS=pam` to include the PAM backend (needs cgo and libpam).
* `go run mage.go test` - run the tests, including the integration tests in `v3/*_test.go`,
  which need `ldapsearch`. They run a coverage-instrumented build of the binary
  (`bin/cover/gloauth`), and stop it with SIGTERM so it writes its coverage, which
  `.coverage/gloauth-binary.out` holds beside the packages' profiles. `go run mage.go
  coverage` merges them.
* `go run mage.go browserTest` - sign in to the OIDC provider with real Chromium and
  Firefox (Playwright, `e2e/browser/signin.mjs`). Go's test client sends no Origin or
  Sec-Fetch-* headers, ignores SameSite and runs no page scripts, so only this catches
  forms refused by browsers, cookies they leave off, or scripts the CSP blocks. It needs
  Node.js and Playwright's browsers: run it in `mcr.microsoft.com/playwright` (the
  version in `e2e/browser/package.json`) with Go available and `--network host`.
* `go run mage.go lint` - run golangci-lint (configured by `.golangci.yml`).
* `go run mage.go style` - check formatting. `go run mage.go fmt` fixes it.

`lint` and `style` only report problems in code changed since `lintBaseRev` in
`magefile.go`, the commit that moved the module to `v3/` for the rename, so the lint
debt inherited from upstream doesn't fail CI. Upstream code merged in later is new
to it, so fix what lint reports in it, or move `lintBaseRev` to the merge.

CI runs `style`, `lint`, `vulncheck`, `test`, `coverageCheck`, `browserTest` and
`binary`, all of which must pass. `coverageCheck` checks the profiles `test` wrote, so
run `test` first. CI's tests build in the `pam` backend and run with the race
detector (`GO_BUILD_TAGS=pam TEST_RACE=1`), and the mysql and postgres tests use
live servers named by `GLOAUTH_TEST_MYSQL_DSN` and `GLOAUTH_TEST_POSTGRES_DSN`,
skipping without them.

Every statement must be covered by tests: `go run mage.go coverageCheck` fails
otherwise. A block that truly can't be reached gets a `// coverage:ignore: <reason>`
comment on its first line or the brace line above it. Every bug fix is tested
break-fix: first a commit with a test that fails on the current code, quoting the
failure, then a commit with the fix.

## Releases and versions

Releases are tagged `v<semver>`, from `v3.0.0`; pushing such a tag builds release
archives and a container image. The version stamped into binaries is the tag, e.g.
`v3.0.0`, or `v3.0.0-3-gabc1234` between releases. Upstream's `v1.*`, `v2.*` and
`GLAuth-v*` tags are ignored. This fork's releases before the rename were tagged
`wrouesnel-v2.x`.

Keep names that deployments from before the rename depend on working: the
`glauth_session` cookie, the `glauth-oidc` key derivation label, the `glauth` PAM
service, the `glauth` syslog tag, metric names and config file names.
