# Changelog

## 0.4.0 (2026-12-29)

Checks a GitHub account's name the way the registry does: exact capitals for a new server name, and room for a renamed account's listed ones.

Back in step with the registry's `main` at `6bcae69` (was `5e7f5d0` in 0.3.0). A minor release because verdicts change: a new name with the wrong capitals now fails (the registry refuses it too), and a listed name whose GitHub account is gone now warns instead of failing.

- **Renamed GitHub accounts** (`github_namespace.go`): since registry v1.8.47, the owner of a renamed account can publish new versions of an exact name that's already listed, once the registry has matched the account's ID. `check_name` failed those names because GitHub no longer has the old account; it now warns and says to log in again. A name that isn't listed still fails, and so does one whose listing couldn't be checked.
- **Capitals in the account name** (`jwt.go`): the registry matches them exactly, GitHub's lookup doesn't. `io.github.wolfe-jam/...` for the account `Wolfe-Jam` raised nothing; a new name now fails, with the right spelling, and a listed one warns.
- **Withdrawn listings** count as listed: the registry still holds their name and versions.
- The registry's other changes need nothing here: logins now carry the account's ID, and new limits on how many URLs a remote's `{variables}` expand to are part of the remote checks, which Preflight doesn't do and says so.

## 0.3.0 (2026-12-11)

Checks websiteUrl the way the registry does, and requires a package, remote or websiteUrl, as the registry now does.

Back in step with the registry's `main` at `5e7f5d0` (was `0a04a16`). A minor release because verdicts change: some websiteUrls that passed 0.2.5 now fail (the registry rejects them too), a server.json with only a websiteUrl now passes, init placeholder text outside a package identifier now warns instead of failing, and a `$schema` version the registry doesn't ship or a malformed transport URL now fails.

- **websiteUrl** (`validators.go`): checked as the registry checks it, including the parts of Go's `url.Parse` it relies on (escapes in host, userinfo, path and fragment but not the query; ports; host and userinfo characters; control characters; bracketed IPv6), then absolute, `https`, a host (`https:example.com` has none, the registry's new `website-url-missing-host`), and none of `" ' < >`, spaces or line breaks. A websiteUrl that isn't a string fails. Compared with Go's own `url.Parse` on 141,928 URLs: the same verdict on every one.
- **A package, a remote or a websiteUrl** (`ValidateSubmission`, `missing-install-option`): the registry now requires one of the three. A server with only a valid websiteUrl passes; with none of them, the failure says so in the registry's words.
- **Tokens** (`auth/github_at.go`): the registry now accepts a `--token` only if it's a personal access token (`ghp_…` or `github_pat_…`) or came from `mcp-publisher login github`. Others, such as the `gho_` token `gh auth token` prints, are refused. The organization guidance says so.
- **Placeholders** (`checks.rs`): text that `mcp-publisher init` writes, such as `YOUR_API_KEY`, is now a WARN, not a FAIL, as the README has always said: the registry accepts it in descriptions, environment variable names and headers. In a package identifier (`@your-org/your-package`) it still fails, with the reason: the registry looks the package up at publish and won't find it. A name in the example namespace (`com.example/`) still fails.
- **`$schema` version** (`schema.go` `loadSchemaByVersion`): the version in the URL must be one the registry ships (2025-07-09 to 2025-12-11 at this pin); `draft` or a future date now fails, as at publish. The weekly drift check now watches the registry's schema folder.
- **Package transport URLs** (`utils.go` `IsValidURL`): parsed with the same port of Go's `url.Parse` as websiteUrl, not the `url` crate, so preflight and the registry agree on malformed URLs (`http:example.com`, a backslash, a bad `%` escape, a trailing newline) and on URLs Go accepts (a port above 65535, a dotted host such as `256.1.1.1`).
- Dependencies: `serde_json` 1.0.157, for RUSTSEC-2026-0649 and -0650 (#40); `serde` 1.0.230 and `pin-project-lite` 0.2.19 (the locked versions were yanked).

## 0.2.5 (2026-12-02)

Back in step with the registry's `main` at `0a04a16` (was `115f852`): the checks every publish runs before any lookup, and the namespace domains it refuses.

- **Size limits** (`submission_size.go`): `server.json` over 128 KiB, any one string over 4 KiB (in a package, its transport, arguments, environment variables, headers, variables and choices, and in remotes) and a publisher `_meta` over 4 KiB are refused, with the path and size, never the value. The file is measured as written; the registry measures its typed copy (unknown fields dropped, required fields written even when left out, some numbers written longer), so very near a limit the two counts can differ.
- **`.` and `..`** as a package identifier, or as the version of an npm, PyPI, NuGet or cargo package, are refused (`package.go`): they'd stay dot segments in the registry's lookup URL.
- **At most 16 distinct packages** per server version (`package.go`, keyed as the registry keys them: type, base URL, identifier, version, hash).
- **Namespace domains** ending in `localhost`, `internal`, `local` or `home.arpa` are refused for the DNS and HTTP login (`common.go`), as are the special-purpose address ranges the registry added to the HTTP key fetch (`http.go`, #34).
- The registry's own test cases for the size limits and the ownership cap run here too. Not ported, on purpose: remote URL checks (`remote_url.go`: Preflight doesn't check remotes) and the OSV malware check (a live lookup whose effect depends on the registry's configuration). `.github/registry-port.txt` and the README say so, and each remote now gets an INFO line saying it isn't checked.
- Dependencies: `rmcp` 3.12.0 (was 3.9.0), `hickory-resolver` 0.26.4, `anyhow` 1.0.105, `regex` 1.13.2 (#37). CI actions: `cargo-deny-action` 2.1.4, `install-action` 2.90.10 (#36).

## 0.2.4 (2026-11-28)

A dependency security fix: `url` 2.5.9.

- `url` 2.5.9 (was 2.5.8), for RUSTSEC-2026-0592: `Url::origin()` overflowed the stack on deeply nested `blob:` URLs. Preflight's own code doesn't call `origin()`; `url` comes in through `reqwest` and `hickory`. `form_urlencoded` 1.2.3 comes with it.
- `chrono` is unmaintained (RUSTSEC-2026-0543) and has no safe upgrade. It comes in through `rmcp` 3.x, not used directly, so `deny.toml` lists the advisory with that reason; to be reviewed when `rmcp` drops it. The dependency check passes again.
- README: badges and a GitHub Actions step for your release workflow (after `cargo publish`, before `mcp-publisher publish`). The repo has a CONTRIBUTING.md and issue templates.
- Not re-checked against the registry's latest. The weekly check found `internal/validators/validators.go` changed after `115f852` (size limits on publish and edit, private hosts refused in remote URLs, an OSV malware check, a refactor). Those are for the next release; this one changes no check.

## 0.2.3 (2026-11-14)

Back in step with the registry: every published key counts, and a temporary failure fetching the HTTP key is tried once more.

- The namespace login reads every `v=MCPv1` record in the HTTP key file or in one DNS TXT string, not just the first, as the registry does since registry#1849. A record that doesn't parse, left in front of a good one, made Preflight say FAIL for a domain the registry accepts. With a valid old key in front, Preflight said PASS but listed only the old key's fingerprint; it now lists every key. Several records that all fail now give "no valid MCP public key found", as the registry does, in place of the first record's error.
- The HTTP key fetch is tried once more after a temporary failure (no connection, a timeout, a cut-off response, HTTP 408, 429 or 5xx), half a second later and within 15 seconds in all, as the registry does since registry#1847. A failure says how many attempts were made. A redirect, another status, an oversized response, a private address or a certificate that doesn't verify still fails at once. One difference: a lookup that fails is tried again even when the name doesn't exist, which the registry doesn't retry; the verdict is the same.
- Checked against the registry's `main` at `115f852` (was `c9fe19b`). Its cargo validator now asks crates.io on a 404 as well as a 403, as Preflight has since 0.2.1; no change here.

## 0.2.2 (2026-11-13)

The crates.io, registry and business card descriptions name the namespace login, and every release platform is now tested.

- The crate description (the line under the title on crates.io), the MCP Registry description (`server.json`), the business card (`agent.fafa`, also its `check_name` entry) and the `preflight` tool's MCP description name the namespace login check, new in 0.2.0, which they had left out. The crate's homepage is now its own write-up, https://wolfejam.dev/blog/rust-mcp-preflight.
- CI runs the tests on every runner the release builds on: Windows, macOS (Apple silicon and Intel) and Linux ARM, as well as x86_64 Linux, which already ran them. The first Windows run found that the README tests didn't read a Windows checkout (CRLF line endings); fixed in the tests, nothing in Preflight changes. Every CI checkout now drops the git credentials, and the test job stops after 30 minutes.
- CI checks every workflow with actionlint and shellcheck (prebuilt, pinned by version and SHA-256), so mistakes in the release, weekly and by-hand workflows (expressions, permissions, action inputs, events, the shell in each `run:` step) fail CI before they merge, not when they first run. The `Live` workflow checks out without keeping git credentials, like the others.
- Dependabot opens update PRs for the Cargo dependencies and the GitHub Actions: minor and patch updates grouped once a month, a major update on its own, and nothing newer than 5 days. A person finishes each PR (a Cargo update usually needs `THIRD-PARTY-LICENSES.md` regenerated). The actions used only by the release workflow stay by-hand updates. The licence and dependency checks are now required before a merge, and Dependabot security updates are on.
- `base64` 0.23.1 (was 0.22.1), which decodes the namespace login keys; the key tests pass unchanged. `actions/checkout` v7 in every workflow (it blocks checking out fork pull requests under `pull_request_target` and `workflow_run`, which no workflow here uses).

## 0.2.1 (2026-11-12)

Release hardening: signed binaries, licence notices, a dependency audit, and the not-found message back after a crates.io change.

- `THIRD-PARTY-LICENSES.md`: the licence and copyright notice of every crate built into the release binaries (the five release targets; dev and build dependencies left out), generated by `cargo about` from `Cargo.lock`. The `Dependencies` workflow also fails if a crate would get the generic MIT template instead of its own notice. Each release archive carries it next to `LICENSE`. The `Dependencies` workflow fails if it no longer matches `Cargo.lock`.
- A crate version that isn't on crates.io is reported as "not found on crates.io: cargo publish first, then list" again, and a version published without a README as "exists on crates.io, but its rendered README couldn't be retrieved", with what to do. Since 2026-11-11, `static.crates.io` answers 404 instead of 403 for both (a version that doesn't exist, or one with no README), and Preflight, like the registry's validator, asked crates.io which it was only on a 403, so both fell back to "rendered README fetch failed (404)". It now asks on a 404 too. The verdict was right either way (FAIL). A local run of the live tests caught the change the same day. The "exists" message now also says to wait a minute and run again if you just published.
- `rmcp` 3.9.0 (was 3.8.0), for RUSTSEC-2026-0462 (unbounded response bodies in rmcp's Streamable HTTP clients). Preflight wasn't affected: it uses rmcp as a stdio server and doesn't build the HTTP client features. rmcp 3.9.0 adds `sha2` to the lockfile. The new dependency check found it on its first run.
- Release binaries carry signed build provenance: each archive the release workflow attaches, and the binary inside it, gets a GitHub attestation (Sigstore). `gh attestation verify <file> --repo Wolfe-Jam/rust-mcp-preflight --source-ref refs/tags/v<version> --signer-workflow Wolfe-Jam/rust-mcp-preflight/.github/workflows/release.yml` shows it was built by this repository's release workflow from that tag. The workflow is two jobs: the build has a read-only token and nothing that can sign; a separate publish job, which runs no project code, attests and uploads. A rebuild by hand must be started from the tag (`gh workflow run release.yml --ref v<version>`), so its attestation names the tag too. It runs the tag's own workflow, so it recovers from a temporary failure; a retired runner image or a toolchain change needs a new patch release. Tags before 0.2.1 rebuild with the old form (`gh workflow run release.yml --ref v0.2.0 -f tag=v0.2.0`) and have no attestation. Publish attests only the archive and the binary, by exact name, and stops if the artifact holds anything else or its `.sha256` doesn't describe the archive. An asset already attached is left as it is and gets no new attestation (a rebuild isn't byte-identical); if only one of an archive and its `.sha256` is attached, the run stops and says so. One run per tag at a time.
- Dependency check: the `Dependencies` workflow runs `cargo deny check` (`deny.toml`) on every pull request and push to `main`, and every Monday: any RustSec advisory (including unmaintained and unsound), a licence outside the list (MIT, Apache-2.0, ISC, BSD-3-Clause, Unicode-3.0, CDLA-Permissive-2.0), a source other than crates.io, or a wildcard version fails it.
- Registry drift check: the `Registry drift` workflow (Mondays, and by hand) compares each registry file Preflight ports at the commit it was checked against, `c9fe19b`, with the registry's `main`, and checks that registry issue #1468 (which the org guidance names) is still open. `.github/registry-port.txt` is the one place the pin and the 14 files live: the cargo and `mcp-name` validators, `validators.go`, `schema.go`, `utils.go`, the auth handlers, `jwt.go`, the publisher's GitHub login and `init`, and the authentication docs page. Exit 1 names each file that changed, moved or is listed wrong (with the compare link) and a closed issue; exit 2 means it couldn't check (a malformed list, or GitHub unreachable), never a silent pass. Shown to fail against an older commit (`04623ed`: 10 files changed), on a listed path that doesn't exist, on an empty list and on a closed issue.
- Live integration tests (`tests/live.rs`): the built binary, through the CLI and over MCP stdio, against crates.io, the MCP Registry, the GitHub users API, DNS and HTTPS. Fixtures that don't change: published crate versions (final on crates.io) and `example.com` (reserved, RFC 2606). Ignored by default, so `cargo test` stays offline; `cargo test --locked --test live -- --include-ignored` runs them with the offline one, and the `Live` workflow runs them every Monday and by hand (15-minute limit). When DNS can't be read, the two namespace tests run again up to twice, as Preflight's own message says to. Every test was shown to fail with the behaviour it checks broken (7 mutations: the README matcher both ways, a 404 crate version, DNS keys ignored, a missing key reported as INFO, the org guidance without the OIDC command, a tool not read-only).

## 0.2.0 (2026-11-07)

The namespace login check: for a domain namespace, is the key published where the registry will look, and will it accept it?

- `check_name` (and `preflight`) checks a domain namespace (`com.example/...`) the way `mcp-publisher login dns` and `login http` are verified: a `v=MCPv1; k=<ed25519|ecdsap384>; p=<key>` record as a TXT record at the apex of the domain or a parent domain (DNS covers subdomains), or at `https://<domain>/.well-known/mcp-registry-auth` (that exact domain, public addresses only, `Accept: text/plain`, no redirects, at most 4096 bytes). Keys are parsed as the registry parses them (Ed25519 32 bytes; P-384 49 bytes, compressed, on the curve; Go's whitespace and base64 rules). A record under `_mcp-auth.` or `_mcp-registry.` is named. Each key's fingerprint is printed, to compare when a signature doesn't verify. Ported from the registry's `internal/api/handlers/v0/auth` (`common.go`, `dns.go`, `http.go`).
- A problem with one method fails the check only when no method proves the namespace: a working DNS login next to a redirecting HTTP endpoint is Ready, with the HTTP problem as information. When DNS can't be read (no network, a timeout, SERVFAIL, or an answer with no SOA from a filtering resolver), the check still fails, never "Ready": it says the login wasn't checked, gives every reason, and says to run again.
- New dependencies: `hickory-resolver` (DNS through the system resolver, no third party), `p384` (the P-384 point check), `base64`.
- Checked live on 2026-11-06 against servers published under domain namespaces in the MCP Registry, comparing each with what the registry decides. Two independent reviews ran 19 and 11 more; every result matched. A listed server can lose its key later (`net.agri-ja` now answers HTTP 402), and Preflight then says so.
- The key fetch matches the registry's: it refuses private and loopback addresses, connects only to the addresses it checked (ignoring proxy settings, which would resolve the domain past that check), sends `Accept: text/plain`, and has one 10-second budget with 3 seconds per address. Text from someone else's record is printed escaped and short, and network errors include their cause.

- The GitHub organization warning names the two ways to publish an org server today, with the exact commands: GitHub Actions (`mcp-publisher login github-oidc`) or a token (`mcp-publisher login github --token <TOKEN>`; classic: read:org, fine-grained: Organization > Members > Read-only), and links the registry's authentication page. When GitHub can't be reached, the warning gives the same paths. From the registry's own docs (authentication.mdx) and code (github_oidc.go grants `io.github.<repository_owner>/*`).

## 0.1.3 (2026-11-06)

Setup for more MCP clients, and a README without the sales line.

- README: setup for goose (`--with-extension` and `config.yaml`), VS Code (`code --add-mcp` and `.vscode/mcp.json`) and Cursor (`mcp.json`), each from that client's own documentation, next to Claude Code.
- Tests: the README's client snippets must parse and start `rust-mcp-preflight` over stdio, so a copied config can't drift from the binary.
- README: links the registry validator it ports (`internal/validators/registries/cargo.go`); the registry's validators are unchanged since the port (checked 2026-11-06). The footer is "More about me and my work"; the business card badge moves there.
- LICENSE: copyright holder "James Wolfe".

## 0.1.2 (2026-11-04)

Prebuilt binaries, and the duplicate and over-broad messages from the 0.1.0 review (N5).

- Prebuilt binaries: publishing a GitHub release builds Linux (x86_64, aarch64), macOS (x86_64, aarch64) and Windows (x86_64) binaries and attaches them, each with a SHA-256 file. `cargo binstall rust-mcp-preflight` downloads one in seconds instead of compiling for minutes (`[package.metadata.binstall]`).
- A placeholder inside a longer one that also matched is reported once, as the longer one: `@YOUR_USERNAME/YOUR_REPO` no longer also reports `YOUR_USERNAME`. It still does when `YOUR_USERNAME` also appears on its own.
- `com.example/` is a placeholder only at the start of `name`, so `telecom.example/` elsewhere in the file no longer trips it.
- An invalid name is reported once by `preflight` (it has been since 0.1.0; now a test holds it there).
- README: install with `cargo binstall` first, then `cargo install`, then the release assets.

## 0.1.1 (2026-11-01)

Fixes from the 0.1.0 reviews and the first cold install.

- The README is read up to 5 MiB and no further, as the registry's `io.LimitReader` does (0.1.0 downloaded all of it, then cut).
- The name check follows the registry's search pages, so a listed name past the first page is no longer reported as "isn't listed yet". An unreadable answer now warns instead of passing.
- MCP: a result with a FAIL has `isError` set, like the CLI's exit 1.
- `--help` lists the exit codes: 0 ready, 1 any FAIL, 2 the file can't be read.
- CI runs clippy and the tests on Rust 1.88 (the MSRV), not only a build.
- crates.io's Documentation link points to the README: docs.rs builds libraries only, and this crate is a binary.
- README: the install note (the first install compiles for a few minutes), the exit codes, and a business card (`agent.fafa`).

## 0.1.0 (2026-11-01)

First release.

- `preflight`: every check on a server.json, from its text.
- `check_server_json`: the registry's rules for cargo packages, plus leftover `mcp-publisher init` placeholders.
- `check_readme`: the `mcp-name:` line in the README crates.io serves for an exact crate version, matched the way the registry matches it.
- `check_name`: the name's pattern, whether it's listed, and which login its namespace needs.
- CLI: `rust-mcp-preflight server.json` runs every check and exits 1 on any failure.

Before the first publish, two independent reviews (2026-11-01) were checked against the registry's source and fixed:
- A README that couldn't be checked (crates.io 429/5xx, a read error, an inconclusive 403) is now a failure, not a warning: the result is never "Ready" on a README it didn't see.
- A 403 is reported the way the registry's validator does: the version exists but the README couldn't be retrieved, the version isn't on crates.io, or crates.io couldn't be reached.
- Server names follow the rules publish applies (each side at least two characters, starting and ending with a letter or digit), not the looser schema pattern.
- Transports follow the registry: stdio without a url; streamable-http and sse with a valid http(s) url whose {variables} the package declares; other types fail.
- `latest` and version ranges fail; a cargo version that isn't an exact crate version warns.
- An empty `fileSha256` or `registryBaseUrl` is treated as the registry treats it.
- If GitHub's API can't be reached, the organization check says it wasn't checked instead of assuming a personal account.
- Redirects are followed only on the default https port.
- Near-miss `mcp-name:` values are listed only when spaced as the registry's token is.
- `$schema` is required and must be a registry schema URL (as the registry's validateServerJSONSchema).
- Every package type gets the registry's shared rules (version, transport, no spaces in the identifier), not only cargo.
- The version-range patterns match Go's whitespace exactly (no vertical tab).
- An `mcp-name:` with no space or several spaces is named, with the count.
- The crate ships only what it needs (`include`).
