# Contributing

Thanks for helping Rust MCP servers get listed first time. This is a small, focused, read-only tool; contributions that keep it that way are the most welcome.

## The filter

> **A check earns its place only if the registry would reject (or mislist) the server without it.**

Rules that follow from it:

- **Ported, not guessed.** Each check follows the registry's own code, with the file it was ported from named in the README. A weekly job (`registry-drift.yml`) flags any change upstream; a change there means updating the port, not inventing a rule.
- **Read-only.** It reads crates.io, the registry, the GitHub users API and, for a domain namespace, DNS and `/.well-known/mcp-registry-auth`. It never publishes, writes or needs keys (see [SECURITY.md](SECURITY.md)).
- **FAIL means the registry says no.** Anything the registry accepts but is likely a mistake is a WARN, not a FAIL.
- **Nothing a release offered is taken away.** Removing a check or a platform is a discussion first.

## Develop

Rust 1.88 or later.

```bash
cargo build
cargo run -- server.json      # run every check on a server.json
cargo run                     # serve MCP over stdio
```

## Test

```bash
cargo test
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --check
```

## License

By contributing you agree that your contributions are licensed under the MIT License, the same license that covers this project.
