# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [1.0.0rc1] - 2026-12-15

Release candidate for 1.0.0 (install with `pip install --pre`).

### Security

- Agent Cards were fetched following redirects (to `http://` or internal hosts). Redirects are refused:
  pin the final URL as `card_url`.
- `timeout` applied to each read, so a server sending one byte at a time held a check (and every
  tool call waiting for it) for minutes; it now limits the whole exchange.

### Added

- `IdentityGate.start()` / `stop()` (and `background_refresh = true` in `[identity]`): peers are checked
  in a background thread and tool calls only read the cache, so an async server never waits for the
  network. A result older than twice `max_age` counts as failed (`stale`), a peer not checked yet as
  `pending`.
- `IdentityGate.reload()` reads `known_agents.json` again; peers added later no longer raise `KeyError`.

### Fixed

- Any error while checking a peer (for example `http.client.IncompleteRead`) is a cached failure; such
  errors used to escape and the network was contacted on every call.
- `known_agents.json` is written atomically.
- A `wss://` peer pinned only by its card hash (no `card_url`) could never verify: the card URL kept
  the `wss` scheme. It is now read over `https://` from the same host.

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README. SECURITY.md: the previous minor release also gets security fixes for six months; deprecation and Python support rules are written down. Reason codes are part of the API.

## [0.1.0] - 2026-12-14

### Added

- `known_agents.json` with TLS public-key pins (`sha256//<base64>`, the `curl --pinnedpubkey` format) and A2A
  Agent Card hashes per MCP server or agent, and the tool names each provides.
- `agent-card-verify pin | add | check | list | remove`.
- `IdentityGate` for tooljigi (`[identity]` section): hides and denies tools of peers whose key or card changed
  or that cannot be reached, with cached results (`max_age`, `retry_after`).
- Standalone `refresh()`, `status()`, `filter()`; a standard-library DER parser for the public key.

[Unreleased]: https://github.com/DavidLeeeee/agent-card-verify/compare/v1.0.0rc1...HEAD
[1.0.0rc1]: https://github.com/DavidLeeeee/agent-card-verify/compare/v0.1.0...v1.0.0rc1
[0.1.0]: https://github.com/DavidLeeeee/agent-card-verify/releases/tag/v0.1.0
