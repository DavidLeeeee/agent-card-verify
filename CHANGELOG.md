# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- `known_agents.json` with TLS public-key pins (`sha256//<base64>`, the `curl --pinnedpubkey` format) and A2A
  Agent Card hashes per MCP server or agent, and the tool names each provides.
- `agent-card-verify pin | add | check | list | remove`.
- `IdentityGate` for tooljigi (`[identity]` section): hides and denies tools of peers whose key or card changed
  or that cannot be reached, with cached results (`max_age`, `retry_after`).
- Standalone `refresh()`, `status()`, `filter()`; a standard-library DER parser for the public key.

[Unreleased]: https://github.com/DavidLeeeee/agent-card-verify/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/DavidLeeeee/agent-card-verify/releases/tag/v0.1.0
