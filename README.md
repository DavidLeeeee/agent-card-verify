# agent-card-verify

**known_hosts for AI agents.** Pin who provides your tools: the TLS public key of each MCP server and the Agent Card of each A2A agent. When a key or card changes, or the peer cannot be reached, its tools are hidden and blocked until a person reviews and re-pins. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/agent-card-verify)](https://pypi.org/project/agent-card-verify/)
[![Python](https://img.shields.io/pypi/pyversions/agent-card-verify)](https://pypi.org/project/agent-card-verify/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install agent-card-verify
```

Part of the [tooljigi](https://github.com/DavidLeeeee/tooljigi) family; works on its own.

## Quick start

```bash
agent-card-verify pin https://mcp.github.example/mcp            # like ssh-keyscan
# tls  sha256//5hOyOzZ096L7CMf3z05D4HFv9fslLljyCSgFNcSRmCo=

agent-card-verify add github https://mcp.github.example/mcp --tools "github_*"
agent-card-verify add billing https://billing.example/a2a --tools ask_billing --card
agent-card-verify check                                           # in CI or cron: exit 1 on any change
agent-card-verify list
```

`add` pins what the peer presents **now** (trust on first use): run it when you know the peer is genuine, and commit `known_agents.json`.

```python
from agent_card_verify import IdentityGate

identity = IdentityGate("known_agents.json")
identity.start()                       # check every peer now, then again in the background
tools = identity.filter(tools)         # drops tools whose provider fails its pins
# after `agent-card-verify add NAME URL --replace`: identity.reload()
```

## What is pinned

| Pin | Format | Survives |
| --- | --- | --- |
| TLS public key (SPKI) | `sha256//<base64>`, the same as `curl --pinnedpubkey` | certificate renewal with the same key |
| A2A Agent Card | `sha256:<hex>` of the card's canonical JSON, from `/.well-known/agent-card.json` | nothing: any change to the card (skills, endpoints) needs a re-pin |

Normal certificate validation still applies. For a self-signed internal server use `--no-chain` (the pin becomes the only check) or `--cafile your-ca.pem`. Several pins per peer are allowed: add the next key's pin before you rotate.

## With tooljigi

```toml
# tooljigi.toml
[identity]
known_agents = "known_agents.json"
max_age = 3600        # seconds a good result is trusted
retry_after = 60      # seconds before a failed peer is tried again
on_unknown = "allow"  # tools no peer provides (your local tools): "allow" or "deny"
background_refresh = true   # re-check in a background thread; tool calls never wait for the network
```

```python
from tooljigi import Jigi
from agent_card_verify import IdentityGate

jigi = Jigi.from_file("tooljigi.toml", gates=[..., IdentityGate])
```

Denials read like `identity_failed:github: tls_key_changed (sha256//…)`, `agent_card_changed`, `tls_certificate_invalid` or `unreachable (OSError)`.

## Limits

- Checks hit the network. With `start()` (or `background_refresh = true`) a background thread re-checks every peer before its result expires and tool calls only read the cache: use it in servers, above all async ones. A result more than twice `max_age` old counts as failed (`stale`), a peer not checked yet as `pending`. Without it, an expired result is re-checked during the tool call that finds it.
- Agent Cards are read from exactly the pinned URL: redirects are refused. Pin the final URL as `card_url`. Without `card_url` the card is read from `<origin>/.well-known/agent-card.json` of the peer's URL; for a `wss://` peer that is the same host over `https://`.
- `timeout` limits the whole exchange (connect, TLS handshake, download), not each read: a server that answers one byte at a time cannot hold a check (or a tool call waiting for it) longer than `timeout`.
- `known_agents.json` is written atomically (a crash never leaves half a file).
- The check uses its own connection. It detects a changed key or card; it does not pin the connection your MCP client makes, so it does not stop a man-in-the-middle on that connection.
- Planned for a `[pki]` extra: certificate chain policies and Ed25519 / JWS signature checks on Agent Cards.

OWASP Top 10 for Agentic Applications: **ASI04** (agentic supply chain: swapped or compromised MCP servers and agents) and **ASI07** (insecure inter-agent communication: knowing which agent you talk to).

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `[identity]` section, the `known_agents.json` format and the `agent-card-verify` CLI. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](SECURITY.md)). Reason codes (the part of a reason before `:` or ` (`) are part of the API; the details after them are not.

## License

[Apache-2.0](LICENSE)
