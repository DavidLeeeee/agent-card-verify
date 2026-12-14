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
identity.refresh()                     # at startup: contact every peer once
tools = identity.filter(tools)         # drops tools whose provider fails its pins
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
```

```python
from tooljigi import Jigi
from agent_card_verify import IdentityGate

jigi = Jigi.from_file("tooljigi.toml", gates=[..., IdentityGate])
```

Denials read like `identity_failed:github: tls_key_changed (sha256//…)`, `agent_card_changed`, `tls_certificate_invalid` or `unreachable (OSError)`.

## Limits

- Checks hit the network: results are cached, but a stale result is re-checked during a tool call. Call `refresh()` at startup and from a background job.
- The check uses its own connection. It detects a changed key or card; it does not pin the connection your MCP client makes, so it does not stop a man-in-the-middle on that connection.
- Planned for a `[pki]` extra: certificate chain policies and Ed25519 / JWS signature checks on Agent Cards.

OWASP Top 10 for Agentic Applications: **ASI04** (agentic supply chain: swapped or compromised MCP servers and agents) and **ASI07** (insecure inter-agent communication: knowing which agent you talk to).

## License

[Apache-2.0](LICENSE)
