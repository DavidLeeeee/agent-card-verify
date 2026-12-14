"""agent-card-verify: pin the identity of MCP servers and A2A agents, known_hosts style. Zero dependencies."""

from agent_card_verify._version import __version__
from agent_card_verify.fetch import card_url_for, fetch_card, fetch_certificate, tls_context
from agent_card_verify.gate import IdentityGate, Result
from agent_card_verify.known import KnownAgents, KnownAgentsError, Peer
from agent_card_verify.pins import IdentityError, card_hash, subject_public_key_info, tls_pin

__all__ = [
    "IdentityError",
    "IdentityGate",
    "KnownAgents",
    "KnownAgentsError",
    "Peer",
    "Result",
    "__version__",
    "card_hash",
    "card_url_for",
    "fetch_card",
    "fetch_certificate",
    "subject_public_key_info",
    "tls_context",
    "tls_pin",
]
