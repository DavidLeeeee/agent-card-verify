"""Pin a server, then see its tools blocked when its key changes.

The network is simulated here; in real use the gate fetches the server's certificate itself.
"""

import ssl
from pathlib import Path

from agent_card_verify import IdentityGate, KnownAgents, Peer, tls_pin

fixtures = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
certs = {name: ssl.PEM_cert_to_DER_cert((fixtures / f"{name}-cert.pem").read_text()) for name in ("server", "other")}
serving = {"cert": certs["server"]}

known = KnownAgents([Peer("github", "https://mcp.github.example/mcp", ("github_*",), (tls_pin(certs["server"]),))])
gate = IdentityGate(known, fetch_cert=lambda url, **options: serving["cert"], max_age=0.001)

tools = ["github_create_issue", "local_search"]
print("pinned key:   ", gate.filter(tools))
serving["cert"] = certs["other"]  # the server now presents another key
gate.refresh()
print("key changed:  ", gate.filter(tools))
print("reason:       ", gate.status("github").reason)
