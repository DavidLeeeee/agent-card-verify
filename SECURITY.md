# Security policy

agent-card-verify pins who provides your tools: a bug that accepts a changed key or card is a security vulnerability.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include, if you can: the agent-card-verify version and Python version, the configuration involved, code that
reproduces the problem, and what you expected.

You will get a first answer within 7 days. Fixes are released as a patch version of the latest minor
release, with a GitHub Security Advisory (and a CVE when appropriate). Reporters are credited unless they
ask not to be.

## Supported versions

Only the latest minor release receives security fixes.

## Scope

In scope: a different public key or Agent Card that passes; a pins file that loads although it is malformed; a crash or hang on a malformed certificate or card.

Out of scope (documented limitations): attacks on the separate connection your MCP client makes; a peer that was already compromised when it was pinned (trust on first use).
