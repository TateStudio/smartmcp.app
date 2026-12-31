# Security Policy

SmartMCP is engineered as a zero-trust MCP gateway and control plane. We take security reports seriously and appreciate responsible disclosure from researchers, developers, and users.

## Supported Scope

| Asset / Service | Security Support |
| :--- | :--- |
| `@smartmcp/sdk` (`1.x`) | Active security fixes and provenance-verified npm releases |
| `smartmcp` Python SDK (`1.x`) | Active security fixes and PEP 740 attested PyPI releases |
| Universal Plugin Bundle (`v2026.12.x`) & Secret Guard Hooks | Active security fixes across all 16 supported AI harnesses |
| `smartmcp-bridge` CLI & Installers | Signed release checksums and Cosign verification |
| SmartMCP Managed Cloud (`https://smartmcp.app`) | Continuous production monitoring and patching |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately through one of the following channels:

1. **GitHub Security Advisories (Preferred):** Use **Security → Advisories → Report a vulnerability** at `https://github.com/TateStudio/smartmcp.app/security/advisories/new`.
2. **Direct Security Contact:** Email `security@smartmcp.app` with:
   - Affected package, plugin, CLI command, or cloud endpoint
   - Clear reproduction steps or minimal proof-of-concept
   - Impact assessment and suggested remediation (if available)

### Response Targets

| Milestone | Target SLA |
| :--- | :--- |
| Initial acknowledgement | Within 48 hours |
| Triage & severity classification | Within 5 business days |
| Critical / High patch release | As rapidly as safely verified (typically ≤ 7 days) |

## Platform Security Guarantees

- **Zero-Secret Client Architecture:** Upstream vendor credentials stay encrypted inside SmartMCP Vault and are injected only when an approved call leaves the gateway. Secrets never enter AI prompts, client dotfiles, or sandbox environments.
- **OAuth 2.1 + PKCE + RFC 9449 DPoP:** First-party SDKs and gateway endpoints enforce PKCE (`S256`), RFC 9449 sender-constrained DPoP proofs with `DPoP-Nonce` challenge handling, RFC 9207 issuer verification, and fail-closed HTTP redirect rejection.
- **Human-in-the-Loop Approvals & Guardrails:** Sensitive writes pause for parameter-locked human review, CEL rules govern allow/deny/approval decisions, Runtime Taint Lock blocks unsafe actions after reading untrusted external data, and opt-in Agentic Execution Governance adds zero-exposure Sealed Handles, Tool Lenses, Reversibility Escrow, Diff-Carts, and offline-verifiable Ed25519 receipts.
- **Skills Firewall & Local Secret Guard:** Third-party `SKILL.md` bundles are screened for prompt injection, obfuscated commands, untrusted registries, and hidden network exfiltration; bundled client hooks block accidental credential writes locally across supported AI coding tools.
- **Supply Chain Integrity:** Official SDK packages publish via OIDC Trusted Publishing (npm Sigstore provenance and PyPI PEP 740 attestations), and CLI installers verify SHA-256 checksums fail-closed before extraction.

For full customer documentation and readiness posture, see [Zero-Trust Security & CEL Policy Cookbook](./docs/security.md) and the live [SmartMCP Trust Center](https://smartmcp.app/trust).
