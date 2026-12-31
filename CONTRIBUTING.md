# Contributing to SmartMCP Open Source

Thank you for helping improve SmartMCP's open-source SDKs, universal AI plugins, Secret Guard hooks, official Agent Skills, installers, and documentation!

All contributions to this repository are licensed under **Apache-2.0** (see [`LICENSE`](./LICENSE)) and governed by our [Code of Conduct](./CODE_OF_CONDUCT.md).

## What Lives in This Repository

- **`packages/sdk-ts/`** — Official zero-dependency TypeScript/JavaScript SDK (`@smartmcp/sdk`)
- **`packages/sdk-py/`** — Official zero-dependency Python SDK (`smartmcp`)
- **`packages/smartmcp-plugin/` & `plugins/`** — Universal 16-harness plugin manifests, MCP configs, and 4-way local Secret Guard hooks
- **`skills/`** — 10 official `agentskills.io`-compliant SmartMCP workflow skills
- **`docs/`** — 12 plain-English SmartMCP Cloud guides
- **`installers/` & `Formula/`** — Cross-platform `smartmcp-bridge` CLI installers and Homebrew Formula

## Prerequisites

- **Node.js `>= 20`** (Node `26` LTS recommended)
- **Python `>= 3.11`** (for `packages/sdk-py`)
- **Git**

## Local Verification Commands

Run the checks relevant to the area you changed before opening a pull request:

```bash
# 1. TypeScript SDK (@smartmcp/sdk) — build, typecheck, unit tests & tarball verification
cd packages/sdk-ts
npx tsc -p tsconfig.build.json
npx tsc --noEmit
node --test src/*.test.ts
node scripts/verify-pack.mjs
cd ../..

# 2. Python SDK (smartmcp) — unit tests
PYTHONPATH=packages/sdk-py python -W error::ResourceWarning -m unittest discover -s packages/sdk-py/tests -v

# 3. Public smoke tests & zero-leak safety audit
node --test tests/public-smoke.test.mjs
node scripts/verify-public-safety.mjs
```

## Coding & Documentation Guidelines

- **Zero Runtime Dependencies in SDKs:** Keep `packages/sdk-ts/package.json` (`"dependencies": {}`) and `packages/sdk-py/pyproject.toml` (`dependencies = []`) strictly dependency-free, relying on standard Web/Node APIs and the Python standard library.
- **Fail-Closed Security:** Never relax redirect rejection, OAuth `state`/`iss` validation, webhook signature verification, or Secret Guard rules.
- **Plain-English Customer Docs:** Keep `README.md`, `docs/*.md`, and `skills/*/SKILL.md` concise, practical, and easy to understand for both first-time users and engineers.
- **License Hygiene:** Only contribute original Apache-2.0-compatible code. Never copy code from AGPL/GPL or unlicensed sources, and never commit real credentials, tokens, or `.env` files.

## Pull Request Process

1. Fork `https://github.com/TateStudio/smartmcp.app` and create a focused branch from `main`.
2. Add or update unit tests alongside every bug fix or SDK/hook enhancement.
3. Run the verification commands above and confirm all checks pass cleanly.
4. Open a pull request describing the change, motivation, and verification evidence.

For security vulnerabilities, **do not** open a public PR or issue — follow [`SECURITY.md`](./SECURITY.md).
