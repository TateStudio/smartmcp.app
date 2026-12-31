## Summary

<!-- Describe what this PR changes and why. Link any related issues. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / SDK enhancement
- [ ] Plugin or Secret Guard hook update
- [ ] Documentation or Agent Skill update

## Verification Checklist

- [ ] `node scripts/verify-public-safety.mjs` passes (`0` leaks, `0` broken links)
- [ ] `node --test tests/public-smoke.test.mjs` passes
- [ ] TypeScript SDK build, typecheck, tests, and `verify-pack.mjs` pass (if `packages/sdk-ts/` changed)
- [ ] Python SDK `unittest` passes (if `packages/sdk-py/` changed)
- [ ] No credentials, secrets, or proprietary third-party code included
