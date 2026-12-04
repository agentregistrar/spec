# Release Notes — Agent Identity Protocol `v2.4.0`

- **Protocol identifier:** `agent-identity-protocol`
- **Protocol version:** `2.0`
- **Specification / package version:** `v2.4.0`
- **Release date:** 2026-12-04
- **Normative specification:** [`agent-identity-protocol.md`](./agent-identity-protocol.md)
- **Previous release:** [`release-notes-v2.3.1.md`](./release-notes-v2.3.1.md)

`v2.4.0` is a strictly additive minor release under `protocol_version: "2.0"`. It introduces
optional `signing_algs_supported` metadata in discovery and Contract I broker metadata for
crypto-agility, and specifies normative JWKS unknown-key tolerance, explicit algorithm allowlist
enforcement, and JWKS size guidance. Existing `v2.0`–`v2.3.1` discovery and broker metadata
documents remain 100% conformant.

---

## 1. `signing_algs_supported` (Discovery & Contract I Broker Metadata)

- Added OPTIONAL `signing_algs_supported` to [`agent-signup.schema.json`](./agent-signup.schema.json),
  [`broker-metadata.schema.json`](./broker-metadata.schema.json), `AgentSignupDiscoverySchema` and
  `BrokerMetadataSchema` (`src/schema.ts`), and `src/validate-discovery.ts` (`field.optional`).
- When present, `signing_algs_supported` MUST be a non-empty, unique array of whitespace-free JWS
  `alg` identifiers (for example `["EdDSA"]`). When omitted, consumers MUST assume the default
  `["EdDSA"]`.
- `protocol_version: "2.0"` is unchanged; `additionalProperties: false` / `.strict()` remains
  enforced on `broker-metadata.schema.json` / `BrokerMetadataSchema`, while
  `agent-signup.schema.json` / `AgentSignupDiscoverySchema` continues to preserve unknown additive
  fields (`additionalProperties: true` / `.passthrough()`).

---

## 2. Normative JWKS Unknown-Key Tolerance & Verifier Guidance

- Updated [`agent-identity-protocol.md`](./agent-identity-protocol.md) §10:
  - JWKS verifiers MUST ignore unknown or unsupported `kty`, `crv`, or `alg` entries in
    `/.well-known/jwks.json` without failing the JWKS load.
  - JWKS verifiers MUST enforce an explicit algorithm allowlist on verified tokens (never
    accepting `alg: "none"` or mismatched key types).
  - JWKS verifiers SHOULD support JWKS responses up to at least **256 KiB** to accommodate future
    multi-KB post-quantum keys.

---

## 3. Fixtures

- Added [`fixtures/valid-with-signing-algs.json`](./fixtures/valid-with-signing-algs.json),
  [`fixtures/invalid-signing-algs-empty.json`](./fixtures/invalid-signing-algs-empty.json),
  [`fixtures/broker-metadata-with-signing-algs.json`](./fixtures/broker-metadata-with-signing-algs.json),
  [`fixtures/invalid-broker-metadata-empty-signing-algs.json`](./fixtures/invalid-broker-metadata-empty-signing-algs.json),
  [`fixtures/invalid-broker-metadata-duplicate-signing-algs.json`](./fixtures/invalid-broker-metadata-duplicate-signing-algs.json),
  and [`fixtures/keys/fixture-jwks-broker-1-mixed.json`](./fixtures/keys/fixture-jwks-broker-1-mixed.json).
- Updated [`fixtures/expected.json`](./fixtures/expected.json).

---

## 4. Validation evidence

The release gates were run from this repository:

| Check | Command | Result |
| :--- | :--- | :--- |
| Typecheck | `pnpm typecheck` | exit `0`, no diagnostics |
| Build | `pnpm build` | exit `0`, `dist/` rebuilt |
| Fixture matrix | `pnpm validate:fixtures` | exit `0`, no failures |
| Registry | `pnpm validate:registry` | exit `0`, valid |
| Release consistency | `pnpm check:release` | exit `0`, version consistent across package, spec header, release notes, and built CLI |
| Package dry-run | `npm pack --dry-run` | exit `0`, clean tarball contents |
