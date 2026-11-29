# Release Notes — Agent Identity Protocol `v2.3.1`

- **Protocol identifier:** `agent-identity-protocol`
- **Protocol version:** `2.0`
- **Specification / package version:** `v2.3.1`
- **Release date:** 2026-11-29
- **Normative specification:** [`agent-identity-protocol.md`](./agent-identity-protocol.md)
- **Previous release:** [`release-notes-v2.3.0.md`](./release-notes-v2.3.0.md)

`v2.3.1` is a publication patch. The JSON Schema `$id` host moves from
`docs.agentregistrar.dev/protocol/` to `agentidentityprotocol.dev/schemas/`, which is now the
canonical home of the schemas. There is no docs-site mirror: the protocol website serves the files
directly with `Access-Control-Allow-Origin: *`, and the old docs path returns a permanent `308`
redirect to the AIP URL. There are no wire, protocol, Zod, or JSON-Schema shape changes; the
`protocol_version` stays `"2.0"` and every existing discovery document remains conformant.

## New schema `$id` URLs

- `https://agentidentityprotocol.dev/schemas/abuse-report.schema.json`
- `https://agentidentityprotocol.dev/schemas/agent-signup.schema.json`
- `https://agentidentityprotocol.dev/schemas/attestation-source.schema.json`
- `https://agentidentityprotocol.dev/schemas/attestation-status.schema.json`
- `https://agentidentityprotocol.dev/schemas/broker-metadata.schema.json`
- `https://agentidentityprotocol.dev/schemas/rp-attestation.schema.json`
- `https://agentidentityprotocol.dev/schemas/signup-receipt.schema.json`
- `https://agentidentityprotocol.dev/schemas/implementations.schema.json` (source file
  `registry/implementations.schema.json`; the served filename drops the old `registry-` prefix)

## Scope

- Changed: the `$id` in the eight schema files, the specification header and changelog, the README
  schema-host sentence, `package.json`, `src/version.ts`, and these release notes.
- Unchanged: the JSON-Schema shapes, the Zod schemas and validator behaviour, the fixtures, the
  registry contents, and the wire protocol.
- The docs site no longer serves or syncs the schema; do not add a local copy there.

---

## Validation evidence

The release gates were run from this repository:

| Check | Command | Result |
| :--- | :--- | :--- |
| Typecheck | `pnpm typecheck` | exit `0`, no diagnostics |
| Build | `pnpm build` | exit `0`, `dist/` rebuilt |
| Release consistency | `pnpm check:release` | exit `0`, version consistent across package, spec header, release notes, and built CLI |
| Fixture matrix | `pnpm validate:fixtures` | exit `0`, no failures |
| Registry | `pnpm validate:registry` | exit `0`, valid |
