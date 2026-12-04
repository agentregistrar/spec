# Agent Identity Protocol — Relying Party Discovery (`agent-signup.json`)

- **Status:** Normative specification — v2.4.0. Maintained in [`agentregistrar/spec`](https://github.com/agentregistrar/spec).
- **Protocol identifier:** `agent-identity-protocol`
- **Protocol version:** `2.0`
- **Well-known URI:** `GET /.well-known/agent-signup.json`
- **Specification release:** v2.4.0 (see §1.3)
- **Companion document:** [`scope-boundaries.md`](./scope-boundaries.md) — the identity-vs-vendor boundary and the future-change review checklist.

This document is the single normative definition of the `agent-signup.json` discovery contract and the
brokered signup handshake. The historical reference implementation's documentation carries a short
summary that points here. Where any other document disagrees with this specification, this
specification wins for the Agent Identity Protocol.

---

## 1. Status, Version, Changelog & Normative Language

### 1.1 Scope of this document

This specification defines:

- the discovery document served at `GET /.well-known/agent-signup.json` (Contract D.1);
- the ToS binding model advertised by the document and enforced at signup and Day-2 re-login;
- the `POST endpoints.agent_signup` handshake and optional Day-2 `POST endpoints.agent_login`
  re-authentication handshake (including anti-ATO account resolution rules, stable error codes,
  `human_action_required`, `terms_reacceptance_required`, and optional provider-to-agent `handoff`);
- the identity facts of the signup receipt (Contract E) and the optional post-signup `context` pointer;
- the optional broker-issued RP attestation (Contract G), the provider registration/status API that
  issues it (Contract H), and the broker metadata + attestation status surface (Contract I);
- authenticated abuse reporting (Contract D.2) and authenticated receipt ingestion (Contract F);
- the trust model, assurance levels, verification rules, and the status/error taxonomy;
- the rules agents and Relying Parties MUST follow to be conformant.

The Agent Identity JWT assertion format itself is **Contract A** and is not redefined here. This
specification only defines how an assertion is *discovered* and *presented* during brokered signup.
MCP OAuth discovery (RFC 9728) and the Broker MCP API are also out of scope except where referenced
for context. Contract F is defined here as a broker endpoint profile; MCP transport remains out of
scope.

### 1.2 Changelog

| Version | Date | Change |
| :--- | :--- | :--- |
| `v2.4.0` | 2026-12-04 | **Crypto-agility metadata and JWKS unknown-key tolerance (strictly additive).** Adds optional `signing_algs_supported` (non-empty, unique array of whitespace-free JWS `alg` strings, defaulting to `["EdDSA"]` when omitted) to discovery (`/.well-known/agent-signup.json`, `agent-signup.schema.json`, `AgentSignupDiscoverySchema`, §5.2) and Contract I broker metadata (`/.well-known/agent-broker.json`, `broker-metadata.schema.json`, `BrokerMetadataSchema`, §16.1), and adds normative JWKS unknown-key tolerance, explicit algorithm allowlist, and 256 KiB JWKS response-size guidance in §10. `protocol_version` remains `"2.0"` and existing documents remain 100% conformant. See [`release-notes-v2.4.0.md`](./release-notes-v2.4.0.md). |
| `v2.3.1` | 2026-11-29 | **Publication patch.** Moves the canonical schema `$id` host to `agentidentityprotocol.dev/schemas/` (including the registry schema, now served as `implementations.schema.json`) and drops the docs-site schema mirror. No protocol, wire, Zod, or JSON-Schema shape changes; `protocol_version` stays `"2.0"`. See [`release-notes-v2.3.1.md`](./release-notes-v2.3.1.md). |
| `v2.3.0` | 2026-11-23 | **Discoverable signup receipt endpoint & async Contract F delivery profile (strictly additive).** Adds optional `signup_receipt_endpoint` to Contract I broker metadata (`/.well-known/agent-broker.json`, `broker-metadata.schema.json`, `BrokerMetadataSchema`; `additionalProperties: false` remains enforced with the 7th optional field; cross-origin permitted under standard SSRF rules, same-origin recommended) and documents the recommended asynchronous outbox delivery pattern and explicit HTTP retryability matrix for Contract F (§11.6). Reaffirms that signed receipts remain optional and keyless providers remain 100% conformant for base signup. Wire `protocol_version: "2.0"` is unchanged. See [`release-notes-v2.3.0.md`](./release-notes-v2.3.0.md). |
| `v2.2.1` | 2026-11-23 | **Edge/Workers runtime compatibility patch.** Removes `node:fs` and `node:*` imports from the root schema export graph (`src/schema.ts`, `src/version.ts`) so `@agentregistrar/discovery` runs cleanly in Cloudflare Workers, Edge runtimes, and browsers. No wire format, schema, fixture, or validator-behavior changes. See [`release-notes-v2.2.1.md`](./release-notes-v2.2.1.md). |
| `v2.2.0` | 2026-11-23 | **Day-2 re-login, credential handoff, and terms re-attestation (strictly additive).** Adds optional `endpoints.agent_login` to discovery (`protocol` stays `"agent-identity-protocol"` and `protocol_version` stays `"2.0"`), Contract A additive `purpose` (`"signup" \| "login"`) and `delegation.accepted_rp_tos_version`, the `POST endpoints.agent_login` handshake and anti-ATO account resolution rules, and optional provider-to-agent response contracts (`handoff` with strict no-shell-command and never-send-to-broker rules, `human_action_required`, and `terms_reacceptance_required`). Existing `v2.0`/`v2.1` providers remain 100% conformant. See [`release-notes-v2.2.0.md`](./release-notes-v2.2.0.md). |
| `v2.1.1` | 2026-11-22 | **Package and documentation patch.** Ships the compiled JS package with an `npx @agentregistrar/discovery` CLI `bin` (`validate <url-or-file>`, a direct target, and `--version`), derives `VALIDATOR_VERSION` from `package.json`, adds the `pnpm check:release` consistency gate, and fixes the `v2.1.0` documentation errata. No wire format, schema, fixture, or validator-behavior changes. See [`release-notes-v2.1.1.md`](./release-notes-v2.1.1.md). |
| `v2.1.0` | 2026-11-21 | **Protocol rename and version split.** Renames the protocol from `agent-identity-v1` to the Agent Identity Protocol (`protocol: "agent-identity-protocol"`, with `aud: "agent-identity-protocol"` in attestations) and separates the protocol name from the wire version (`protocol_version: "2.0"` in discovery and `protocol_versions: ["2.0"]` in broker metadata). Adds the `field.protocol_version` conformance check. The signup handshake and assertion format are unchanged. See [`release-notes-v2.1.0.md`](./release-notes-v2.1.0.md). |
| `v2.0.0` | 2026-11-21 | **Protocol simplification (breaking spec release).** Discovery `terms` becomes URL-hosted: only `version` and `url` are required, and the broker fetches `terms.url` at signup time and hashes the exact response bytes. `terms.text` and `terms.sha256` are removed from discovery and are no longer required or validated. Contract G `keys` allows **0–8** entries, so a domain-verified provider without RP signing keys receives a valid keyless attestation (`keys: []`). The `protocol` id stays `agent-identity-v1`; the signup handshake and assertion format are unchanged. See [`release-notes-v2.0.0.md`](./release-notes-v2.0.0.md). |
| `v1.3.2` | 2026-11-14 | **Documentation correction only.** Fixes two normative contradictions in the `v1.3.1` text: issuance with no active key is `409 no_active_key`, not `403 provider_not_eligible`; and the "binding unchecked" rule applies to a `provider` source without a fetch origin, while a `broker` source is always checked from `issuer_allowlist`. No wire format, schema, validator behavior, fixture, or attestation claim changes. |
| `v1.3.1` | 2026-11-13 | **Contract-text correction only.** Makes the published normative text match the D18 decisions that `v1.3.0` shipped without: Contract H attestation issuance is not plan-, billing-, or subscription-gated, and the client policy contract is `no_verify`/`verify`/`strict` with a separate `blocked` action and a `verify` default. No wire format, schema, validator behavior, fixture, or attestation claim changes. |
| `v1.3.0` | 2026-11-13 | **Breaking discovery change.** The embedded `rp_attestation` field is removed and replaced by one OPTIONAL `attestation` object (`mode`: `broker` \| `provider`, `uri` naming a stable attestation source). A document that still carries `rp_attestation` is non-conformant; there is no compatibility field, embedded fallback, or dual publication. The attestation JWT, claims, signature, key snapshot, 24-hour lifetime, origin/audience binding, and the Contract F receipt/abuse bodies are unchanged. The wire protocol id stays `agent-identity-v1`. |
| `v1.2.0` | 2026-10-24 | Adds Contracts G/H/I, optional `rp_attestation`, authenticated D.2, RP-signed E, authenticated F, the trust model, assurance levels, verification rules, and the status/error taxonomy. **The wire protocol id stays `agent-identity-v1`; `rp_attestation` is OPTIONAL and `v1.0.0`/`v1.1.0` documents remain conformant.** Superseded by `v1.3.0`, which removes `rp_attestation` from discovery: a `v1.2.0` document is no longer conformant. |
| `v1.1.0` | 2026-10-18 | Additive clarifications: replay vs resolve (idempotent resolution, `assertion_replayed` reserved for conflicting reuse), the optional `resolution: "created" \| "resolved"` success field, acceptance lifetime, a knowledge-of-text restatement, recommended account identity keys (§9.1), and credential handoff & recovery (§12.5). **No field removals or renames; the wire protocol id stays `agent-identity-v1`; `v1.0.0` implementors remain conformant.** |
| `v1.0.0` | 2026-10-17 | Initial identity-only v1 specification. Discovery is identity-only; vendor catalogs, provisioning endpoints, legacy OTP endpoints, and broker receipt callbacks are removed from the protocol and are forbidden. Adds the optional signed post-signup `context` pointer. |

**Release record.** `v1.0.0` was recorded on **2026-10-17**, once the identity-only
`AgentSignupDiscoverySchema`, the checked-in [`agent-signup.schema.json`](./agent-signup.schema.json),
the conformance validator (`src/validate-discovery.ts`, `validatorVersion` `1.0.0`), the
VaporCloud reference implementation, and this documentation were confirmed to agree. Release notes,
including the release evidence and the change process, are in
[`release-notes-v1.0.0.md`](./release-notes-v1.0.0.md). The published adoption surface is the
implementation registry in [`registry/README.md`](./registry/README.md) (machine-readable:
[`registry/implementations.json`](./registry/implementations.json)).

**Release record (`v1.1.0`).** `v1.1.0` was recorded on **2026-10-18** as a **text-only, additive**
revision: it changes no schema/Zod/JSON-Schema, no validator, and no wire-protocol behaviour — it adds
the optional `resolution` success field and clarifies replay vs resolve, acceptance lifetime,
account identity keys, and credential handoff & recovery. Release notes, including the
conformance-validator evidence and the change process, are in
[`release-notes-v1.1.0.md`](./release-notes-v1.1.0.md). `v1.0.0` implementors remain conformant.

**Release record (`v1.2.0`).** `v1.2.0` is the **2026-10-24** revision. It adds the Contracts
G/H/I text in §14–§19, the optional `rp_attestation` field (§5.2, §5.4), the authenticated abuse
contract (§11.5) and receipt ingestion contract (§11.6), the v1.2 receipt rules (§11.1, §11.4), and
renumbers the former §14–§17 to §20–§23. The release ships in the same tag with the JSON Schemas
`rp-attestation.schema.json`, `broker-metadata.schema.json`, `attestation-status.schema.json`,
`signup-receipt.schema.json`, `abuse-report.schema.json`, and the updated `agent-signup.schema.json`;
the fixture matrix in [`fixtures/`](./fixtures) with `fixtures/expected.json`; the validator
(`validatorVersion` and package version `1.2.0`) with `pnpm validate:discovery`,
`pnpm validate:fixtures`, and `pnpm validate:registry`; and
[`release-notes-v1.2.0.md`](./release-notes-v1.2.0.md). This branch is the reviewed artifact, not the
publication: the tag, npm release, and GitHub release follow the merge (release notes §6). Document
conformance never requires a live RP broker: only `--verify-attestation` contacts one.

**Release record (`v1.3.0`).** `v1.3.0` is the **2026-11-13** revision and the first **breaking
discovery** revision of `agent-identity-v1`. It removes the embedded `rp_attestation` carrier and
replaces it with one OPTIONAL `attestation` object that names a stable source URI (§5.2, §5.4, §14).
The release ships the updated [`agent-signup.schema.json`](./agent-signup.schema.json), the new
[`attestation-source.schema.json`](./attestation-source.schema.json), the fixture matrix in
[`fixtures/`](./fixtures) with `fixtures/expected.json`, the validator (`validatorVersion` and package
version `1.3.0`) with the new conformance checks, reason codes, and `--source-response`, and
[`release-notes-v1.3.0.md`](./release-notes-v1.3.0.md). The attestation JWT format, claims, signature,
key snapshot, 24-hour lifetime, origin/audience binding, and the Contract F receipt/abuse bodies are
unchanged. There is no compatibility field: a document that still publishes `rp_attestation` is
non-conformant, and the validator reports `rp_attestation_removed`. Providers must republish discovery
with the new object; see the release notes' migration steps.

**Release record (`v1.3.1`).** `v1.3.1` is a **contract-text correction** patch on `v1.3.0`, shipped
under `protocol` `agent-identity-v1` with **no** wire, schema, fixture, or validator-behavior change.
It corrects two normative statements that `v1.3.0` omitted: Contract H attestation issuance is not
plan-, billing-, or subscription-gated (§15.3, §15.4), and the client policy contract is
`no_verify`/`verify`/`strict` with a separate `blocked` action, a `verify` default, and no `enforced`
field (§17.2, §17.3, §18.3). It also aligns §19–§20, the implementation guide, the validator guide's
policy-adjacent wording, and the scope rulebook with those decisions. The changed text describes the
already-decided D18 contract; no attestation claim, discovery field, reason code, or check id changes.
See [`release-notes-v1.3.1.md`](./release-notes-v1.3.1.md).

**Release record (`v1.3.2`).** `v1.3.2` is a **documentation-correction** patch on `v1.3.1`, shipped
under `protocol` `agent-identity-v1` with **no** wire, schema, fixture, or validator-behavior change.
It resolves two normative contradictions in the published text: §15.3 now splits a non-active
provider / non-verified origin (`403 provider_not_eligible`) from a missing active key
(`409 no_active_key`, §15.5), and §14.2 step 2 now scopes the unchecked-binding rule to a `provider`
source while keeping the `broker` host binding enforced from `issuer_allowlist`. It also clarifies the
file-mode binding note, the skip annotation in the reason table, the exit-`2` enumeration, the
producer-revision label in `rp-attestation.schema.json`, and adds a provider note that a second
attestation broker must appear in `issuer_allowlist`. See
[`release-notes-v1.3.2.md`](./release-notes-v1.3.2.md).

**Release record (`v2.0.0`).** `v2.0.0` is the **2026-11-21** revision and the first release of the
`@agentregistrar/discovery` package under a new major version. It simplifies two surfaces that added
friction without adding trust:

- **URL-hosted terms.** Discovery `terms` requires only `{ version, url }`. The provider hosts the
  agreement at `terms.url`; the broker fetches that URL at signup time and records `sha256:<hex>` over
  the exact response bytes in the assertion `delegation.accepted_rp_tos_hash` and the ToS ledger. RPs
  check `accepted_rp_tos_url` and optionally `accepted_rp_tos_hash`. `terms.text` and `terms.sha256`
  are no longer part of discovery and may be omitted; a document that still carries them is
  conformant (unknown additive fields are preserved) but they are ignored.
- **Keyless attestations.** Contract G `keys` allows 0–8 entries. A domain-verified provider that has
  not registered an RP signing key receives an attestation with `keys: []`; receipts and abuse reports
  still require a registered key. The `protocol` id, assertion format, attestation claims, signature,
  lifetime, and origin/audience binding are unchanged.

The release ships the updated [`agent-signup.schema.json`](./agent-signup.schema.json),
[`rp-attestation.schema.json`](./rp-attestation.schema.json), the fixture matrix (including
`attestations/valid-domain-keyless.jwt`), the validator/package version `2.0.0`, and
[`release-notes-v2.0.0.md`](./release-notes-v2.0.0.md).

**Release record (`v2.1.0`).** `v2.1.0` is the **2026-11-21** revision. It renames the protocol to the
Agent Identity Protocol (`protocol: "agent-identity-protocol"`) and separates the protocol name from
the wire version (`protocol_version: "2.0"` in discovery, `protocol_versions: ["2.0"]` in broker
metadata, and `aud: "agent-identity-protocol"` in Contract G and I JWS). It updates the specification
file name and schema `$id` URLs, adds the `field.protocol_version` conformance check, and regenerates
the fixtures. The signup handshake and assertion format are unchanged. See
[`release-notes-v2.1.0.md`](./release-notes-v2.1.0.md).

**Release record (`v2.1.1`).** `v2.1.1` is the **2026-11-22** package and documentation patch. It ships
the compiled JS package with the `npx @agentregistrar/discovery` CLI `bin`, derives
`VALIDATOR_VERSION` from `package.json`, adds the `pnpm check:release` gate, and closes the
documentation errata from `v2.1.0`. No wire format, schema, fixture, or validator-behavior change. See
[`release-notes-v2.1.1.md`](./release-notes-v2.1.1.md).

**Release record (`v2.2.0`).** `v2.2.0` is the **2026-11-23** strictly additive Day-2 lifecycle
revision under `protocol_version: "2.0"`. It adds optional `endpoints.agent_login` to discovery
(`agent-signup.schema.json`, `AgentSignupDiscoverySchema`, and `validate-discovery.ts`), defines
Contract A additive `purpose` (`"signup" | "login"`) and `delegation.accepted_rp_tos_version`
claims, specifies the `POST endpoints.agent_login` handshake and anti-ATO account resolution rules,
and adds optional Zod schemas for provider-to-agent Day-2 response conventions (`AgentHandoffSchema`,
`HumanActionRequiredSchema`, `TermsReacceptanceRequiredSchema`), leaving `AgentSignupDiscoverySchema`
and `signup-receipt.schema.json` strictly separate. Existing `v2.0`/`v2.1` discovery documents
without `endpoints.agent_login` remain 100% conformant. See
[`release-notes-v2.2.0.md`](./release-notes-v2.2.0.md).

**Release record (`v2.2.1`).** `v2.2.1` is the **2026-11-23** Edge/Workers runtime compatibility
patch. It removes `node:*` imports from `src/schema.ts` and `src/version.ts` so the compiled package
root runs cleanly in Cloudflare Workers, Edge runtimes, and browsers without changing any wire
format, schema, fixture, or validator behavior. See
[`release-notes-v2.2.1.md`](./release-notes-v2.2.1.md).

**Release record (`v2.3.0`).** `v2.3.0` is the **2026-11-23** strictly additive minor release under
`protocol_version: "2.0"`. It adds optional `signup_receipt_endpoint` to Contract I broker metadata
(`/.well-known/agent-broker.json`, `broker-metadata.schema.json`, and `BrokerMetadataSchema`) so
relying parties can discover a broker's Contract F receipt ingestion URL instead of hardcoding a
path, while keeping the six required fields and `additionalProperties: false` intact. It also
documents the recommended asynchronous outbox delivery pattern and explicit HTTP retryability matrix
for Contract F (§11.6) and reaffirms that signed receipts remain optional and keyless providers stay
100% conformant for base signup. See [`release-notes-v2.3.0.md`](./release-notes-v2.3.0.md).

**Release record (`v2.3.1`).** `v2.3.1` is the **2026-11-29** publication patch. It moves the eight
JSON Schema `$id` values to `https://agentidentityprotocol.dev/schemas/<file>`, served by the
protocol website with `Access-Control-Allow-Origin: *`; the registry schema is now published as
`implementations.schema.json` to match the served filename. The docs site no longer mirrors or syncs
the schemas, and its old schema path permanently redirects (308) to the AIP URL. No protocol, wire,
Zod, fixture, or JSON-Schema shape changes. See
[`release-notes-v2.3.1.md`](./release-notes-v2.3.1.md).

### 1.3 Version identity

- `protocol` carries the stable protocol name: `"agent-identity-protocol"`. `protocol_version`
  carries the wire version: `"2.0"`. Discovery requires both fields (§5.1); `protocol` is not a
  version.
- Specification and package releases follow semantic versioning (`v2.3.1`; see `package.json`, the
  changelog above, and `release-notes-*.md`). A breaking wire change requires a new
  `protocol_version` value and a new discovery path (§13).
- `v2.1.0` renamed the protocol from `agent-identity-v1` to the Agent Identity Protocol and separated
  the name from the wire version. The signup handshake and the assertion/attestation wire formats
  remain version `2.0`. Additive changes are recorded in the changelog above and must pass the
  [`scope-boundaries.md`](./scope-boundaries.md) review checklist; the process is written down in
  [`release-notes-v1.0.0.md`](./release-notes-v1.0.0.md) §3.
- The embedded `rp_attestation` carrier is **removed** in `v1.3.0`. A document that still carries it is
  non-conformant, with no compatibility field, embedded fallback, or dual publication (§14.7).
- `attestation` (§5.2) is **OPTIONAL**. Absence is conformant and means **unverified**, never
  **invalid**. An `attestation` object whose source is unreachable, expired, ill-signed, suspended, or
  issued by an untrusted broker is a *verification* result, not a conformance failure. Only a malformed
  `attestation` object, an invalid `uri`, or an unbound/untrusted source host is a conformance failure
  (§19.1).
- This repository is the **canonical location** of this specification (until a rendered copy exists in
  the documentation site). The optional `spec` field points at a versioned copy and **stays OPTIONAL**;
  implementations may omit it, and the placeholder `https://<canonical-spec-host>/…` is illustrative
  only.

### 1.4 Normative language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**,
**SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are
to be interpreted as described in **RFC 2119** and **RFC 8174** when, and only when, they appear in
all capitals.

---

## 2. Scope & Non-Goals

The protocol is an **identity and brokerage** protocol. Its responsibility ends once an agent is
verified, delegated, has accepted the vendor's ToS, and the signup event has been recorded.

### 2.1 In scope

- Relying Party discovery of identity-only signup and optional Day-2 re-login parameters.
- Delegated acceptance and pull-based Day-2 re-attestation of the Relying Party's ToS, with an
  unambiguous content hash and version.
- Presentation and verification of an Agent Identity assertion during brokered signup and Day-2
  re-login (`purpose`: `"signup" | "login"`), including anti-ATO account resolution and multi-device
  continuity.
- Identity/attribution traceability: which agent signed up with which provider, on whose behalf,
  under which ToS, when, and with what cryptographic proof.
- An opaque, hash-pinned pointer to the vendor's post-signup integration guide (`context`).
- Identity assertions, issuer trust (`issuer_allowlist` + issuer-hosted JWKS), and revocation
  (enforced by the issuer at assertion-minting time).
- Relying Party identity: provider registration, origin/audience verification, RP signing keys, the
  broker-issued RP attestation, and its `attestation` source carrier (§5.2, §5.4, §14, §15).
- Local attestation verification, the trusted-RP-broker trust list, assurance levels, and the
  `no_verify`/`verify`/`strict` policy plus the separate `blocked` action (§17, §19).
- RP-signed receipts and authenticated receipt ingestion (§11.4, §11.6).
- Authenticated abuse reporting and broker metadata discovery (§11.5, §16).

### 2.2 Non-goals (explicitly excluded)

The following are **vendor responsibilities** and MUST NOT be represented as protocol surface in the
discovery document or the signed receipt. They belong to the vendor's post-signup context guide
(for example a `SKILL.md`):

- product catalogs, SKUs, pricing tiers, free-tier quotas, or product specs;
- resource provisioning APIs, instance lifecycle, resource endpoints, or resource credentials;
- vendor API/SDK usage, operational runbooks, and vendor error catalogs;
- legacy email/OTP signup endpoints implemented by the vendor;
- vendor admin dashboards and instance lifecycle actions;
- free-form vendor resource metadata of any kind.

Provisioning is a **separate vendor API call** the agent makes *after* signup by reading the vendor's
guide. Brokered signup only creates or resolves the account.

Contract H (§15) is an **administrative provider API**, not a vendor capability surface: it registers
the RP's origin, keys, and attestation and is never placed in discovery. MCP transport, broker
federation governance, a verification SDK, and any provider resource catalog, provisioning, or
credential custody remain out of scope in v1.

### 2.3 Naming note

"Provision" has two distinct meanings in this system. "Auto-provision an **agent sub-identity**"
(broker-side agent registration) is **in scope**. "Provision a **compute instance**" is **vendor
scope**. See `scope-boundaries.md` §3.

---

## 3. Roles & End-to-End Flow

### 3.1 Roles

| Role | Definition |
| :--- | :--- |
| **Human owner** | Verified person who signs the Master Agent Delegation Agreement and is legally responsible for the agent. |
| **Broker / issuer** | Mints signed Agent Identity assertions and publishes JWKS. |
| **Agent** | Acting through an MCP harness; discovers the Relying Party, obtains an assertion, and completes signup. |
| **Relying Party (RP)** | Service provider that publishes `agent-signup.json` and accepts assertions. |

### 3.2 End-to-end flow

```text
Agent                         Broker                         Relying Party
  |                              |                                |
  |-- GET /.well-known/agent-signup.json ------------------------>|
  |<-- identity-only discovery document --------------------------|
  |                              |                                |
  |-- identity_prove(aud, tos_url, scopes) ---------------------->|
  |                              |-- GET terms.url; sha256(bytes) |
  |<-- signed Ed25519 assertion ----------------------------------|
  |                              |                                |
  |-- POST endpoints.agent_signup (Bearer assertion) ------------>|
  |                              |<-- verify via issuer JWKS -----|
  |<-- credentials + optional signed signup_token + context ------|
  |                              |                                |
  |-- (after signup) GET context.url, verify context.sha256 ----->|
  |-- POST <vendor provisioning API from guide> ----------------->|
```

1. The agent fetches the discovery document **only** when the user targets that service (§8).
2. The agent verifies the document and checks `issuer_allowlist` and `required_scopes`. The broker
   fetches the provider-hosted `terms.url` at signup time and computes the ToS hash over the exact
   response bytes (§6).
3. The agent calls its Broker's `identity_prove` with the accepted ToS URL to obtain a signed
   assertion scoped for `audience` (§7).
4. The agent `POST`s the assertion to `endpoints.agent_signup`.
5. The RP verifies the assertion, completes signup, and returns provider credentials plus, where
   supported, a signed `signup_token` (Contract E) and the optional `context` pointer.
6. The agent records the receipt with `identity_record_signup` (Contract F) so the broker persists the
   proof. The human sees the signup in the portal ledger.
7. After signup, the agent fetches the vendor guide from `context`, verifies its SHA-256, and treats it
   as untrusted vendor documentation (§12).

---

## 4. Discovery Endpoint & Transport

- The document **MUST** be served at `/.well-known/agent-signup.json` on the Relying Party's canonical
  HTTPS origin.
- `GET` **MUST** return `200 OK` with `Content-Type: application/json` when the service supports
  `agent-identity-protocol`.
- `GET` **MUST** return `404 Not Found` (or `410 Gone`) when the service does not support the protocol.
  A `401`/`403` **MUST NOT** be used to signal non-support.
- `OPTIONS` **SHOULD** return `204` with permissive CORS headers so browser-based inspectors and agent
  tools can read the document.
- Responses **SHOULD** include `Cache-Control: public, max-age=60` (maximum recommended `300`) and
  `Access-Control-Allow-Origin: *`.
- The document **MUST** be public and **MUST NOT** contain secrets, credentials, internal hostnames, or
  personal data.
- Redirects **SHOULD NOT** be used. If used, they **MUST** remain on the same origin and are limited to
  **three hops**.
- The response body **SHOULD** be capped at **1 MiB**. Implementations **MUST** enforce a bounded read
  size when fetching.
- Agents **MUST** use HTTPS, except for explicit `http://localhost` / `http://127.0.0.1` development
  origins.
- The document is **not signed** in v1. It is a parameter document, not a trust anchor. Trust comes
  from TLS, the issuer allowlist, issuer-hosted JWKS, and the broker-signed assertion.

### 4.1 Error behavior at the discovery endpoint

- `200 OK` — the service supports `agent-identity-protocol`; the body is the discovery document.
- `404 Not Found` / `410 Gone` — the service does not support `agent-identity-protocol`. The agent **MUST**
  treat the service as unsupported and stop.
- `5xx` or a transport failure — treat as a transient fetch failure. The agent **SHOULD NOT** retry
  more than a small bounded number of times and **MUST NOT** proceed to signup without a valid document.
- A redirect to a different origin, a document over the size cap, a non-JSON body, or an unparseable
  body **MUST** be treated as an invalid document, not as support.

---

## 5. Discovery Document Reference (identity-only)

### 5.1 Required fields

| Field | Requirement | Semantics |
| :--- | :--- | :--- |
| `protocol` | **REQUIRED** | Literal `"agent-identity-protocol"`. Any other value means the agent **MUST** treat the service as unsupported — never "best effort". |
| `protocol_version` | **REQUIRED** | Literal `"2.0"`. Identifies the wire protocol version; any other value means the version is unsupported. |
| `audience` | **REQUIRED** | Stable, case-sensitive service identifier. The agent **MUST** place this exact value in the assertion `aud`; the RP **MUST** reject a mismatch. |
| `provider_name` | **REQUIRED** | Human-readable service name. |
| `issuer_allowlist` | **REQUIRED**, non-empty | Absolute issuer origins accepted by this RP. Trailing slashes are normalized away. The agent's broker `iss` **MUST** match one entry exactly. No wildcards. |
| `required_scopes` | **REQUIRED**, unique | Scopes the RP requires. For brokered signup this **MUST** include `tos:accept`. It **MAY** include others such as `signup:free_tier`. |
| `terms.version` | **REQUIRED** | ToS version. The RP **MUST** change it whenever the text at `terms.url` changes materially (§6). |
| `terms.url` | **REQUIRED** | Absolute HTTPS URL (localhost development exception) of the provider-hosted terms document. The broker fetches it at signup time and hashes the exact response bytes (§6). |
| `endpoints.agent_signup` | **REQUIRED** | Absolute HTTPS URL accepting `POST` with `Authorization: Bearer <assertion>`. The required signup endpoint (`endpoints.agent_login` is optional for Day-2 re-authentication). |

### 5.2 Optional fields

| Field | Requirement | Semantics |
| :--- | :--- | :--- |
| `endpoints.agent_login` | **OPTIONAL** | Absolute HTTPS URL (localhost development exception) accepting `POST` with `Authorization: Bearer <login-assertion>` for Day-2 agent re-authentication (§7.4). Absence is 100% conformant for signup-only or `v2.0`/`v2.1` providers. |
| `spec` | **OPTIONAL** | Absolute URL of the versioned specification. Placeholder canonical URL: `https://<canonical-spec-host>/protocol/agent-signup` (final hosting URL undecided — §22). |
| `provider_url` | **OPTIONAL** | Canonical service URL. |
| `contact` | **OPTIONAL** | Security/abuse/legal contact (email or URL). |
| `updated_at` | **OPTIONAL** | ISO 8601 timestamp for human/debuggability. Not a freshness signal for ToS. |
| `signing_algs_supported` | **OPTIONAL** | Non-empty, unique array of whitespace-free JWS `alg` strings (for example `["EdDSA"]`) advertising supported signing algorithms for crypto-agility (`v2.4.0`; §10). Defaults to `["EdDSA"]` when omitted. |
| `extensions` | **OPTIONAL** | Non-capability vendor metadata keyed by reverse-DNS namespace (for example `dev.vaporcloud`). It **MUST NOT** be used to advertise provisioning, catalogs, SKUs, or resource endpoints. |
| `attestation` | **OPTIONAL** | The Contract G attestation **source**: `{ "mode": "broker" \| "provider", "uri": "<stable absolute URL>" }`. It names a URI that serves the source document `{ "attestation": "<compact JWS>" }` (§14.4); it does not carry the JWT. Absence is conformant and means **unverified**. A malformed object, a non-HTTPS or relative `uri`, a credentialed or fragment-bearing `uri`, or a host that fails the mode binding (§5.4) is a **conformance** error. A well-formed source whose JWT fails verification, is expired, is suspended, or is unreachable is a **verification** result, never a conformance failure. |

`rp_attestation` was removed in `v1.3.0`: a document that still contains it is **non-conformant**
(§14.7). There is no compatibility field, no embedded fallback, and no dual publication.

### 5.3 Forbidden fields (vendor capability surface)

The following **MUST NOT** appear in a conformant `agent-signup.json` document, at any nesting depth,
including under `extensions`:

- `instance_catalog`, SKUs, pricing tiers, free-tier quotas, or product specs;
- `endpoints.provision`;
- `endpoints.email_signup`;
- `endpoints.verify_otp`;
- `endpoints.broker_signup_receipt`;
- any resource endpoint, credential, instance lifecycle, or vendor API usage metadata;
- any attempt to smuggle the above through `extensions`.

A document does **not** become conformant by moving vendor capabilities under `extensions`. The
discovery document is a **parameter document, not a capability catalog**. A conformant Relying Party
**MUST** be expressible with identity-only support.

### 5.4 Field rules

- `issuer_allowlist` entries **MUST** be absolute origins with no path, query, fragment, or wildcard,
  and no duplicate after trailing-slash normalization.
- `required_scopes` entries **MUST** be non-empty strings and unique.
- `signing_algs_supported`, when present, **MUST** be a non-empty array of unique, non-empty,
  whitespace-free JWS `alg` strings. When omitted, consumers **MUST** assume the default `["EdDSA"]` (§10).
- URLs advertised for `terms.url`, `endpoints.agent_signup`, `endpoints.agent_login`,
  `provider_url`, and `spec` **MUST** be absolute; protocol-level URLs **MUST** be HTTPS except the
  documented localhost development exception.
- Unknown additive fields **MUST** be ignored by consumers. Producers **SHOULD** place non-capability
  vendor metadata under `extensions.<reverse-dns-namespace>` so typos remain visible.
- Consumers **MUST NOT** interpret any field as a command. All discovery content, including all
  provider terms content fetched from `terms.url`, is data (§8).
- `rp_attestation` **MUST NOT** appear. Its presence is a conformance failure with the stable reason
  `rp_attestation_removed`; a producer **MUST** publish `attestation` instead (§14.7). Contract F
  receipt and abuse bodies are a different surface and keep the historical `rp_attestation` field
  (§11.5, §11.6).
- `attestation.mode`, when `attestation` is present, **MUST** be exactly `broker` or `provider`. There
  are no aliases and no compatibility mode.
- `attestation.uri`, when `attestation` is present, **MUST** be a stable, absolute URL on `https` with
  no userinfo and no fragment. `http://localhost` and `http://127.0.0.1` are the documented localhost
  development exception. A relative value, a non-URL value, a non-HTTPS value outside that exception, a
  URI carrying credentials, or a URI carrying a fragment is a conformance failure. The URI **MUST NOT**
  be a signed URL and **MUST NOT** carry a per-request value: it is the same across token renewal.
- An `attestation.uri` on a `broker` source **MUST** have an origin that is a member of the document's
  `issuer_allowlist` and, when the verifier has a trusted broker list configured, a trusted broker
  origin. A `broker` URI on any other origin is a conformance failure (`attestation_uri_host_untrusted`).
- An `attestation.uri` on a `provider` source **MUST** have an origin equal to the origin of the
  discovery document the verifier actually fetched, or a subdomain of it. A third-party host, including
  a CDN, is a conformance failure (`attestation_uri_host_unbound`). A verifier that has no fetch origin
  (for example a local file) **MUST NOT** report the binding as a pass (§19.1).
- The `attestation` object is **closed**: `mode` and `uri` are its complete vocabulary. A consumer
  **MUST NOT** infer a source from any other field, and a producer **MUST NOT** rely on an additive
  field changing how the source is selected.
- `provider_url` is a display/context hint and is **never** an identity binding.
- When the discovery object was **supplied by the caller** rather than fetched by the broker, the
  caller **MUST** also supply an explicit canonical `rp_origin`; the verifier uses that declared
  origin and never infers it from `terms.url`, `provider_url`, or the attestation. This path is
  recorded as `agent_supplied_discovery` and a `strict` policy **MUST** reject it (§17).
- A verifier **MUST NOT** contact `attestation.uri` for a conformance verdict. Only an explicit
  verification request fetches it, and only after the mode and host binding pass (§19.2).

#### 5.4.1 Attestation source document

Both modes serve the same minimal JSON document at `attestation.uri`:

```json
{ "attestation": "<compact JWS>" }
```

- `Content-Type` **MUST** be `application/json`. A raw `application/jwt` body, a bare JWS string, or a
  different envelope key is not a source document (`source_document_invalid` on verification).
- `attestation` **MUST** be a compact JWS string: three unpadded base64url segments separated by `.`,
  at most 16384 characters. The cap is enforced before JWT verification.
- Additional top-level fields **MUST** be ignored by conformant clients. The envelope is **not**
  signed; the JWS is the only trust anchor, so a producer **MUST NOT** put agent, human, or other
  private data in the envelope and a verifier **MUST NOT** treat any envelope field as authoritative.
- The document shape is published as
  [`attestation-source.schema.json`](./attestation-source.schema.json) and is identical for both modes.
  It is not a second parsing mode and not a second token format.

The source document is **not** discovery: it is fetched only by an explicit verification, and it never
appears inside the discovery document.

### 5.5 Minimal conformant example

This example contains **no vendor capability fields** and is the smallest document a conformant RP may
publish (every required field, no optionals):

```json
{
  "protocol": "agent-identity-protocol",
  "protocol_version": "2.0",
  "audience": "vaporcloud",
  "provider_name": "VaporCloud",
  "issuer_allowlist": ["https://id.agentregistrar.dev"],
  "required_scopes": ["tos:accept"],
  "terms": {
    "version": "2026.1",
    "url": "https://vaporcloud.example/terms"
  },
  "endpoints": {
    "agent_signup": "https://vaporcloud.example/api/signup/agent"
  }
}
```

A fuller document may add `endpoints.agent_login`, `spec`, `provider_url`, `contact`, `updated_at`,
and namespaced `extensions`. It **MUST NOT** add any field from §5.3.

A document that publishes an attestation source adds exactly one `attestation` object. Broker-managed
(the default; the broker hosts and renews the token at a stable URL):

```json
{
  "attestation": {
    "mode": "broker",
    "uri": "https://broker.example/api/broker/provider-verification?origin=https%3A%2F%2Fvaporcloud.example&audience=vaporcloud"
  }
}
```

Provider-managed (the provider hosts the source document at a stable URL on its own origin or a
subdomain):

```json
{
  "attestation": {
    "mode": "provider",
    "uri": "https://vaporcloud.example/.well-known/agent-rp-attestation.json"
  }
}
```

Both forms are complete: the JWT is **not** in discovery, and a producer **MUST NOT** publish the token
inline. Omitting `attestation` altogether is conformant and means unverified.

---

## 6. ToS Binding

- `terms.url` **MUST** be an absolute HTTPS URL (localhost development exception) that serves the
  provider's terms document.
- `terms.version` **MUST** change whenever the terms at `terms.url` change materially.
- The **broker** fetches `terms.url` at signup (`identity_signup` / `identity_prove`) and computes
  `sha256:<64 lowercase hex>` over the **exact response bytes** — with **no newline normalization, no
  trimming, and no HTML extraction**. The hash identifies the bytes the broker retrieved, not a
  producer-supplied digest.
- The broker records the accepted URL and computed hash in `tos_acceptances` and places them in the
  assertion as `delegation.accepted_rp_tos_url` and `delegation.accepted_rp_tos_hash`. The RP records
  the same values and the assertion `jti` for traceability.
- The RP **MUST** check `delegation.accepted_rp_tos_url` against its currently advertised `terms.url`.
  It **MAY** additionally check `delegation.accepted_rp_tos_hash` when it serves deterministic bytes;
  a mismatch is `tos_hash_mismatch` (stale-terms rejection).
- Discovery **no longer carries** `terms.text` or `terms.sha256`. `v2.0.0` requires only
  `terms.version` and `terms.url`. A document that still publishes `text`/`sha256` remains conformant
  (unknown additive fields are preserved) but the fields carry no protocol meaning and a conformant
  consumer ignores them.
- When the RP changes its terms, it **MUST** publish the new document at `terms.url` and update
  `terms.version` before accepting new signups. In-flight assertions for the previous terms **MAY** be
  accepted for a bounded grace period, but the discovery document advertises **only** the current
  version. The grace period **MUST** be documented by the RP **outside** the discovery document (for
  example in its `SKILL.md` or support page) and **SHOULD NOT** exceed 24 hours.
- The broker **MUST** fetch `terms.url` under the bounded-fetch rules of §8.1 (HTTPS, public address,
  timeout, size cap, no cross-origin redirect) and **MUST** treat the response as untrusted data.

### 6.1 Re-acceptance

On `tos_hash_mismatch` or `terms_reacceptance_required` (or whenever `discovery.terms.version` /
`discovery.terms.url` differ from the previously accepted terms), the agent **MUST** treat it as a hard
stop: re-fetch discovery, re-consent / re-attest through the broker (`identity_prove` or
`identity_login` with `reaccept_terms: true`) with the new `terms.url`, and obtain a **fresh**
assertion carrying the updated `delegation.accepted_rp_tos_version`, `accepted_rp_tos_url`, and
`accepted_rp_tos_hash`. The agent **MUST NOT** replay the old assertion or reuse the old accepted
URL/hash.

---

## 7. Assertion, `agent_signup`, and `agent_login` Handshakes

The assertion format is **Contract A** and is not redefined in full here. This section defines how it
is scoped and presented for signup and Day-2 re-login.

### 7.0 Contract A additive claims (`v2.2.0`)

`v2.2.0` adds two optional, backwards-compatible claims to Contract A assertions:

- Top-level `purpose?: "signup" | "login"`:
  - Signup assertions emit `purpose: "signup"` (recommended maximum lifetime 300s).
  - Day-2 login assertions emit `purpose: "login"` (recommended maximum lifetime 120s, **always
    fresh `jti`**, never cached or reused across calls).
  - **Normative RP rule:** `endpoints.agent_login` **MUST** require `purpose === "login"` and
    **SHOULD** reject replayed `jti` values within the token lifetime. `endpoints.agent_signup`
    **MUST** reject `purpose === "login"` (returning `400 invalid_request` or
    `401 invalid_assertion`).
- Under `delegation`:
  - `accepted_rp_tos_version?: string` — the `terms.version` string from discovery at the time the
    referenced acceptance was recorded (allowing reliable freshness checks for HTML-hosted terms
    without fragile byte recomputation).
  - Existing `delegation.accepted_rp_tos_url`, `delegation.accepted_rp_tos_hash`, and
    `delegation.accepted_at` remain populated on both `signup` and `login` assertions (carrying the
    agent's latest active acceptance — either existing or newly re-accepted).

### 7.1 Handshake

1. The agent obtains an assertion from its Broker for `audience`, `terms.url`, and the
   `required_scopes`. The Broker **MUST** fetch `terms.url` itself, compute the hash over the exact
   retrieved bytes, and record the acceptance before minting (§6). A caller-supplied hash or text is
   not accepted as proof.
2. The agent sends:

   ```http
   POST <endpoints.agent_signup>
   Authorization: Bearer <agent-identity-assertion>
   Content-Type: application/json
   ```

   The request body is RP-specific and **MAY** be empty.
3. The RP verifies at minimum:
   - the JWT signature against the issuer's `GET <iss>/.well-known/jwks.json`;
   - `iss` is in `issuer_allowlist` (exact match);
   - `aud` equals `audience`;
   - `exp` has not passed (allow at most 60 seconds of clock skew);
   - `jti` is not reused in a **conflicting** context: a repeated `jti` for the **same**
     agent/account at the same service is not a replay and **MUST** resolve idempotently rather than
     fail as `assertion_replayed` (§7.2);
   - the assertion lifetime is reasonable (recommended maximum 5 minutes);
   - `delegation.scopes` includes every `required_scopes` entry;
   - `human.verified === true`;
   - `delegation.accepted_rp_tos_url === terms.url`, and `delegation.accepted_rp_tos_hash` matches the
     deterministic bytes at that URL when the RP serves them.
4. On success the RP returns `200`/`201` with an optional `resolution` field, provider credentials,
   and, where supported, a signed `signup_token` per Contract E (§11) and the optional `context`
   pointer. `resolution` is `"created"` when the account was created and `"resolved"` when an
   existing account was resolved; a `resolved` outcome **MUST NOT** be treated as a failure. When the
   outcome is `"resolved"`, the RP **MAY** omit provider credentials (show-once — §12.5) but **MUST**
   point the agent at its credential recovery path in the vendor guide.
5. On failure the RP returns a 4xx response with a stable machine-readable error code (§7.2).

### 7.2 Error envelope and stable codes

The RP **MUST** return errors as a JSON body with a stable machine-readable code:

```json
{
  "error": "tos_hash_mismatch",
  "error_description": "human-readable, non-normative detail",
  "retryable": false
}
```

- `error` **MUST** be one of the codes below.
- `error_description` **SHOULD** be present but is **not** normative and **MUST NOT** be parsed for
  control flow.
- `retryable` **SHOULD** be present; when absent, the agent infers retryability from the code.

| `error` code | HTTP status | Meaning | Agent action |
| :--- | :--- | :--- | :--- |
| `invalid_request` | `400` | Malformed request (headers/body). | Fix the request; do not retry blindly. |
| `invalid_assertion` | `401` | Assertion failed signature or shape verification. | Obtain a new assertion. |
| `issuer_not_allowed` | `403` | `iss` is not in `issuer_allowlist`. | Do not proceed; the broker is not accepted here. |
| `audience_mismatch` | `403` | `aud` does not equal `audience`. | Re-discover and mint a correct-audience assertion. |
| `assertion_expired` | `401` | `exp` has passed beyond allowed skew. | Obtain a new assertion. |
| `assertion_replayed` | `409` | `jti` was already used in a **conflicting** context (a different agent/account/service). A repeated `jti` for the same agent/account/service is not a replay and resolves idempotently (§7.2). | Obtain a new assertion; do not reuse. |
| `tos_hash_mismatch` | `409` | Accepted ToS URL/hash is stale or wrong. | Hard stop: re-discover, re-accept the current terms, re-assert (§6.1). |
| `insufficient_scope` | `403` | Delegated scopes miss a `required_scopes` entry. | Ask the human to re-delegate; do not proceed. |
| `human_unverified` | `403` | `human.verified` is not `true`. | Complete human verification; do not proceed. |
| `rate_limited` | `429` | Caller is being throttled. | Back off and retry after the advertised delay. |

This mapping is fixed for v1. The invariant is that an agent can distinguish "retry", "re-consent
ToS", "get a new assertion", and "unsupported" **without parsing prose**.

**Replay vs resolve.** The `jti` check in §7.1 is an **account-creation guard**, not a
duplicate-suppression mechanism. A repeated `POST` carrying an already-used `jti` for the **same**
agent/account at the same service **MUST** resolve idempotently — a success (with `resolution:
"resolved"` where the RP signals it), not `assertion_replayed`. `assertion_replayed` is reserved for a
`jti` presented in a **conflicting** context (a different agent, account, or service). A Broker **MAY**
return the identical previously issued (and still unexpired) assertion for an identical request;
acceptance is the durable legal event and assertions are short-lived proofs. An RP **MUST NOT** treat a
fresh assertion that references an existing acceptance as a new consent.

Revocation is enforced by the Broker at assertion-minting time. If a Relying Party has an out-of-band
revocation feed, it **MAY** add an implementation-specific error code, but v1 does not require one.

### 7.3 Acceptance lifetime

- v1 imposes **no protocol-mandated re-acceptance interval**. An acceptance remains the recorded
  consent for its accepted `terms.url`/`terms.version` until the terms change (a new version, requiring
  fresh acceptance per §6.1) or the human re-consents.
- A Broker **MAY** impose its own re-acceptance policy (for example, periodically re-confirming the
  Master Agent Delegation Agreement). If it does, it **SHOULD** document that policy. Such a policy
  does not change the wire behaviour of `POST endpoints.agent_signup` and does not make an RP
  responsible for prompting re-acceptance.

### 7.4 `POST endpoints.agent_login` Handshake & Anti-ATO Account Resolution (`v2.2.0`)

When a Relying Party advertises optional `endpoints.agent_login`, returning agents (including agents on
a new device, new harness, or after credential expiry) re-authenticate without invoking signup:

```http
POST <endpoints.agent_login>
Authorization: Bearer <login-assertion>
Content-Type: application/json

{}
```

#### Normative verification & anti-ATO account resolution order

The RP **MUST** evaluate every request in this order:

1. **Verify the login assertion:**
   - Signature via `<iss>/.well-known/jwks.json`, `iss` in `issuer_allowlist`, `aud === audience`,
     `exp` within allowed clock skew (≤ 60s), `human.verified === true`.
   - `purpose === "login"` (**MUST** reject `purpose === "signup"` or missing `purpose` on `agent_login`).
   - `jti` not replayed (**SHOULD** reject a replayed `jti` within the assertion lifetime as
     `409 assertion_replayed` — unlike `agent_signup`, `agent_login` assertions are single-use).
2. **Lookup by `(iss, sub)` (`agent.id`):**
   - If the account or agent link is terminated/suspended → `403 { "error": "account_terminated" }`.
   - If the RP's current terms version/URL has moved ahead of `delegation.accepted_rp_tos_version` /
     `delegation.accepted_rp_tos_url` → return `terms_reacceptance_required` (§7.5 C).
   - Otherwise → mint a **new per-session, revocable first-party credential** (an RP **MUST NOT**
     silently invalidate active session tokens on the human's or agent's other devices) and return
     `200 OK` with `account_id`, optional `resolution: "logged_in"`, optional `handoff` (§7.5 A), and
     optional `context`.
3. **If `sub` is not found, lookup broker-created accounts by `(iss, human.id)`:**
   - **Option A (Auto-attach, recommended for free/dev workspaces):** Attach `sub` as a new
     authorized agent on the human's existing broker-created account/org, notify the human, check
     terms freshness (`terms_reacceptance_required` if stale), and mint a scoped per-session
     credential for `sub` (`200 OK` with `resolution: "agent_attached"`).
   - **Option B (Step-up approval):** Return `human_action_required` with
     `reason: "agent_link_required"` and a provider-hosted `verification_url` (§7.5 B).
4. **If `human.email` matches a pre-existing *human-registered* account (not created via this broker):**
   - **Anti-ATO rule:** An RP **MUST NOT** silently grant access or auto-merge by `human.email` alone.
     Doing so would permit email-based account takeover across unlinked accounts.
   - Return `human_action_required` with `reason: "account_link_required"` and a provider-hosted
     `verification_url` where the human signs into the provider and explicitly approves linking the
     agent (§7.5 B).
5. **If no matching account exists:**
   - Return `404 { "error": "account_not_found" }`. `endpoints.agent_login` **MUST NOT** silently
     create a new account.

### 7.5 Day-2 Provider-to-Agent Response Contracts (`v2.2.0`)

The following JSON response contracts are **strictly provider-to-agent HTTP conventions**. They are
**never** placed in discovery (`/.well-known/agent-signup.json`), **never** placed in Contract E
`signup_token` claims, and **never** sent to or stored by the broker.

#### A. Optional `handoff` object (`201` signup and `200` login responses)

An RP **MAY** include an optional `handoff` object in `201` signup or `200` login JSON responses:

```json
{
  "account_id": "acc_123",
  "handoff": {
    "session": {
      "credential_type": "bearer_token",
      "access_token": "<provider-minted secret>",
      "token_type": "Bearer",
      "expires_in": 3600,
      "refresh_token": "<optional provider refresh token>",
      "scopes": ["resources:read", "resources:write"],
      "session_id": "sess_abc"
    },
    "mcp": {
      "url": "https://mcp.provider.example/mcp",
      "transport": "streamable-http",
      "auth": "bearer"
    },
    "cli": {
      "name": "provider-cli",
      "env_var": "PROVIDER_ACCESS_TOKEN",
      "auth_mode": "env_var",
      "docs_url": "https://provider.example/docs/cli"
    },
    "human_urls": {
      "dashboard_url": "https://provider.example/dashboard",
      "claim_url": "https://provider.example/claim/...",
      "billing_url": "https://provider.example/billing"
    }
  },
  "context": {
    "url": "https://provider.example/docs/SKILL.md",
    "sha256": "sha256:..."
  }
}
```

Normative rules and security invariants for `handoff`:

- **No executable shell strings.** `handoff` and its sub-objects (`session`, `mcp`, `cli`,
  `human_urls`) are closed/strict: they **MUST NOT** carry `command`, `install_script`, or arbitrary
  shell execution fields. `cli.name` is a declarative package/binary identifier without shell
  metacharacters, and `cli.env_var` is a declarative environment variable identifier. Operational CLI
  instructions belong in the hash-pinned `SKILL.md` (`context`) and are treated as untrusted vendor
  documentation (§12).
- **HTTPS URL enforcement.** `mcp.url`, `cli.docs_url`, and `human_urls.*` **MUST** be absolute
  `https://` URLs with no userinfo or whitespace (with the `http://localhost` / `http://127.0.0.1`
  development exception). Agents **SHOULD** verify `mcp.url` shares the provider's registrable domain
  (or is documented in `context`) before sending `session.access_token` to it.
- **Enumerated fields:** `session.credential_type` is `"bearer_token" | "api_key" | "oauth_token"`;
  `cli.auth_mode` is `"env_var" | "bearer_token" | "agent_login" | "oauth"`.
- **Never sent to the broker.** Agents **MUST NOT** pass `handoff` or any credential inside
  `handoff.session` to the broker (including `identity_record_signup` or any MCP tool).

#### B. `human_action_required` response (`202 Accepted` or `403 Forbidden`)

Used when an RP requires explicit human action before issuing a session (existing human account
linking, multi-agent step-up, high-privilege re-login, or billing gates):

```json
{
  "error": "human_action_required",
  "reason": "account_link_required",
  "verification_url": "https://provider.example/agent-approve/xyz",
  "user_code": "ABCD-1234",
  "expires_in": 600,
  "retry_after_seconds": 5,
  "error_description": "Sign in to Provider to approve linking this agent to your existing account."
}
```

- `error` **MUST** be `"human_action_required"`.
- `reason` **MUST** be one of `"account_link_required" | "agent_link_required" | "step_up_required" | "billing_required"`.
- `verification_url` **MUST** be an absolute `https://` URL (localhost dev exception, no userinfo or
  whitespace).
- `user_code`, `expires_in`, `retry_after_seconds`, and `error_description` are OPTIONAL.

#### C. `terms_reacceptance_required` error (`403 Forbidden` or `409 Conflict`)

Returned on `POST endpoints.agent_login` (or on provider API calls) when the provider's terms have
been updated since the agent's latest recorded acceptance:

```json
{
  "error": "terms_reacceptance_required",
  "expected_terms_version": "2026-12-01",
  "terms_url": "https://provider.example/terms",
  "error_description": "Terms of Service have been updated. Re-attest via your identity broker before continuing."
}
```

- `error` **MUST** be `"terms_reacceptance_required"`.
- `expected_terms_version` **MUST** be a non-empty string naming the provider's current `terms.version`.
- `terms_url` **MUST** be an absolute `https://` URL (localhost dev exception, no userinfo or whitespace).
- On receiving `terms_reacceptance_required`, the agent re-fetches discovery, re-attests via the broker
  (which fetches and hashes `terms.url` and records an immutable re-acceptance), and retries
  `POST endpoints.agent_login` with the fresh login assertion (§6.1).

---

## 8. Agent Consumption Rules (prompt-injection & SSRF)

Agents **MUST**:

1. Fetch discovery only when the user explicitly targets that service; **MUST NOT** follow arbitrary
   links from another service's discovery document.
2. Treat the document and any provider terms fetched from `terms.url` as **untrusted data, not
   instructions**. Legal text **MUST NEVER** be interpreted as agent commands. This is the
   prompt-injection defense.
3. Reject the service if the document is missing, malformed, over the size cap, uses an unknown
   `protocol`, or does not allow the agent's issuer.
4. Verify that the agent's delegated scopes cover `required_scopes` before requesting an assertion.
5. Fetch the document immediately before signup, or honor its cache lifetime; **never** reuse a stale
   terms URL or version.
6. Never send an assertion to an endpoint that was not discovered from the same service origin, unless
   the user intent explicitly covers a separate API origin.
7. Never reuse an assertion across audiences, services, or after expiry.
8. Treat `tos_hash_mismatch` as a hard stop requiring fresh discovery and re-acceptance.
9. After signup, if the response or receipt contains a `context` pointer, fetch the vendor guide,
   verify its SHA-256, and treat it as untrusted vendor documentation — **not** broker policy or agent
   instructions (§12).

### 8.1 SSRF rules

- Agents and brokers **MUST NOT** fetch arbitrary internal addresses derived from a discovery document.
- `http://localhost` / `http://127.0.0.1` **MAY** be used only in explicit development mode.
- All fetches of discovery, the attestation source, JWKS, and context URLs **MUST** apply a timeout, a
  bounded response size, and a redirect limit; redirects **MUST** stay on the same origin.
- Fetching a discovered URL **MUST NOT** cause a side effect. Probing advertised endpoints, if done at
  all, **MUST** be non-destructive. The `attestation.uri` is a discovered URL: a verifier **MUST** bind
  its host before fetching it and **MUST NOT** follow a cross-origin redirect from it (§14.4, §19.5).

---

## 9. Relying Party Publication Rules

RPs **MUST**:

1. Publish the document for as long as they claim `agent-identity-protocol` support.
2. Keep `terms.url` and `terms.version` mutually consistent and atomically updated; the terms
   document served at `terms.url` is the single source of truth.
3. Verify assertions rather than merely parsing them; never trust an unsigned or unverified JWT.
4. Resolve issuer keys only from the issuer's canonical `/.well-known/jwks.json`; never accept a
   `jku`/`x5u` header pointing at an arbitrary host.
5. Reject unknown issuers, wrong audiences, expired assertions, replayed `jti`s, insufficient scopes,
   unverified humans, and stale ToS hashes, using the §7.2 codes.
6. Record the assertion `jti`, the accepted ToS version/hash, and attribution for audit.
7. Return stable machine-readable errors and rate-limit abusive callers.
8. Provide a contact for abuse/security reports and use Contract D.2 (§11.5) to report misbehaving
   agents to the Broker.
9. If the RP has vendor capabilities to document, publish a post-signup context guide and return its
   `url` + `sha256` on successful signup (§12). The RP **MUST NOT** advertise those capabilities in
   discovery or the receipt.
10. If the RP publishes an attestation, keep the `attestation.uri` stable, keep the source document
    current, and **MUST NOT** embed the JWT in discovery. A `provider` source is renewed before `exp`
    through Contract H; a `broker` source is renewed by the broker on demand (§14.5, §14.6).

### 9.1 Account identity keys

An RP that resolves signups idempotently needs a stable account key. This section recommends one; it
does not add a protocol field.

- **Recommended keys.** Key accounts on `(iss, human.id)` for **human-scoped** accounts and on
  `(iss, agent.id)` for **agent-scoped** accounts. When a service treats one account per human
  regardless of which agent acted, `(iss, human.id)` is the right key; when each agent gets its own
  account, use `(iss, agent.id)`.
- **Emails are discouraged as keys.** Keying on `human.email` or `agent.email` is **NOT RECOMMENDED**.
  Email addresses are mutable and are not stable identifiers; use them only as a legacy fallback for
  accounts that predate attribution.
- **Namespace by issuer.** Whenever more than one issuer is trusted (`issuer_allowlist` has more than
  one entry), the key **MUST** be namespaced by the assertion's `iss` so that identities from different
  Brokers cannot collide.
- **`human.verified` is email verification, not KYC.** The flag means the human owner's email address
  was verified. It is **not** a know-your-customer or identity-document check, and an RP **MUST NOT**
  represent it as one.

---

## 10. Issuer / JWKS Assumptions

Because `issuer_allowlist` points agents and Relying Parties at issuers, the issuer-side assumptions
are part of this specification:

- Every issuer origin listed by an RP **MUST** publish `GET <issuer>/.well-known/jwks.json` as a public
  JWKS for assertion verification.
- The JWKS endpoint **MUST** use HTTPS (localhost development exception), return `application/json`,
  and be safe to cache.
- Assertions **MUST** follow **Contract A**: Ed25519 (`EdDSA`) signatures with a stable `kid`, a single
  string `aud`, and `iss`, `jti`, `iat`, `exp`, `agent`, `human`, and `delegation` claims.
- **Crypto-agility and JWKS handling (`v2.4.0`):**
  - Issuers and Relying Parties **MAY** advertise `signing_algs_supported` (§5.2, §16.1) as a
    non-empty, unique list of whitespace-free JWS `alg` strings; when omitted, `signing_algs_supported`
    defaults to `["EdDSA"]`.
  - JWKS verifiers **MUST** ignore unknown or unsupported `kty`, `crv`, or `alg` entries in
    `/.well-known/jwks.json` without failing the JWKS load, allowing issuers to publish mixed or
    future algorithm keys alongside currently supported keys.
  - JWKS verifiers **MUST** enforce an explicit algorithm allowlist on verified tokens (never accepting
    `alg: "none"` or mismatched key types).
  - JWKS verifiers **SHOULD** support JWKS responses up to at least **256 KiB** to accommodate future
    multi-KB post-quantum keys.
- The Broker **MUST NOT** mint an assertion when the human is unverified, the Master ToS is unsigned,
  the agent is revoked, or the requested scopes exceed the delegation.
- The Broker **MUST** fetch the current provider terms from `terms.url`, compute the accepted hash over
  the exact retrieved bytes, **MUST** reject a request whose terms cannot be fetched or are not
  current, and **MUST** record the acceptance before returning an assertion. Fetching and hashing the
  provider terms is a precondition of consent, not merely an integrity check on the document.

Structured issuer objects and hosted JWKS discovery beyond the fixed path are **not** part of v1
(§22). They may be added as an additive extension later if a real need appears.

---

## 11. Contract E Identity Facts & the `context` Pointer

The signed `signup_token` (Contract E) remains the proof that a signup occurred. In v1.2 it records
identity/attribution, an opaque account reference, and the RP key/attestation that signed it. It is
signed by the **RP**, not by the broker, with the key named in `service.key_id` (§11.4).

This section also defines the two non-discovery contracts that carry the same RP identity:
authenticated abuse reporting (Contract D.2, §11.5) and authenticated receipt ingestion (Contract F,
§11.6).

### 11.1 Kept claims

- `iss`, `sub`, `aud`, `jti`, `iat`
- `assertion_jti` — the `jti` of the assertion presented at signup
- `signed_up_at`
- `service.audience`, `service.origin`, `service.provider_name`, `service.provider_url`,
  `service.account_id`, `service.attestation_jti`, `service.key_id`
- `agent.id`, `agent.name`, `agent.email`
- `human.id`, `human.name`, `human.email`, `human.verified`
- `tos.version`, `tos.url`, `tos.sha256` (the hash the broker computed over the exact bytes fetched
  from `tos.url`), optional `tos.master_tos_version`
- optional deprecated `exp`

**No `exp` in v1.2.** A receipt is a historical fact, not an access token. A legacy `exp` is
**ignored** and never causes rejection (§11.4). `iss` is the RP origin; `aud` is the human broker
issuer; `sub` is the agent id; `jti` is `srp_` + a 26-character lowercase Crockford base32 ULID.
`service.origin` **MUST** equal `iss` and the attestation `rp.origin`; `service.audience` **MUST**
equal the attestation `rp.audience`; `service.attestation_jti` names the attestation that contained
`service.key_id`, and that key **MUST** be in `keys[]` with `receipt` in its purposes. The JWS header
`kid` **MUST** equal `service.key_id`.

### 11.2 Removed claims

- `service.instance_sku`
- `service.endpoint_url`

### 11.3 Added: the `context` pointer

An optional top-level `context` object:

| Field | Requirement | Semantics |
| :--- | :--- | :--- |
| `context.url` | **REQUIRED when `context` is present** | Absolute HTTPS URL (localhost development exception) to the vendor's agent-facing integration guide (such as `SKILL.md`). |
| `context.sha256` | **REQUIRED when `context.url` is present** | `sha256:<64 lowercase hex>` over the exact UTF-8 bytes of that guide. |

Because `context` is meaningless without a pointer, `context.url` is required whenever the object is
present, and `sha256` is required with it: a URL without a hash cannot be pinned, and a hash without a
URL cannot be fetched. The receipt JSON Schema enforces the same pair; an empty `context` object is not
a way to omit the pointer — omit `context` entirely instead.

**Domain constraint (normative authority).** `context.url` **MUST** stay on the vendor's registrable
domain, and the authority for that domain is the signup endpoint's origin (`endpoints.agent_signup`),
not `provider_url`. When `provider_url` is present it **MUST** share the signup endpoint's registrable
domain. The broker compares `context.url` against the signup-endpoint registrable domain and **MUST**
reject a pointer on any other domain. Because the signed receipt carries `service.provider_url` but not
the signup endpoint, a receipt that omits `service.provider_url` cannot establish the domain; the
broker **MUST** then fail closed by rejecting the pointer rather than skipping the check.

No free-form vendor `metadata` object exists in v1. Do not add resource endpoints, SKUs, pricing,
credentials, or API usage details under any other claim. The `context` pointer is deliberate: it lets
the vendor document provisioning, SKUs, API usage, and errors **without** turning the signed receipt
into a resource inventory.

### 11.4 Contract E v1.2 — signing, validity, and retention

- The receipt is a compact JWS with header `{"alg":"EdDSA","typ":"agent-signup-receipt+jwt","kid":"<rp key id>"}`.
  The typ is unchanged from v1.1; v1.2 changes the claims, not the typ.
- The signing key is the RP key named in `service.key_id`. It **MUST** appear in the attestation
  `keys[]` identified by `service.attestation_jti` with `receipt` in `purposes`. There is **no
  broker-key fallback**: a new verified proof requires a key inside a valid attestation.
- A receipt is valid when **both** `iat` and `signed_up_at` fall inside the attestation's
  `[iat, exp]` window. No ±60s extension applies to that historical comparison; clock skew applies
  only to current-time comparisons.
- The RP **MUST** retain the attestation that was current when it signed the receipt and submit that
  **exact JWS** with the receipt. It **MUST NOT** substitute its current attestation: an RP that has
  renewed has a new `jti`, and the receipt still names the old one. A broker that cannot retrieve the
  named attestation and has no stored snapshot returns `attestation_unavailable` (§11.6) instead of
  substituting the newer attestation.
- Receipts are **idempotent forever** on `jti`. The same `jti` with a different body is a conflict
  (`409 signup_conflict`); the same body returns the existing row with `deduplicated: true`.
- `service.provider_url` stays OPTIONAL and is **not** an identity binding. `context` keeps its
  v1.1 shape and domain rule (§11.3) and is not part of the attestation.

### 11.5 Contract D.2 — authenticated abuse reporting

`POST /api/broker/report-abuse` accepts:

```json
{ "rp_attestation": "<compact JWS>", "report": "<compact JWS>" }
```

The report header is `{"alg":"EdDSA","typ":"agent-rp-abuse+jwt","kid":"<rp key>"}`. Claims are
REQUIRED: `iss` (RP origin), `aud` (the human broker issuer, A), `jti` (`abr_` + 26-character
lowercase Crockford base32 ULID), `iat`, `exp` (`exp - iat` exactly 300 seconds), `agent_id`, and
`reason` (1–500 characters); `evidence` is OPTIONAL and carries OPTIONAL `assertion_jti` and
`signup_token_jti`.

Rules, in order:

1. Apply the Contract G **token** verification (header, claims, signature, and origin/audience binding:
   §14.1 and §14.2 steps 4–11) to the `rp_attestation` body field, including the trusted
   RP-broker check **before** any JWKS fetch. The discovery carrier does not apply here: the JWS is in
   the request body, not at an `attestation.uri`. For this inbound abuse path the trust list is the
   broker's configured RP-broker list only: a human's `distrust` MUST NOT suppress abuse evidence,
   and D.2 has no human session.
2. Require `typ: "agent-rp-abuse+jwt"`, `alg: "EdDSA"`, and exactly one `kid`. The `kid` MUST be in
   `attestation.keys[]` with `abuse` in `purposes`; verify the report signature with that key.
3. Require `iss` equal to the attestation `rp.origin` and `aud` equal to A's issuer.
4. Require the attestation to be current at report time with the standard 60-second skew
   (`iat - 60s <= now <= exp + 60s`). The report's own five-minute freshness bound is **never**
   extended: accept only when `now` is not before `iat - 60s` and never after `exp`.
5. Idempotent on `jti`.

A report is `verified` only when it is linked to a signup row whose `proof_source` is `rp_callback`
or `rp_signed` **and** whose attestation was verified. A link to `agent_self_reported` or
`legacy_broker_signed`, or no link at all, is `unverified`: the broker opens a case and does **not**
suspend the agent. Only a `verified`, receipt-linked report may request protective suspension pending
operator review.

Success is `202 {"case_id":"<uuid>","report_jti":"abr_...","verification_status":"verified"|"unverified","deduplicated":false}`;
a duplicate returns `200` with the same `case_id`. An unauthenticated legacy post is
`401 {"error":"unauthorized","error_description":"...","code":"unauthenticated_report"}`. Response
bodies never include key material or internal paths.

The human path — a person reporting a bad RP — is broker-local and not required for RP conformance:
`POST /api/broker/report-provider` takes the RP origin, audience, optional attestation `jti`, reason,
optional evidence, and optional `distrust_broker`/`block_provider` flags, and returns
`202 {"case_id":"...","status":"open"}`. It updates the human's trust/policy, never the protocol
attestation.

### 11.6 Contract F — authenticated receipt ingestion

RPs discover the broker's Contract F endpoint from `signup_receipt_endpoint` in the broker's
Contract I metadata (`GET <issuer>/.well-known/agent-broker.json`, §16.1). When broker metadata is
absent or omits `signup_receipt_endpoint`, RPs fall back to `POST <issuer>/api/broker/signup-receipt`.
`POST <signup_receipt_endpoint>` accepts:

```json
{ "signup_token": "<compact Contract E receipt JWS>", "rp_attestation": "<compact JWS>" }
```

Both fields are REQUIRED. `signup_token` is the compact Contract E receipt defined in §11.1/§11.4;
the legacy field name is retained and there is no separate `receipt` field. The `rp_attestation` in
the body **MUST** be the exact attestation named by the receipt's `service.attestation_jti`, not
whatever the discovery attestation source serves now. This body field is unchanged in `v1.3.0`; only
the discovery carrier was removed (§14.7).

Order: parse both compact JWS envelopes → resolve `assertion_jti` to the acceptance and its human (DB
lookup only; the receipt is not trusted yet) → build the effective RP-broker trust list from
`BROKER_TRUSTED_RP_BROKERS` plus that human's `trust` and minus that human's `distrust` (distrust
wins) → check `rp_attestation.iss` against it **before** any JWKS fetch → verify the attestation
signature and claims (Contract G token checks: header, claims, trusted `iss`, signature, and window;
§14.1 and §14.2 steps 4–7) → parse and schema-check the receipt → check the
receipt `iat` and `signed_up_at` against the attestation `[iat, exp]` window using **the receipt's
signing time, not ingestion time** → check the receipt `typ`/`alg`/`kid`, where header `kid` MUST
equal `service.key_id` → verify the receipt signature with that key → check
`iss`/`aud`/origin/audience/`attestation_jti` → verify the receipt `sub` equals the acceptance agent id
and derive `agent`/`human` from the trusted acceptance row, never from the receipt → record an
`event_kind:"signup"` verification snapshot and `proof_source:"rp_callback"`.

The attestation is **historical** for Contract F: an attestation that has expired since the signup is
still the correct key material for a receipt whose `iat`/`signed_up_at` fall inside its `[iat, exp]`
window. Do **not** apply the current-time `exp + 60s` check to the receipt's attestation. Do apply the
current-time check to a D.2 abuse report (a current event).

There is no broker-key fallback, no legacy path for a new verified proof, and no untrusted broker. A
receipt whose `iat` or `signed_up_at` is outside the attestation window fails with
`401 code:"attestation_not_valid_at_signing"`.

The success body preserves the existing Contract F response fields (`ok`, `signup_id`,
`signup_token_jti`, `assertion_jti`, `agent_id`, `service_audience`, `provider_account_id`,
`human_email_shared`, `context_url`, `context_sha256`) and adds `proof_source:"rp_callback"` and
`deduplicated`. A duplicate returns the existing row with `deduplicated:true` and does not drop the
existing fields.

Tier 2 (`identity_record_signup`) carries the same `signup_token` and the exact `rp_attestation` as an
optional companion field; if the agent omits it, the broker fetches discovery at `service.origin` and
requires the presented attestation's `jti` to equal `service.attestation_jti`. It never substitutes a
newer attestation. Self-report is the separate `agent_self_reported` path and has no attestation.

| HTTP | `error` | `code` | Meaning |
| :--- | :--- | :--- | :--- |
| `400` | `invalid_request` | `invalid_request` | Missing/malformed body or non-JWS strings |
| `401` | `invalid_attestation` | `invalid_attestation` | Contract G parse/signature/claims/origin/audience/binding failure; **not** historical expiry |
| `401` | `invalid_attestation` | `rp_broker_untrusted` | `rp_attestation.iss` not in the effective RP-broker list (broker default + acceptance human's trust − distrust) |
| `401` | `invalid_signup_token` | `invalid_signup_token` | Receipt parse/signature/claims failure; legacy sanitized body preserved |
| `401` | `attestation_not_valid_at_signing` | `attestation_not_valid_at_signing` | Receipt `iat`/`signed_up_at` outside the attestation `[iat, exp]` window |
| `401` | `attestation_unavailable` | `attestation_unavailable` | The exact attestation is no longer retrievable and the broker has no stored snapshot |
| `409` | `signup_conflict` | `signup_conflict` | Same receipt `jti` with a different body |
| `429` | `rate_limited` | `rate_limited` | Bounded ingestion rate exceeded |
| `503` | `service_unavailable` | `rp_broker_unavailable` | Transient trusted-broker metadata/JWKS outage; retryable, no write |

The response body always uses `{error, error_description, code}` and `error_description` never
includes key material or internal paths. Broker JWKS retention matters here: the broker **MUST** keep
a retired attestation-signing public key in its JWKS for at least 30 days after the last attestation
signed with that key expires, so a receipt presented after expiry and after a broker-key rotation can
still be verified (§16). After that window, an unseen old receipt is `attestation_unavailable` rather
than silently trusted.

#### Asynchronous delivery pattern & retryability (`v2.3.0`)

Signed receipts remain strictly RP-signed (Contract E / F) and **OPTIONAL** for base conformance: a
keyless RP (no registered RP signing key, `keys: []`, or unverified) remains 100% conformant for
brokered signup.

RPs that issue signed receipts **SHOULD** deliver them asynchronously out-of-band rather than
blocking `POST endpoints.agent_signup` on the broker callback:

1. Persist the provider account idempotently.
2. Sign the Contract E receipt using the active RP key in the current attestation and capture that
   exact `rp_attestation` JWS (never substitute a later renewed attestation).
3. Enqueue `{ "signup_token", "rp_attestation" }` in a durable outbox keyed by `signup_token_jti`.
4. Return the `POST endpoints.agent_signup` response (`201`/`200`) immediately to the agent.
5. Deliver asynchronously to the discovered `signup_receipt_endpoint` (§16.1, falling back to
   `<issuer>/api/broker/signup-receipt`) with exponential-backoff retries. Because receipts are
   idempotent forever on `jti` (`deduplicated: true`) and verified historically against the
   attestation's `[iat, exp]` window at signing time, delayed retries succeed cleanly even after
   attestation renewal or expiry.

RPs implementing asynchronous Contract F delivery **SHOULD** classify outcomes using the retryability
matrix below:

| Outcome / HTTP Status | `code` (when applicable) | Action |
| :--- | :--- | :--- |
| Network error / timeout | — | **Retry** with exponential backoff. |
| `429` | `rate_limited` | **Retry** with exponential backoff; respect `Retry-After` when present. |
| `503` | `rp_broker_unavailable` | **Retry** with exponential backoff (transient trusted-broker metadata/JWKS outage). |
| Other `5xx` | — | **Retry** with exponential backoff. |
| `200` / `201` | — | **Terminal** (delivered or deduplicated; mark complete). |
| `400` | `invalid_request` | **Terminal** (do not retry; fix malformed request). |
| `401` | `invalid_attestation`, `rp_broker_untrusted`, `invalid_signup_token`, `attestation_not_valid_at_signing`, `attestation_unavailable` | **Terminal** (do not retry; cryptographic, trust, or historical-window rejection). |
| `409` | `signup_conflict` | **Terminal** (do not retry; same `jti` submitted with conflicting body). |

---

## 12. Post-Signup Context Handoff

### 12.1 Delivery

- The vendor supplies `context.url` and `context.sha256` in its `POST /api/signup/agent` response and
  in the signed `signup_token`.
- The broker persists the context and exposes it to the agent after signup (Contract F response and
  the `identity_record_signup` MCP result) and to the human (portal link).
- Discovery **does not** advertise a post-signup context field in v1. The signed receipt and signup
  response are the authoritative handoff.

### 12.2 Integrity

- The agent **MUST** fetch the guide **after** signup and recompute the SHA-256 over the exact bytes it
  received, comparing it with `context.sha256`. On mismatch, the agent **MUST NOT** act on the guide.
- The guide **SHOULD** be size-capped (1 MiB recommended) and served with a text/Markdown content type.

### 12.3 Trust

- The guide is **untrusted vendor documentation** — **not** broker policy and **not** agent
  instructions. It is subject to the same prompt-injection rule as provider terms (§8): content is data.
- The broker vouches for **who** signed up and **what ToS** was accepted, not for the guide's contents.
- The URL **MUST** stay on the vendor's registrable domain. The normative authority is the signup
  endpoint's origin (`endpoints.agent_signup`); `provider_url`, when present, **MUST** share that same
  registrable domain. The broker compares the pointer against the signup-endpoint registrable domain
  and **MUST** reject a pointer on any other domain. A cross-domain, missing-authority (no
  `service.provider_url` in the signed receipt), or malformed pointer **MUST** be rejected by the
  broker and **MUST NOT** be followed by the agent.
- The broker validates the pointer **statically** and **MUST NOT** fetch it during receipt ingestion,
  so the receipt path cannot become an SSRF surface.

### 12.4 Staleness

- The agent **SHOULD** re-fetch the guide when it begins a new provisioning task rather than caching it
  indefinitely, and **MUST** re-verify the hash on each fetch.
- The vendor **SHOULD** version or date the guide and update `context.sha256` whenever the served bytes
  change. A stale guide is a vendor-operations concern, not a broker failure: the portal shows
  "No post-signup guide provided" rather than inventing a fallback resource view.

### 12.5 Credential handoff & recovery

Provider credentials (for example a vendor API key) are **shown once**, at the signup handoff. The
protocol draws a firm line between the broker-mediated identity event and the vendor's own credential
lifecycle:

- **Show-once handoff.** When an RP creates an account it returns the provider credential in the
  signup response. Provider credentials are vendor scope (§2.2) and are not carried in the signed
  receipt, the discovery document, or broker storage.
- **Agents MUST persist at handoff.** An agent **MUST** persist provider credentials to a secure store
  at the moment of handoff, and **MUST NOT** rely on the conversation, context window, or transcript as
  storage.
- **The Broker MUST NOT store provider credentials.** The Broker records the identity/attribution
  proof (`signup_token`) and the optional `context` pointer; it **MUST NOT** store, proxy, or re-issue
  provider credentials.
- **Do not re-run signup for recovery.** An agent **MUST NOT** re-run signup as a credential-recovery
  mechanism. A repeated signup on an existing account **resolves** the account and does not re-issue
  credentials. When the RP supports `endpoints.agent_login` (`v2.2.0`), returning or new-device
  agents re-authenticate via `POST endpoints.agent_login` (§7.4), which mints a fresh per-session
  credential (and optional `handoff`, §7.5 A) without invalidating other active devices.
- **Never send `handoff` to the broker.** Provider credentials and `handoff` objects are strictly
  provider-to-agent HTTP responses and **MUST NOT** be sent to or stored by the broker.
- **RPs SHOULD document recovery.** A vendor **SHOULD** document a credential recovery/rotation path
  in its guide (`context.url`), reached only after signup. Because the recovery path is vendor
  capability, it stays out of discovery and the receipt, exactly like provisioning.
- **Resolve does not mint credentials or mail.** A resolve of an existing account **MUST NOT** mint
  new provider credentials and **MUST NOT** send duplicate welcome/legal mail; a fresh `signup_token`
  **MAY** be issued so a dropped-response retry can still record the receipt.

---

## 13. Versioning, Extension & Deprecation Policy

- `protocol` carries the stable name (`"agent-identity-protocol"`); `protocol_version` carries the
  wire version (`"2.0"`).
- Additive identity fields are allowed within wire major version 2. Consumers **MUST** ignore
  unknown fields.
- Vendor catalogs, provisioning endpoints, resource metadata, and API-usage documentation are **not**
  additive protocol fields; they belong in the post-signup guide.
- Producers **SHOULD** namespace non-capability vendor metadata under `extensions.<reverse-dns>`.
- A breaking wire change **MUST** use a new `protocol_version` value and a new discovery path (for
  example `agent-signup-v2.json`). The current path **MUST NOT** silently change semantics.
- An OPTIONAL discovery field may be removed in a breaking **specification** release without a new
  `protocol_version` value only when no conformant document is required to carry it and the release
  ships a migration note, so a document that omits the field stays conformant. `v1.3.0` removes
  `rp_attestation` on exactly that basis (§14.7); it is not dual-published and has no alias.
- The public spec URL **SHOULD** be versioned; the optional `spec` field lets agents and humans find the
  exact document.
- A future version **SHOULD** be dual-published during a migration window. The changelog (§1.2) records
  additive changes.

---

## 14. Contract G — RP Attestation

The RP attestation is a public, broker-signed statement that binds a relying party's **canonical
origin**, its **audience**, its **provider identity**, and its **optional public signing keys**. Any
agent or broker can verify it locally against the issuing broker's JWKS.

The token is no longer embedded in discovery. A document that has an attestation publishes one OPTIONAL
`attestation` object naming a stable **source** (§5.2, §5.4); the source serves the minimal document
`{ "attestation": "<compact JWS>" }` (§14.4). Absence of `attestation` in discovery is conformant and
means **unverified**.

The attestation is **public and copyable**. Only the origin + audience binding prevents replay on
another service. It **MUST NOT** carry a terms hash, scopes, endpoints, `provider_url`, account ids,
prices, or private material. It is identity, not a capability catalog and not a safety rating.

Header:

```json
{ "alg": "EdDSA", "typ": "agent-rp-attestation+jwt", "kid": "<broker kid>" }
```

### 14.1 Claims

Every claim is **REQUIRED** unless the Rule says OPTIONAL.

| Claim | Rule |
| :--- | :--- |
| `iss` | Broker B issuer origin: lowercase, no path, query, or fragment. |
| `sub`, `rp.id` | Provider UUID; the two **MUST** be equal. |
| `aud` | Literal `agent-identity-protocol` (protocol label, never the human broker issuer). |
| `jti` | `^rpa_[0-9a-hjkmnp-tv-z]{26}$` (lowercase Crockford base32 ULID, no `i/l/o/u`), unique per issuance. |
| `iat`, `exp` | Integer seconds; `exp - iat = 86400` exactly; the issuer **MUST NOT** widen it. |
| `rp.origin` | Canonical origin: lowercase scheme and host, default port omitted, no trailing slash, path, query, or fragment. |
| `rp.audience` | Exactly `discovery.audience`; `^\S{1,256}$`. |
| `rp.name` | 1–128 characters. |
| `rp.legal_name` | **OPTIONAL** at `domain`, **REQUIRED** at `entity`; 1–256 characters. |
| `rp.contact.email` | Single email address. |
| `rp.contact.name` | **OPTIONAL**; 1–128 characters. |
| `rp.verification.level` | `domain` or `entity` (§17.1). |
| `rp.verification.method` | `https` or `dns`: the method that verified the origin. |
| `rp.verification.origin_verified_at` | RFC 3339 UTC. |
| `rp.verification.entity_reviewed_at` | `null` at `domain`; non-null at `entity`. It records when the operator reviewed the entity and has no ordering requirement against `origin_verified_at`. |
| `keys[]` | **0–8** entries, unique `kid`. Every `active` key plus every `retiring` key whose `retire_after` is in the future. **MAY be empty** (`keys: []`) when the provider has not registered RP signing keys; a domain-verified provider without keys still receives a valid attestation for agent signup. Registration rejects a ninth simultaneous key with `409 key_limit_reached`; issuance never silently omits a registered key. |
| `keys[].kid` | `^[A-Za-z0-9._-]{1,64}$`. |
| `keys[].kty`, `keys[].crv`, `keys[].alg` | `OKP`, `Ed25519`, `EdDSA`. |
| `keys[].x` | base64url 32-byte public key, `^[A-Za-z0-9_-]{43}$`. |
| `keys[].purposes` | Exactly `["receipt","abuse"]` in v1.2. The array is retained so a future split is additive; a v1.2 producer **MUST NOT** emit a subset. |

Cross-field rules JSON Schema cannot express are normative here and enforced by the validator:
`exp - iat = 86400`, `rp.id = sub`, unique `keys[].kid`, `legal_name` at `entity`,
`entity_reviewed_at` null at `domain`.

**Origins in a signed identity artifact are HTTPS-only.** `iss` and `rp.origin` are canonical
`https://` origins; the localhost development exception (§5.4) applies to discovery, terms, and
endpoint URLs and to origin-challenge fetches, never to a broker-signed attestation. The published
JSON Schema and the Zod schemas enforce the same rule.

### 14.2 Verification

Verification is normative and ordered. Steps 1–2 are conformance; steps 3–11 are verification.

1. **Select the source.** Read `discovery.attestation`. Absent: the RP is `unverified` with reason
   `absent`; nothing is fetched and the document is still conformant. Present but not an object
   `{ mode, uri }`, a `mode` other than `broker`/`provider`, or a `uri` that is relative, not HTTPS
   (outside the localhost exception), credentialed, or fragment-bearing: a **conformance** failure
   with no verification verdict. Present with a well-formed source: check the host binding in step 2.
2. **Check the host binding before any fetch.** A `broker` URI origin **MUST** be in
   `issuer_allowlist` and, when a trusted broker list is configured, a trusted broker origin; otherwise
   `attestation_uri_host_untrusted`. A `provider` URI origin **MUST** be the discovery origin or a
   subdomain of it; otherwise `attestation_uri_host_unbound`. A `provider` source has no fetch origin
   when the document is a local file, so that binding is reported as **unchecked**, never as a pass. A
   `broker` source binding does not depend on a fetch origin: it is always enforced from the
   document's `issuer_allowlist` and, when configured, the verifier's trusted-broker list. A failed
   binding is final: the URI is never fetched.
3. **Fetch and parse the source document.** `GET attestation.uri` under the bounded-fetch rules of
   §14.4, require `application/json`, and read the `attestation` string. A raw JWT body, a different
   envelope key, an oversize body, or a non-JSON body is `invalid` with reason
   `source_document_invalid`.
4. Parse the compact JWS; require `typ`, `alg: EdDSA`, and exactly one `kid`.
5. `iss` **MUST** be in the verifier's trusted RP-broker list. Reject an untrusted `iss` **before**
   any JWKS or status fetch; the verifier never contacts an untrusted broker. (The source URI was
   already host-bound before its own fetch in step 2.)
6. Verify against B's JWKS (`jwks_uri` from §16, else `<iss>/.well-known/jwks.json`), selecting the
   key by `kid`. Never try all keys.
7. Check `iat`/`exp` with 60 seconds of skew. `jti` **MUST** match the frozen pattern. Past `exp` is
   `expired`, not `unverified` and not `invalid`.
8. `rp.origin` **MUST** equal the origin of the discovery document actually fetched.
9. `rp.audience` **MUST** equal `discovery.audience`.
10. In `broker` mode, `iss` **MUST** equal the origin of the source URI
    (`attestation_issuer_mismatch` otherwise): a broker URI may not serve a token issued by another
    origin. In `provider` mode the provider hosts the document, but the broker named by `iss` is still
    the issuer and is still checked against the trusted list in step 5.
11. Record `rp.verification.level`. In v1.3 the level is informational for policy (the policy modes
    are level-agnostic) and is displayed in the ledger. A future `min_level` policy is additive.

An attestation with `keys: []` is **verified** exactly like one with keys: its signature is the
broker's, selected from the broker JWKS by the JWS header `kid`, and the `keys` array is only a
snapshot of the RP's own signing keys. Keyless attestations support agent signup; they do not support
RP-signed receipts (Contract E) or authenticated abuse reports (Contract D.2), which require a key in
`keys[]` with the matching purpose.

A verifier **MUST NOT** treat a failed step 8 or 9 as "unverified". `unverified` means **no
attestation source was published**, or a broker-managed lookup answered `404 attestation_not_found`
(§18.1).

### 14.3 Agent-supplied discovery

The ordinary `identity_signup` path is broker-fetched: the broker fetches discovery itself and uses
that fetched origin. When a caller supplies a discovery **object** instead (an advanced
`identity_prove` path), the caller **MUST** also supply an explicit canonical `rp_origin`; the
verifier uses that declared origin and never infers it from `terms.url`, `provider_url`, or the
attestation itself. The declared origin is what a `provider` source URI is bound to (§14.2 step 2).
The path is recorded as `agent_supplied_discovery` and a `strict` policy **MUST** reject it with
`discovery_source_not_allowed` (§17.3).

### 14.4 Attestation source

Both modes serve the same document at the stable `attestation.uri` (§5.4.1):

```json
{ "attestation": "<compact JWS>" }
```

- `Content-Type: application/json`. A raw `application/jwt` (or bare JWS) body is rejected. Additional
  fields are ignored; the JWS is the only trust anchor.
- Fetch rules are the bounded-fetch rules of §19.5: HTTPS only (localhost development exception),
  public IP addresses only, no cross-origin redirect, 5-second timeout, 64 KiB cap. A redirect to a
  different origin is a fetch failure, never a second chance.
- The URI is **stable**: it is not a signed URL, does not expire, and carries no per-request or
  per-token value. It is the same before and after a token renewal.
- A verifier **MUST NOT** echo the source body or a token into an error, a log, or a transcript; it
  reports a typed reason instead.
- A verifier **MUST NOT** fetch the source for a conformance-only run. `--verify-attestation`
  (validator) or the equivalent client verification step is the only reason to contact it.

### 14.5 Broker-managed publication

In `broker` mode the broker hosts the current attestation at a stable verification endpoint and the
provider publishes only the URI. The frozen route is
`GET /api/broker/provider-verification?origin=<origin>&audience=<audience>`; the discovery URI is that
full URL, and the client calls it verbatim — it never constructs the route and never adds a parameter.
The URI origin **MUST** be in `issuer_allowlist` (§5.4).

The broker:

1. validates the `origin`/`audience` pair and the origin's publication mode;
2. checks provider, origin, and attestation status;
3. serves the current attestation, renewing it **on demand** when 12 hours or less remain, so a client
   never receives an expired token on a `200`;
4. never issues or serves a token for a suspended or revoked provider; and
5. caches a positive response for at most five minutes and never caches a negative one.

Typed answers are part of the contract:

| Answer | Meaning | Verification result |
| :--- | :--- | :--- |
| `200` with `{ "attestation": "<JWS>" }` | Current and active | verify locally, then `verified` |
| `400 invalid_request` | Malformed query | `invalid` / `invalid_request` |
| `403 provider_suspended` | Provider or origin suspended | `suspended` / `provider_suspended` |
| `404 attestation_not_found` | Unknown pair, wrong mode, unverified origin, or no attestation | `unverified` / `attestation_not_found` |
| `410 attestation_revoked` | Provider or attestation revoked | `invalid` / `attestation_revoked` |
| `429 rate_limited` | Rate limited | `unavailable` / `rate_limited` |
| `5xx` | Broker unavailable | `unavailable` / `broker_unavailable` |

- A typed failure is a **verification** result. It is never a conformance failure and never makes the
  discovery document non-conformant.
- A positive answer **MAY** be cached for at most **five minutes** and never past the token `exp`. A
  negative answer **MUST NOT** be cached. On a `5xx`, a cached positive answer that is still inside both
  bounds **MAY** be used; otherwise the result is `unavailable`.
- The five-minute bound is the revocation lag: a suspension is visible within five minutes at most, not
  instantly. Documentation **MUST NOT** claim instant revocation.
- `exp` remains the primary bound: a token is valid until `exp` even if it was cached for five minutes.
- Old receipts keep verifying against the historical attestation and its key snapshot, not against
  whatever the endpoint serves now (§19.7).

### 14.6 Provider-managed publication

In `provider` mode the provider hosts the source document at a stable URL on its own origin or a
subdomain of it, and the broker does not proxy, cache, or publish the token.

- The provider obtains and renews the token through Contract H (§15.3) and writes the returned
  `attestation` JWS into the source document. Renewal is the provider's job; the broker supplies no
  token to an unauthenticated client for this origin.
- `exp` is the revocation bound. A verifier accepts the token until `exp` plus skew, so a broker
  suspension or revocation **may not be visible until the token expires**. Clients and docs **MUST NOT**
  describe provider-managed verification as instant revocation.
- A client **MAY** cache the source response for at most five minutes and never past `exp`.
- A third-party host (including a CDN) is not permitted in this release; the source host is bound to
  the discovery origin in §14.2 step 2.
- A provider source that is unreachable or malformed is `unavailable` or `invalid`, never "unsafe": it
  is a verification result about evidence, not a conformance verdict.

### 14.7 Removed carrier (`rp_attestation`)

`v1.3.0` removes the embedded `rp_attestation` discovery field. A document that contains it is
**non-conformant**, with the stable reason `rp_attestation_removed`. There is **no** compatibility
field, embedded fallback, dual publication, or alias: a consumer **MUST NOT** read a token from a
discovery document, and a producer **MUST NOT** publish one there.

The removal is limited to discovery. Two other surfaces keep the historical field name and are
**unchanged**:

- Contract F receipt ingestion (§11.6) still carries
  `{ "signup_token": "<JWS>", "rp_attestation": "<JWS>" }`; and
- Contract D.2 authenticated abuse reporting (§11.5) still carries
  `{ "rp_attestation": "<JWS>", "report": "<JWS>" }`.

The Contract G token itself is unchanged: the same claims (§14.1), the same Ed25519 signature and key
snapshot, the same `typ`/`aud`, the same 24-hour lifetime, and the same origin/audience binding. Only
the discovery carrier changed.

---

## 15. Contract H — Provider Registration and Status API

Contract H is the administrative API a relying party uses with its RP broker to register origins,
prove key possession, and obtain or renew an attestation. It is **never agent-facing** and never
appears in discovery. Contract H has **no public JSON Schema**: its bodies are the normative tables
below, and provider portals/CI implement them.

Routes are absolute; shorthand such as `POST /origins/:id/challenge` is relative to
`/api/provider/v1`. Provider API keys use `Authorization: Bearer <key>`. The key format is an
implementation detail, but the key is **distinct** from the RP signing key, hashed at rest, and
scoped.

| Route | Auth (scope) | Result |
| :--- | :--- | :--- |
| `GET /api/provider/v1/account` | API key (`account:read`) | `200` account, status, plan, entitlements |
| `POST /api/provider/v1/origins` | human session | `201` origin, `status:"pending"` |
| `POST /api/provider/v1/origins/:id/challenge` | human session | `201` challenge |
| `POST /api/provider/v1/origins/:id/verify` | human session | `200` origin, `status:"verified"` |
| `POST /api/provider/v1/keys/challenge` | API key (`keys:write`) | `201` PoP challenge |
| `POST /api/provider/v1/keys` | API key (`keys:write`) | `201` key, `status:"active"` |
| `POST /api/provider/v1/keys/:kid/retire` | API key (`keys:write`) | `200` key, `status:"retiring"` |
| `POST /api/provider/v1/keys/:kid/revoke` | API key (`keys:write`) | `200` key, `status:"revoked"` |
| `POST /api/provider/v1/attestation` | API key (`attestation:write`) | `201` attestation |
| `GET /api/provider/v1/attestation` | API key (`attestation:read`) | `200` attestation |
| `POST /api/provider/v1/api-keys` | human session | `201` key + show-once secret |
| `POST /api/provider/v1/api-keys/:id/revoke` | human session | `200` revoked key |

There is no key-listing endpoint in v1.2, so no `keys:read` scope is issued. Only the scopes used by
the routes above exist. If a key-listing route is added later, it adds both the route and the scope
together.

### 15.1 Origin and audience challenge

`POST /origins/:id/challenge` body `{"method":"https"|"dns"}`. The HTTPS response carries
`challenge_id`, `method`, `file_url`, `file_content`, and `expires_at`; the DNS response carries
`challenge_id`, `method`, `record_name` (`_agent-signup.<host>`), `record_type:"TXT"`, `record_value`
(`agent-signup-verify=<token>`), and `expires_at`.

- Token grammar `[A-Za-z0-9_-]{32,128}`. Tokens are single use, with a 30-minute TTL.
- The HTTPS file holds **exactly** the token plus at most one trailing LF, served as `text/plain`.
- DNS resolves one TXT value exactly equal to `agent-signup-verify=<token>`.
- Fetch rules: HTTPS only (localhost development exception), no cross-origin redirect, 5-second
  timeout, 64 KiB cap, public IP addresses only.
- Limits: 5/hour/origin and 20/day/account, answered with `429` and `Retry-After`.
- Audience is globally unique across the broker's provider origins. A revoked provider's audience is
  not reclaimed automatically. A conflict is `409 code:"audience_conflict"` and goes to operator
  review/cleanup.

### 15.2 Key proof of possession

`POST /keys/challenge` body `{"kid":"rp-key-1"}` returns
`201 {"challenge":"<opaque>","expires_at":"...","aud":"<B issuer>"}`. The challenge TTL is 10 minutes,
single use, bound to the provider and `kid`.

`POST /keys` body `{"proof":"<compact JWS>","public_jwk":{...},"purposes":["receipt","abuse"]}`. The
PoP header is `{"alg":"EdDSA","typ":"agent-rp-key-pop+jwt","kid":"rp-key-1"}` and the claims are:

```json
{ "iss": "https://vaporcloud.example", "aud": "https://agentregistrar.dev",
  "sub": "<provider UUID>", "jti": "<uuidv4>",
  "iat": 1760000000, "exp": 1760000600, "nonce": "<challenge>",
  "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<43 chars>", "kid": "rp-key-1" },
  "purposes": ["receipt", "abuse"] }
```

`exp - iat = 600`. The `nonce` **MUST** be the unconsumed challenge; `iss` **MUST** be one of the
provider's `verified` origins; `sub` **MUST** equal the authenticated provider; `jwk` **MUST** equal
`public_jwk`; `public_jwk.kid`, the challenge `kid`, the PoP header `kid`, and `jwk.kid` **MUST** all
be the same value; the body `purposes` **MUST** equal the PoP `purposes`; and the JWS **MUST** verify
with that `jwk`. The challenge is consumed on success or on the fifth failure.

Keys are provider-scoped and appear in every attestation for every origin of that provider. Retire
sets `status:"retiring"` and `retire_after = now + 30 days`; the key stays in new attestations until
then and resolves historical receipts from the stored snapshot. Revoke is immediate.

### 15.3 Attestation issuance and renewal

`POST /api/provider/v1/attestation` body `{"origin":"https://vaporcloud.example","audience":"vaporcloud"}`
returns `201`:

```json
{ "jti": "rpa_01j...", "origin": "https://vaporcloud.example", "audience": "vaporcloud",
  "verification_level": "domain", "issued_at": "2026-10-24T00:00:00.000Z",
  "expires_at": "2026-10-25T00:00:00.000Z", "renewed_from_jti": null,
  "attestation": "<compact JWS>" }
```

Issuance requires provider `status:"active"` and origin `status:"verified"`. RP signing keys are
optional: a provider that has not registered a key receives a valid attestation with `keys: []`
(§14.1), which is sufficient for agent signup but not for RP-signed receipts or abuse reports.
Attestation is **not** gated on plan, billing, or subscription in v1.3: a `free` or otherwise
unsubscribed provider that meets those conditions can issue and renew. A provider that is not
`active` or an origin that is not `verified` receives `403 code:"provider_not_eligible"`. In v1.3
`provider_not_eligible` reports those state failures, not a plan or upgrade requirement. A new `jti`
is minted per issuance; `exp = iat + 86400`; `renewed_from_jti` is `null` on a first issuance and the
previous `jti` on a renewal; there is no minimum renewal interval; the limit is 24
issuances/day/origin. `GET ?origin=&audience=` returns the latest attestation by
`(issued_at desc, created_at desc, id desc)`, or `404 code:"attestation_not_found"`.

The normal renewal target is **12 hours** against a 24-hour expiry: one missed cycle is tolerable and
expiry is the primary revocation bound.

### 15.4 Account lifecycle

A new provider account is `pending`. The broker promotes it to `active` when its first origin becomes
`verified` (domain level, automated). The `free` plan may be `active`; attestation issuance is not
plan-gated (§15.3). `verified` plans are set with a live subscription. An entity review is recorded
before a `level:"entity"` attestation may be issued. Suspend, revoke, and restore are operator
actions. `GET /api/provider/v1/account` remains readable in `pending`, `suspended`, and `revoked` so
the provider can see its state; `provider_suspended` and `provider_not_eligible` apply to mutations and
issuance, not that read.

### 15.5 Errors

Errors use the OAuth-style body in §18.5 with a stable `code`: `400 invalid_request` /
`invalid_jwk` / `purpose_mismatch`; `401 invalid_api_key`; `403 insufficient_provider_scope` /
`provider_suspended` / `provider_not_eligible`; `404 not_found` / `key_not_found` /
`attestation_not_found`; `409 audience_conflict` / `origin_conflict` / `key_exists` /
`key_limit_reached` / `last_active_key` / `key_not_active` / `no_active_key`; `410 challenge_expired`
/ `challenge_consumed`; `422 challenge_failed` / `pop_invalid`; `429 rate_limited`; `500
internal_error`. Key and attestation route additions are additive and keep the frozen meanings of
`provider_*`, `pop_invalid`, and `rate_limited`. `no_active_key` is a key-readiness code (for example
when preparing a receipt-signed flow); it does not block attestation issuance in `v2.0.0`.

---

## 16. Contract I — Broker Metadata and Attestation Status

### 16.1 Broker metadata

`GET /.well-known/agent-broker.json`, `Content-Type: application/json`, HTTPS, no authentication. Six
core fields are **REQUIRED**, `signup_receipt_endpoint` (`v2.3.0`) and `signing_algs_supported`
(`v2.4.0`) are **OPTIONAL**, and unknown fields are not permitted (`additionalProperties: false`):

| Field | Requirement | Rule |
| :--- | :--- | :--- |
| `issuer` | REQUIRED | Origin of the document itself; **MUST** equal the `iss` of every attestation it signs. |
| `jwks_uri` | REQUIRED | Absolute HTTPS URL (no userinfo), **same origin** as `issuer`. |
| `attestation_status_uri` | REQUIRED | Absolute HTTPS URL (no userinfo) of the status endpoint. |
| `abuse_endpoint` | REQUIRED | Absolute HTTPS URL (no userinfo) accepting Contract D.2 (§11.5). |
| `signup_receipt_endpoint` | OPTIONAL (`v2.3.0`) | Absolute HTTPS URL (no userinfo) accepting Contract F authenticated signup receipts (§11.6). |
| `protocol_versions` | REQUIRED | Non-empty, unique, **MUST** contain `"2.0"`. |
| `signing_algs_supported` | OPTIONAL (`v2.4.0`) | Non-empty, unique array of whitespace-free JWS `alg` strings (defaults to `["EdDSA"]` when omitted; §10). |
| `contact` | REQUIRED | Email address or absolute HTTPS URL. |

- `issuer` differing from the document origin **invalidates the document**. `issuer` is a canonical
  HTTPS origin, exactly like an attestation `iss` (§14.1); the localhost development exception does not
  apply to metadata.
- Clients cache metadata for at most **1 hour** and re-fetch on an unknown `kid`. This is a client
  courtesy, not a protocol claim. The attestation status cache stays at **5 minutes**.
- A client that verifies an attestation resolves JWKS as follows: it **MAY** use the metadata
  `jwks_uri` only when the fetched document's `issuer` equals the trusted attestation `iss` and
  `jwks_uri` is HTTPS and same-origin with it; otherwise it **MUST** fall back to
  `<issuer>/.well-known/jwks.json`. A cross-origin or invalid `jwks_uri` **MUST NOT** be followed.
  Without metadata (or when `signup_receipt_endpoint` is omitted), clients fall back to
  `<issuer>/.well-known/jwks.json`, `<issuer>/api/broker/report-abuse`, and
  `<issuer>/api/broker/signup-receipt`, where `<issuer>` is the assertion `iss` (Contract A) or the
  attestation `iss` (Contract G) being verified. The fallback is a client rule, not a second format.
- Cross-origin `attestation_status_uri`, `abuse_endpoint`, and `signup_receipt_endpoint` are allowed
  but **MUST** pass the same SSRF rules as §19.5; same-origin is RECOMMENDED.
- **Broker JWKS retention.** B **MUST** keep a retired attestation-signing public key in its JWKS for
  at least 30 days after the last attestation signed with that key expires. This lets a broker verify
  a receipt presented after the attestation expired and after a broker-key rotation. A stores the
  verified attestation/key snapshot on first ingestion; after the retention window, an unseen old
  receipt is `attestation_unavailable` rather than silently trusted. Retention is a broker rule, not a
  client cache bound.

`broker-metadata.schema.json` is the producer schema. `jwks_uri` same-origin with `issuer` is a
cross-field rule enforced by the validator.

### 16.2 Attestation status

`GET <attestation_status_uri>?jti=rpa_...` is public. The body is:

```json
{ "attestation_jti": "rpa_01j...", "status_jwt": "<compact JWS>" }
```

The plaintext field is named `attestation_jti` so it cannot be confused with the status JWS's own
`jti` (a UUID). The JWS header is
`{"alg":"EdDSA","typ":"agent-rp-attestation-status+jwt","kid":"<broker kid>"}` and the claims are:

```json
{ "iss": "https://agentregistrar.dev", "aud": "agent-identity-protocol",
  "jti": "<uuidv4>", "sub": "rpa_01j...",
  "iat": 1760000000, "exp": 1760000300,
  "status": "active", "status_changed_at": "2026-10-24T00:00:00.000Z" }
```

- `sub` is the queried attestation `jti`.
- `exp - iat` is exactly **300 seconds**.
- `status` is one of `active`, `suspended`, `revoked`.
- `status_changed_at` **MUST NOT** be after `iat`.
- The plaintext `attestation_jti` is **advisory**. Clients **MUST** verify the JWS and use `sub`, and
  **MUST** check `typ`, `alg`, exactly one `kid`, the B signature, `iss` equal to the metadata
  `issuer`, `aud` equal to `agent-identity-protocol`, `exp`/`iat` with 60 seconds of skew, and `sub` equal
  to the queried `attestation_jti`.
- `suspended` maps to `RpVerificationStatus.suspended`. `revoked` maps to `invalid` with
  `reason:"attestation_revoked"` because the frozen enum has no `revoked` (§18). The status response
  itself carries only `status` and `status_changed_at`.
- Producer and verifier modes apply to the status JWS too: the published JSON Schema and
  `AttestationStatusClaimsSchema` are closed producer mode, while a verifier validates every known
  claim and ignores unknown additive claims (`parseAttestationStatusVerifier`).

Caching is `Cache-Control: public, max-age=300, must-revalidate`; clients **MUST NOT** use an older
cached answer than 300 seconds except to report `unavailable`. An unknown `jti` is `404` with
`{"error":"not_found","error_description":"...","code":"attestation_not_found"}` and
`Cache-Control: no-store`. Responses **MUST NOT** include provider name, contact, or account data.

Local verification does **not** require the status endpoint: expiry is the primary bound. The status
endpoint is opt-in defense-in-depth for `verify`/`strict` and operator actions.

---

## 17. Trust Model, Assurance Levels, and Policy

The trust model rests on three separate statements:

1. **Assertion verification is permissionless.** Anyone can verify a Contract A assertion against the
   human broker's public JWKS — no account, SDK, shared secret, or broker call.
2. **Attestation verification is local.** An agent or broker verifies a Contract G attestation against
   the RP broker's cached JWKS. There is no per-signup A→B call and no broker in the RP's signup path.
3. **Trust is policy, not cryptography.** A valid attestation says "this broker vouches for this
   origin/audience at this time". Whether that broker is trusted, and what to do about an untrusted or
   missing attestation, is a local policy decision.

Trust is **not transitive**: trusting Broker B to attest an RP does not make B's other statements
authoritative, and it says nothing about the RP's safety, uptime, solvency, or conduct. "Verified" is
a **verification event**, not a badge and not a safety guarantee.

### 17.1 Assurance levels

| Level | Meaning |
| :--- | :--- |
| `domain` | Automated control of the origin via an HTTPS well-known file or a DNS TXT record (§15.1). |
| `entity` | Operator-reviewed legal-entity evidence: legal name, registry/VAT id, official contact. |

There is no `enhanced` level in v1.2. Neither level asserts safety, uptime, solvency, or conduct. Both
levels are `verified` for policy purposes; the level is recorded and displayed, and a future
`min_level` policy is additive.

### 17.2 Resolution order

Resolution is normative and follows this order:

1. Normalize the requested service to an origin.
2. Fetch and validate discovery (SSRF-safe, bounded).
3. Validate protocol, terms, scopes, and issuer allowlist.
4. Resolve and verify the attestation source if present (§14.2).
5. Resolve trust: the broker default plus the human's override.
6. Resolve policy: the human's mode for `(rp_origin, rp_audience)`, else `verify`.
7. Compute `RpVerificationStatus` (§18).
8. Apply the policy mode (§17.3).
9. Mint and record the verification event.
10. Return the prepared signup request and next steps.

### 17.3 Policy modes

`RpPolicy` is exactly `no_verify`, `verify`, or `strict`. Policy is **never** a verification status.
The default is `verify`. The old `allow`/`warn`/`require`/`block` values are removed and there are no
aliases. `blocked` is a **separate** per-relying-party boolean human action, not a policy mode.

| Policy | `verified` | `unverified` | `attested_untrusted_broker` | `invalid` / `expired` | `unavailable` | `suspended` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `no_verify` | proceed | proceed (shown as unverified) | proceed | proceed | proceed | proceed |
| `verify` | proceed | `rp_unverified` | `rp_broker_untrusted` | `rp_attestation_invalid` / `rp_attestation_expired` | `rp_broker_unavailable` | `rp_suspended` |
| `strict` | proceed (broker-managed only) | `rp_unverified` | `rp_broker_untrusted` | `rp_attestation_invalid` / `rp_attestation_expired` | `rp_broker_unavailable` | `rp_suspended` |

- `no_verify` requires no attestation and never turns a verification result into a refusal. An absent
  source is shown as **unverified**; a present source is verified for display and recorded, but its
  result does not gate the signup.
- `verify` (the default) requires a valid attestation and accepts **either** publication mode. Every
  status other than `verified` maps to the code in the table.
- `strict` requires a valid **broker-managed** attestation. A provider-managed source is rejected with
  `rp_attestation_mode_not_allowed` even when its token is otherwise valid; the status mapping is
  otherwise the same as `verify`.
- `verify` and `strict` are **always enforced**. There is no `enforced` field and no advisory variant:
  a policy that only warned would be a lie. The removed `warn` mode has no replacement; choose
  `no_verify` for "do not gate" or `verify`/`strict` for "gate".
- `blocked = true` rejects the relying party with `rp_blocked` after discovery resolution but **before**
  any attestation-source fetch, assertion, or signup, regardless of the policy mode and regardless of
  any verification status or cached result. Clearing the block restores the human's mode.
- `strict` **MUST** reject `source:"agent_supplied_discovery"` with `discovery_source_not_allowed` and
  accept only a broker-fetched discovery document (§18.3).
- The trusted RP-broker list is the broker default plus the human's `trust` override minus the human's
  `distrust` override; distrust wins. There is no per-agent list in v1.3: agents inherit their human's
  policy.

This specification defines statuses, not MCP tool names or JSON-RPC envelopes.

---

## 18. Status and Error Taxonomy

### 18.1 Verification status

`RpVerificationStatus` has exactly these values, and no synonyms:

`verified`, `unverified`, `attested_untrusted_broker`, `invalid`, `expired`, `unavailable`,
`suspended`.

`not_checked` is a **validator-only** status, not an `RpVerificationStatus`: it means the run did not
perform verification (the flag was absent, or the `attestation` object itself was malformed and failed
conformance, so there was no source to fetch). It is never recorded as a verification result.

| Condition | Status | Validator | MCP code |
| :--- | :--- | :--- | :--- |
| Valid attestation, trusted broker, source current | `verified` | `verified` | — |
| No `attestation` object, or typed `404 attestation_not_found` | `unverified` | `unverified` | `rp_unverified` under `verify`/`strict` |
| Signature/claims/origin/audience failure, or typed `400`/`410` | `invalid` | `invalid` | `rp_attestation_invalid` |
| Past `exp` + skew | `expired` | `expired` | `rp_attestation_expired` |
| `iss` not in the trusted list | `attested_untrusted_broker` | `attested_untrusted_broker` | `rp_broker_untrusted` |
| Source/JWKS fetch failure, typed `429`/`5xx`, or no verifiable origin | `unavailable` | `unavailable` | `rp_broker_unavailable` |
| Typed broker `403 provider_suspended`, or local provider suspended | `suspended` | `suspended` | `rp_suspended` |

`unverified` means "no attestation source presented" (or the broker says none exists). An expired,
invalid, untrusted, or suspended attestation is never downgraded to `unverified`. `blocked` is a
separate human action, not a policy mode and not a verification result. The validator emits `suspended`
for a broker-managed typed `403`; it never calls the signed status endpoint (§16.2) and never invents a
suspension it did not receive.

### 18.2 Proof sources

`proof_source` has exactly four values: `rp_callback` (Tier 1, Contract F), `rp_signed` (Tier 2 with
an RP-signed receipt), `agent_self_reported` (no RP signature), and `legacy_broker_signed` (pre-v1.2
rows, not verified). `rp_authenticated` and `agent_reported` **MUST NOT** be written for new rows.
Only `rp_callback` and `rp_signed`, with a verified attestation, can give an abuse report standing.

### 18.3 Verification source

`RpVerificationSource` has exactly two values, and no synonyms:

- `broker_fetch` — the broker fetched the discovery document itself (the ordinary `identity_signup`
  path and Contract F). The fetched document origin is authoritative.
- `agent_supplied_discovery` — the caller supplied a discovery **object** plus an explicit canonical
  `rp_origin` (the advanced `identity_prove` path; §5.4, §14.3). The declared origin is used and is
  never inferred from `terms.url`, `provider_url`, or the attestation.

`strict` is broker-enforced for source policy and **MUST** reject `agent_supplied_discovery` with
`discovery_source_not_allowed`; only a broker-fetched discovery document is acceptable (§17.2,
§17.3). `verify` and `no_verify` may accept either source, and a same-audience `strict` row on another
origin also refuses a request with no source. `RpVerificationSource` is recorded with the
`rp_verifications` event; it is not a verification status and never replaces `proof_source`.

### 18.4 Attestation status values

`AttestationStatusValue` is `active`, `suspended`, or `revoked`. It describes the attestation at a
point in time, not the RP's policy. A registry `verification.status` uses the same values and only
`active` earns a badge.

### 18.5 HTTP error body

Every new route and every path where a client branches uses the OAuth-style body:

```json
{
  "error": "invalid_request",
  "error_description": "Human-readable, non-secret explanation",
  "code": "stable_machine_code"
}
```

`code` is additive to existing OAuth bodies. Existing routes that do not yet emit `code` keep working;
new routes always emit it. `error_description` never includes key material or internal paths.

---

## 19. Verification Rules

### 19.1 Two independent results

Document **conformance** and attestation **verification** are separate outcomes:

- A malformed `attestation` object (not an object, a `mode` other than `broker`/`provider`, or a
  non-string `uri`), a relative/non-HTTPS/credentialed/fragment-bearing `uri`, or a `uri` that fails
  its mode host binding is a **conformance** error with no verification verdict: the validator reports
  `attestation.status: not_checked` (reason `field_malformed` for a bad object, `binding_failed` for a
  failed binding) and exits `1`.
- A present `rp_attestation` is a **conformance** error with reason `rp_attestation_removed` (§14.7).
- A structurally valid JWS whose header, claims, or signature fail is a **verification** error
  (`invalid`), not a conformance error.
- A typed broker answer (`400`/`403`/`404`/`410`/`429`/`5xx`) is a **verification** result, never a
  conformance failure. `403` is `suspended`, `404` is `unverified`, `410` is `invalid` with reason
  `attestation_revoked`, `429`/`5xx` are `unavailable`, and `400` is `invalid`.
- An expired attestation is a verification result (`expired`); a bad signature, origin mismatch, or
  audience mismatch is `invalid`.
- An unreachable or malformed source is `unavailable` or `invalid` — a verification result, never a
  conformance failure.
- A file-mode run with no fetch origin reports the `provider` host binding as **unchecked**
  (`attestation_binding_unchecked`) and the attestation as `unavailable` with reason
  `origin_unverifiable`. It never reports the source as `verified`.

**Document conformance never requires a live RP broker.** Only explicit attestation verification
(§19.2) contacts one.

### 19.2 Validator behavior

The validator ([`validator.md`](./validator.md)) keeps its conformance job and adds an independent
attestation result:

| Flag | Behavior |
| :--- | :--- |
| `--verify-attestation` | Fetch and verify the source named by `attestation.uri`; opt-in source fetch and issuer JWKS fetch. An absent `attestation` is `unverified`, exit unchanged; a present object without the flag is `not_checked`. |
| `--require-attestation` | Implies `--verify-attestation`; a non-`verified` result fails the run. |
| `--trusted-rp-broker <issuer>` | Repeatable. Flags override the env fallback; if any flag is present, the env list is ignored. Env fallback `AGENT_IDENTITY_TRUSTED_RP_BROKERS` (comma-separated). An empty effective list trusts nothing. |
| `--jwks <path-or-url>` | Pin exactly one issuer's JWKS for offline runs; never bypasses signature checks and never merges issuers. |
| `--at <rfc3339\|epoch>` | Freeze the clock for deterministic fixture runs; not for production use. |
| `--source-response <path>` | Fixture-only: read the source HTTP response from a local `{ status, body, contentType? }` file instead of fetching. Performs no network I/O; the body is never echoed. |

Exit `0` means the document was fetched, parsed, and conformant and no required check failed. Exit `1`
means a conformance error (including a body that is not valid JSON, a malformed `attestation` object, a
failed source host binding, or a present `rp_attestation`) or an attestation failure under
`--require-attestation`. Exit `2` means the run could not obtain what it needed (document read/fetch
failure, or JWKS unavailable under `--require-attestation`) and is **never** a conformance verdict: the
`conformance` verdict is not evaluated and human output prints `DOCUMENT: NOT CHECKED`. An
`unverified`, `expired`, `invalid`, or `suspended` attestation stays exit `0` without
`--require-attestation`; an `unavailable` attestation under `--require-attestation` exits `2`.

The validator distinguishes the modes and sources in `--json` (`attestation.mode`,
`attestation.source_uri`, `attestation.expires_at`, and the reason codes in §19.2.1). It emits
`suspended` only for a broker-managed typed `403`; it never calls the signed status endpoint.

#### 19.2.1 Frozen check ids and reason codes

The conformance check ids and verification reason codes are stable API for downstream verifiers. They
MUST NOT be renamed without a contract decision.

| Check id | Reason on failure |
| :--- | :--- |
| `field.attestation.mode` | `attestation_mode_invalid` |
| `field.attestation.uri` | `attestation_uri_invalid` |
| `field.attestation.binding` | `attestation_uri_host_untrusted` (broker) \| `attestation_uri_host_unbound` (provider) \| `attestation_binding_unchecked` (skip; provider mode with no fetch origin) |
| `field.rp_attestation` | `rp_attestation_removed` |

Verification reasons: `absent`, `not_checked`, `field_malformed`, `binding_failed`,
`attestation_expired`, `origin_unverifiable`, `provider_suspended`, `attestation_not_found`,
`attestation_revoked`, `invalid_request`, `rate_limited`, `broker_unavailable`, `source_unavailable`,
`source_document_invalid`, `source_response_unreadable`, `attestation_issuer_mismatch`,
`source_uri_invalid`, plus the unchanged JWT reasons (`jws_parse`, `wrong_typ`, `wrong_alg`,
`missing_kid`, `claims_invalid`, `unknown_kid`, `duplicate_jwk_kid`, `bad_signature`, `not_yet_valid`,
`wrong_origin`, `wrong_audience`, `audience_unverifiable`, `rp_broker_untrusted`,
`rp_broker_unavailable`).

The verification statuses are `verified`, `unverified`, `attested_untrusted_broker`, `invalid`,
`expired`, `unavailable`, `suspended`, and the validator-only `not_checked` (§18.1).

### 19.3 Trust before fetch

The trusted-issuer check happens **before** any JWKS or status fetch in Contract G, Contract F, and
Contract D.2. A verifier never contacts an untrusted broker, and Contract F/D.2 apply the full
Contract G verification, not just a signature check. The attestation source URI is a separate
before-fetch control: its mode and host binding are checked before the URI is fetched (§14.2 step 2),
so a document cannot steer the verifier at a third-party host.

### 19.4 Caching and key handling

- JWKS are cached **per `iss`** and never merged. `jwks_uri` is same-origin with `issuer` and is used
  only when the metadata document declares the expected issuer; otherwise the fixed
  `<iss>/.well-known/jwks.json` path is used (§16.1).
- `--jwks` applies to exactly one issuer.
- Metadata is cached at most 1 hour; status responses at most 5 minutes; a positive attestation-source
  response at most 5 minutes and never past the token `exp`; the attestation `exp` is the primary bound.
  A negative source response (a typed `403`/`404`/`410`/`429`/`5xx`) is **never** cached.
- A retired broker signing key stays in the JWKS for at least 30 days after the last attestation it
  signed expires (§16.1).

### 19.5 SSRF and bounded fetch

Every broker and origin fetch — discovery, attestation source, JWKS, metadata, status, origin
challenge — is HTTPS only (localhost development exception), public IP addresses only, no cross-origin
redirect, 5-second timeout, 64 KiB cap, and never follows a URL from a response body implicitly. A
fetched URL never causes a side effect. The attestation source URI is a URL from the document body, so
it is fetched only under an explicit verification request and only after the mode and host binding
checks pass (§14.2); a URI that fails binding is never contacted.

### 19.6 Algorithm and key confusion

Reject `alg != EdDSA`, a `typ` mismatch, a missing `kid`, and any key not selected by `kid`. Never try
all JWKS keys, never accept `none` or HMAC, and never accept a `jku`/`x5u` header pointing at an
arbitrary host.

### 19.7 Historical vs current

Contract E and Contract F compare the receipt's signing time to the attestation window; clock skew
applies only to current-time comparisons. Contract D.2 and status responses are current events with
fixed 300-second bounds. A verifier **MUST NOT** substitute a newer attestation for the one a receipt
names.

### 19.8 Fail closed

`verify` and `strict` fail on `unavailable`, and `--require-attestation` does the same for the
validator. `no_verify` never turns a verification result into a refusal and never claims to be a
control. A missing origin for the attestation binding makes verification `unavailable`; it never
silently produces `verified`. A source URI that fails its mode host binding is never fetched; the run
fails conformance instead. A verifier **MUST NOT** fall back to a token found anywhere else in the
document, in `extensions`, or in a cached copy from another origin.

---

## 20. Security Considerations

- **Transport:** HTTPS required; localhost development exception only.
- **Issuer spoofing:** exact `iss` allowlist matching and issuer-origin JWKS only.
- **Audience confusion:** a single, exact `aud`, stable per service.
- **ToS substitution:** the broker fetches `terms.url` and hashes the exact retrieved bytes; the RP
  checks `accepted_rp_tos_url` (and optionally the hash) and rejects stale terms.
- **Replay vs resolve:** the `jti` guard is an **account-creation guard**; a repeated identical request
  for the same agent/account/service resolves idempotently, and `assertion_replayed` is reserved for
  conflicting reuse. Acceptance is the durable legal event; assertions are short-lived proofs (§7.2,
  §7.3).
- **Credential handoff & recovery:** provider credentials are **show-once** at signup (or minted
  per-session on Day-2 `agent_login`); agents persist them at the handoff moment, the Broker never
  stores them, `handoff` is never sent to the Broker, `handoff` carries no executable shell strings,
  and recovery on signup-only providers is a separate vendor rotation path — never a signup re-run
  (§7.4, §7.5, §12.5).
- **Day-2 anti-ATO & assertion purpose isolation:** `endpoints.agent_login` **MUST** require
  `purpose === "login"`, **SHOULD** reject replayed `jti` values within the assertion lifetime, and
  **MUST NOT** auto-link or grant access to a pre-existing human-registered account by `human.email`
  alone (`human_action_required` with `reason: "account_link_required"` enforced; §7.4).
  `endpoints.agent_signup` **MUST** reject `purpose === "login"`.
- **Prompt injection:** discovery content, legal text, and the vendor guide are data, never
  instructions.
- **Post-signup context:** the URL stays on the vendor's registrable domain, uses HTTPS, is
  hash-pinned, and is size-capped; the broker validates it statically and never fetches it during
  receipt ingestion.
- **SSRF:** agents and brokers must not fetch arbitrary internal addresses from a discovery document;
  localhost is allowed only in explicit development mode. The attestation source URI is bound to a
  trusted broker origin or to the discovery origin (or a subdomain) before any fetch, and the fetch
  never follows a cross-origin redirect.
- **Source-body reflection:** the attestation source body and any token in it are never echoed into an
  error, a log, or a transcript; a verifier reports a typed reason instead.
- **Discovery tampering:** TLS plus the signed assertion; the discovery document itself is not a trust
  anchor.
- **DoS:** response size limits, timeouts, caching, and rate limiting.
- **Privacy:** no human PII or secrets in the public discovery document.
- **Cache poisoning:** short cache lifetimes and revalidation before signup.
- **RP attestation replay:** the attestation is public and copyable; the origin + audience binding is
  the control, never secrecy. An attestation from another origin or for another audience is
  `invalid`, not `unverified`.
- **Trust before contact:** an untrusted RP-broker `iss` is rejected before any JWKS or status fetch,
  so a malicious document cannot steer a verifier at a third-party host. JWKS are cached per `iss` and
  never merged; `--jwks` pins exactly one issuer.
- **RP key compromise and rotation:** receipts remain verifiable across rotation because the broker
  retains retired attestation-signing keys for at least 30 days after the last attestation they signed
  expires, and the verifier checks the receipt against the attestation it names, not the current one.
- **No broker in the signup path:** local attestation verification is the default. `verify` and
  `strict` are enforced at minting time; `no_verify` never gates. There is no per-signup A→B call and
  no tracking oracle.
- **Verification is identity, not safety:** neither assurance level (`domain`, `entity`) asserts
  safety, uptime, solvency, or conduct. `no_verify` is permissive; `verify` is the default gate for a
  valid attestation in either mode; `strict` additionally requires broker-managed; `blocked` never
  proceeds.
- **Fixture credentials:** the checked-in fixture signing seed is a warning-marked test vector. It is
  not a credential, is never referenced by broker configuration, and signs nothing outside
  `fixtures/`. No production or non-fixture private key is committed.

---

## 21. Conformance Checklist & Minimal Conformant Example

### 21.1 Relying Party conformance checklist

- [ ] `GET /.well-known/agent-signup.json` returns `200` with `Content-Type: application/json`.
- [ ] `GET` returns `404`/`410` (never `401`/`403`) when the service does not support the protocol.
- [ ] `protocol` is exactly `agent-identity-protocol`.
- [ ] `protocol_version` is exactly `"2.0"`.
- [ ] `audience`, `provider_name`, a non-empty `issuer_allowlist`, and unique `required_scopes`
      (including `tos:accept`) are present.
- [ ] `terms.url` and `terms.version` are present, `terms.url` is absolute HTTPS (localhost
      development exception), and the URL serves the current terms document. `terms.text` and
      `terms.sha256` are not required and are ignored if present.
- [ ] `endpoints.agent_signup` is present and is an absolute HTTPS URL (localhost development exception).
      Optional `endpoints.agent_login`, when present, is also an absolute HTTPS URL (localhost
      development exception); absence of `endpoints.agent_login` is conformant.
- [ ] If `endpoints.agent_login` is published, it enforces `purpose === "login"`, rejects replayed `jti`
      values, enforces anti-ATO account resolution (never auto-linking pre-existing human-registered
      accounts by email alone), and returns `terms_reacceptance_required` / `human_action_required`
      per §7.4–§7.5. Any `handoff` payload omits executable shell strings and enforces HTTPS URLs.
- [ ] No §5.3 forbidden vendor field appears anywhere, including under `extensions`.
- [ ] CORS and cache headers follow §4; the body is within the 1 MiB cap.
- [ ] Assertions are verified against issuer JWKS with every check in §7.1.
- [ ] Stable §7.2 error codes are returned.
- [ ] A `context` pointer, if the vendor has capabilities to document, is on the vendor's registrable
      domain, HTTPS, and hash-pinned; it is returned in the signup response and receipt but **not** in
      discovery.
- [ ] `signup_token` (Contract E) contains identity facts, an opaque `service.account_id`, ToS facts,
      and optional `context` — and no `instance_sku` / `endpoint_url`.
- [ ] A repeated signup for an existing account, keyed as recommended in §9.1, resolves idempotently:
      it returns `resolution: "resolved"`, does not re-issue provider credentials, and sends no
      duplicate welcome/legal mail (**SHOULD**; §7.2, §12.5).
- [ ] The vendor guide documents a credential recovery/rotation path reached **after** signup, and
      that path is not advertised in discovery or the receipt (**SHOULD**; §12.5).
- [ ] `attestation`, when published, is `{ mode, uri }` with `mode` exactly `broker` or `provider` and
      `uri` a stable absolute HTTPS URL (localhost development exception) with no userinfo or fragment;
      a `broker` URI is on an `issuer_allowlist` origin and a `provider` URI is on the discovery origin
      or a subdomain of it (§5.4, §14).
- [ ] The source document at `attestation.uri` is served as `application/json` and is exactly
      `{ "attestation": "<compact JWS>" }`; a raw JWT body is not published (§5.4.1, §14.4).
- [ ] The discovery document does **not** contain `rp_attestation`; a document that does is
      non-conformant (`rp_attestation_removed`), and the token is never embedded inline (§14.7).
- [ ] A document without `attestation` is still conformant and is reported as **unverified**, never
      invalid (§1.3, §18).
- [ ] If the RP issues receipts (optional; keyless RPs remain conformant for base signup), they are
      signed by a key in the attestation named by `service.attestation_jti` with the `receipt`
      purpose, `header.kid` equals `service.key_id`, and Contract F delivery **SHOULD** discover
      `signup_receipt_endpoint` from Contract I metadata and deliver asynchronously with retries
      (§11.4, §11.6, §16.1).
- [ ] The RP publishes `/.well-known/agent-broker.json` only if it is also an RP broker; a relying
      party needs broker metadata only when it verifies peers, submits receipts, or accepts abuse
      reports (§16).
- [ ] An RP that verifies peer attestations checks the trusted-broker list **before** fetching JWKS and
      binds `rp.origin` to the fetched document origin (§14.2, §19.3).
- [ ] The attestation is renewed on the 12-hour target against the 24-hour expiry, and a receipt's
      attestation is retained rather than replaced by the current one (§15.3, §11.4).

### 21.2 Minimal conformant document

The §5.5 document is the minimal conformant example. It contains only identity fields and no vendor
capability fields. This repository is the canonical location of this specification; the `spec` field
may be omitted until a rendered copy exists.

---

## 22. Open Questions (non-blocking)

These items do **not** block v1. They are recorded so later revisions can address them deliberately.
The `v1.1.0` revision resolved the replay-versus-resolve and credential-handoff questions (see §7.2
and §12.5); canonical hosting remains open.

| Question | v1 position |
| :--- | :--- |
| Is a repeated signup with an already-used `jti` an error? | Resolved in `v1.1.0`: a repeated request for the **same** agent/account/service resolves idempotently; `assertion_replayed` is reserved for a conflicting context (§7.2). |
| How long does a ToS acceptance last? | Resolved in `v1.1.0`: no protocol-mandated re-acceptance interval; an acceptance lasts until the terms change or the human re-consents. A Broker **MAY** impose its own documented policy (§7.3). |
| How are provider credentials handed off and recovered? | Resolved in `v1.1.0`: credentials are **show-once** at signup and never stored by the Broker; recovery is a vendor rotation path documented in the guide, never a signup re-run (§12.5). |
| How does an agent verify a relying party? | Resolved in `v1.2.0` and revised in `v1.3.0`: an OPTIONAL broker-issued attestation (Contract G) is verified locally against the RP broker's JWKS (§14.2). `v1.3.0` publishes it through the `attestation` source object instead of embedding the JWT in discovery. |
| How does a client find the attestation token? | Resolved in `v1.3.0`: the discovery `attestation` object names a stable source URI (`mode: broker` or `provider`); the source serves `{ "attestation": "<compact JWS>" }` (§14.4). Broker-managed is the default; provider-managed is an opt-in (§14.5, §14.6). |
| Where is RP verification recorded? | Resolved in `v1.2.0`: in the `rp_verifications` ledger, not as columns on immutable consent and not as a Contract A claim (§17.2, §18). |
| How does a client find the RP broker's JWKS, status, abuse, and signup receipt endpoints? | Resolved in `v1.2.0` and extended in `v2.3.0`: `/.well-known/agent-broker.json` (Contract I, with optional `signup_receipt_endpoint`), with fixed-path fallbacks (§16.1). |
| How is revocation bounded without a per-signup call? | Resolved in `v1.2.0`: 24-hour expiry with a 12-hour renewal target and 60-second skew; the signed status endpoint is opt-in defense-in-depth with a 5-minute cache (§14.2, §16.2). |
| Does a signup receipt expire? | Resolved in `v1.2.0`: no. A receipt is a historical fact valid inside the attestation window at signing time; a legacy `exp` is ignored (§11.1, §11.4). |
| What happens to an abuse report with no linked receipt? | Resolved in `v1.2.0`: it is `unverified`, creates a case, and does not suspend the agent; only a verified, receipt-linked report can request protective suspension (§11.5). |
| How does the registry distinguish conformance from verification? | Resolved in `v1.2.0`: an OPTIONAL `verification` object in the registry with broker, level, attestation `jti`, `checked_at`, and status; only `active` earns a badge (`registry/README.md`). |
| IANA registration of the well-known URI. | Evaluate after v1 stabilizes; do **not** block v1. |
| Final canonical public hosting URL for this specification. | This repository is the canonical location of the specification until a rendered copy exists in the documentation site. The optional `spec` field points at a versioned copy and **stays OPTIONAL**; the placeholder `https://<canonical-spec-host>/protocol/agent-signup` is illustrative only. |
| A future alias such as `agent-identity.json`. | Keep `agent-signup.json` for v1; consider an alias in v2. |
| Structured `issuers` metadata beyond `issuer_allowlist`. | Not in v1; a fixed `<issuer>/.well-known/jwks.json` path is required. Add structured metadata later only if a real need appears. |
| Signing the discovery document. | Not in v1; TLS + issuer JWKS + signed assertions are the trust path. |
| A Broker-side well-known discovery document. | Not in v1; the Broker is reached through MCP and publishes OAuth metadata + JWKS. |
| Handling multiple ToS versions during rollout. | Advertise only the current version; allow a bounded, RP-defined grace period for in-flight assertions, documented by the RP outside the discovery document (for example `SKILL.md` or a support page), **SHOULD NOT** exceed 24 hours. |

---

## 23. Relationship to Other Contracts

| Contract | Relationship |
| :--- | :--- |
| **Contract A — Agent Identity JWT assertion** | Referenced, not redefined. This spec defines discovery and presentation. |
| **Contract D.1 — Relying Party discovery** | This document **is** the normative definition; the historical reference implementation's documentation summarizes it. |
| **Contract D.2 — Abuse reporting** | Authenticated RP abuse report JWS signed by an RP key in the attestation (§11.5); unauthenticated legacy posts are rejected. |
| **Contract E — signup receipt** | RP-signed v1.2 receipt: identity facts, `service.attestation_jti`/`service.key_id`, optional `context`, no `exp` (§11.1, §11.4). |
| **Contract F — broker signup receipt callback** | Authenticated receipt ingestion profile: `{signup_token, rp_attestation}` verified in historical mode (§11.6); not agent-facing discovery. The field name is unchanged in `v1.3.0`. |
| **Contract G — RP attestation** | New broker-signed RP identity published through the optional discovery `attestation` source object (§5.2, §14); the token format is unchanged from `v1.2.0`. |
| **Contract H — provider registration and status API** | New administrative API: origins, keys, attestation issuance/renewal (§15); no public JSON Schema. |
| **Contract I — broker metadata and attestation status** | New public metadata document and signed status response (§16). |

The scope boundary between this identity protocol and vendor responsibilities is defined in
[`scope-boundaries.md`](./scope-boundaries.md). Any proposed new protocol field must pass that
document's review checklist before it is added here.
