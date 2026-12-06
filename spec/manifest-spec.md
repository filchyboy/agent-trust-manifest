# Agent Trust Manifest Draft Specification v0.2.0

Uppercase requirement words in this document use the meanings defined by
[BCP 14 / RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174). Lowercase design advice is
ordinary guidance. The conformance requirements below restate the existing
v0.2.0 schema, required-field and timestamp rules; schemas and accepted legacy
shapes are unchanged. See the [conformance classes](conformance.md).

## 1. Overview

The Agent Trust Manifest (ATM) is a JSON document published by a receiving
platform or its designated publisher to declare machine-readable trust
properties for agent interaction.

The visiting agent's owner sets the policy the agent uses to decide whether to
engage and what evidence is sufficient for the proposed action. The receiving
site owner sets or delegates the site's permission policy; the platform
enforces it at invocation. Neither party's decision substitutes for the
other's. The manifest publisher and any assessor are identified in their
respective roles; publication does not imply ownership or enforcement authority.

The default well-known location is:

```text
/.well-known/agent-trust.json
```

## 2. Design goals

The core manifest should:

- be easy to fetch and parse
- support partial trust rather than binary trust
- separate declaration from proof
- remain stable even as verification and attestation evolve

## 3. Required top-level fields

### `atm_version`
String. The ATM core spec version implemented by the document.

### `manifest_version`
String. The publisher's version for this manifest instance.

### `issuer`
Object describing the publishing entity.

Required subfields:
- `name`
- `uri`
- `domain`

### `published_at`
RFC 3339 timestamp.

### `expires_at`
RFC 3339 timestamp.

### `interaction_profile`
Object declaring the platform's interaction constraints.

Required subfields:
- `content_triggered_execution`
- `explicit_invocation_required`
- `provenance_available`
- `audit_logging_available`

## 4. Optional extension fields

The following fields are optional in the core spec but standardized in companion specs:

- `verification`
- `reputation`
- `attestation`
- `governance_artifacts`

### `governance_artifacts`

Array of hash-pinned companion artifacts that describe public governance state outside the small core manifest.

Initial artifact types:

- `capability_catalog`
- `platform_policy`
- `api_catalog`
- `evaluation_status`
- `provenance_manifest`
- `ui_governance`
- `compliance_manifest`
- `operational_status_feed`
- `reputation_feed`
- `revocation_feed`

Each entry identifies the artifact `type`, `uri`, `schema_uri`, `version`, `owner`, `hash`, `last_updated`, `assurance_level`, `scope`, `issuer`, and `subject`.

#### Artifact `owner`

`governance_artifacts[].owner` is an implementation-defined string identifying the responsible component or role maintaining the referenced artifact. It must contain at least one non-whitespace character. For example, fictional implementations might use `example_catalog_team` or `example_ratings_team`; these labels are illustrative, not a required or recommended vocabulary.

This field does not identify the visiting agent's owner, the receiving site's owner, or a verifier. It does not establish verifier independence or grant trust or authority. It does not replace the separate `issuer`, `subject`, or verification identity fields.

This draft widens the earlier fixed owner vocabulary to accept any nonblank string while retaining the existing field name and artifact shape. Previously accepted owner labels remain valid. Validators using the earlier fixed vocabulary may reject new implementation-defined labels until their schema is updated.

Companion artifacts should not expose private implementation details such as internal policy rule IDs, private serialization bindings, tenant identifiers, raw evidence payloads, secrets, or private guardrail configuration.

The legacy `reputation` extension remains a lightweight pointer to an external scorecard. New implementations that need hash pinning, issuer/subject responsibility, freshness metadata, acceptance controls, or multiple companion artifacts should use `governance_artifacts` entries of type `reputation_feed`.

## 5. Core semantics

### `content_triggered_execution`
Boolean. Indicates whether content alone can trigger a consequential action without an explicit user or policy-approved invocation.

### `explicit_invocation_required`
Boolean. Indicates whether consequential actions require an explicit invocation boundary.

### `provenance_available`
Boolean. Indicates whether returned outputs can carry source or lineage metadata.

### `audit_logging_available`
Boolean. Indicates whether the platform can record decision and execution artifacts for later inspection.

## 6. Security considerations

A core ATM document is a declaration, not proof. Consumers should treat unsigned or unverified manifests as low-assurance claims. This distinction does not make self-asserted claims unverifiable: ATM lets an outside party follow a link to a validator's claim about them and evaluate that finding's provenance and substance. The publisher's verification summary is not a substitute for the validator's authenticated statement. See the [claim-to-validation chain](verification-spec.md#5-claim-to-validation-discovery).

## Platform-control clarification and experimental work

The `issuer` identifies the publisher; it must not be assumed to identify the assessed platform, its control authority, enforcement point or an independent assessor. Evidence about an agent cannot satisfy a platform-control claim merely because identifiers match. The visiting agent's ability and its owner's consent do not authorize a function the receiving platform does not permit. Capability discovery and structural validation grant no authority; the platform independently enforces current policy. Capability access/approval prerequisites do not establish caller eligibility or approval. Missing or stale information remains unresolved, without permission or an assertion that a capability is absent. Agent mandates remain outside ATM.

The existing v0.2.0 schema does not encode all these role and applicability distinctions. The [unreleased platform-control sidecar](platform-controls-draft-0.1.md) proposes explicit bindings through the existing `platform_policy` artifact link; its stricter profile requirements do not retrofit new required fields into v0.2.0.

## 7. Conformance

A manifest conforms to ATM v0.2.0 if:

- it MUST validate against the core JSON Schema;
- it MUST include the required fields and types specified above;
- its timestamps MUST use syntactically valid RFC 3339 representations;
- extension sections, when present, MUST conform to their applicable extension specifications.

The reference CLI defaults to structural schema constraints. Its optional `--strict-formats` mode also checks URI and timestamp formats. Neither mode verifies signatures or hashes or establishes the truth of declared claims. Passing the CLI alone does not demonstrate all of the conformance requirements above or establish authenticity.
