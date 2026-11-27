# phionyx-mcp-server — engineering architecture

Private consolidation inspection: 27 November 2026. Existing normative and
historical documents retain their versions; this is a current developer map.

Outward MCP trust-boundary adapter v0.2.2: tool descriptor comparison, RGE envelope creation and dimension-separated chain verification.

## Code and ownership

| Surface | Responsibility |
|---|---|
| `src/phionyx_mcp_server/descriptor_hash.py` | Canonical descriptor hashing/comparison. |
| `src/phionyx_mcp_server/audit_chain.py` | ToolCallContext, pluggable EnvelopeStore/Signer, filesystem chain and verification dimensions. |
| `src/phionyx_mcp_server/trace.py, cli.py, server.py` | Explicit/session trace resolution, CLI and MCP tool surfaces. |

## Contract flow

Host descriptor/tool-call facts -> canonical RGE v0.2 record -> optional signing + filesystem chain -> integrity/signature assessment. A self-referential envelope field is excluded from the hash domain by the documented rule.

## Implementation and assurance limits

Hash continuity, signature validity, trust and revocation are distinct. Unchecked signatures are NOT_MEASURED. Permission policy, user approval UX and drift scoring have explicit stub surfaces; audit is not general tool enforcement or direct AIREP conformance.

## Integration and review discipline

GAC–GCA owns its identity, durable cognitive state and learned methods. These
components retain their own domain/evidence ownership; optional model or framework
state never becomes GAC identity by being imported. Treat model proposals and
self-reports as fallible attributed data. Integrity/signatures do not establish
semantic truth, effective enforcement or independent observation.

A reviewer should inspect the named interface, negative controls, dependency
version and actual output before accepting a change. Preserve old failures and
source pins. This guide records inspected implementation; it does not activate
all integrations or establish customer readiness.
