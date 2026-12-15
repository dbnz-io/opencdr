# Trusted human identity for management operations

This capability is implemented locally for the new detection, case and library
surfaces. It is not yet deployed or accepted. Existing runtime configuration,
response jobs and legacy operational screens do not acquire delegated authority
from this capability; P4 owns durable approval/job authorization. An unsupported
operation fails closed rather than using the issuer's service permissions.

## Trust and ownership

The customer registers an issuer with the management owner, using a separate
administrator AWS identity. The issuer binds one tenant to exact immutable AWS
principal IDs (`aws:ACCOUNT:AROA...` or `aws:ACCOUNT:AIDA...`), not reusable role
names or session names. Replacing a role does not inherit the old role's grant.
Each subject has a separate owner-local grant with explicit permissions and
account IDs. The issuer attests who is present; it cannot assign permissions.

Core stores these records in its retained case table. Fleet stores its own grants
in its case table. They are customer operational state. The shared implementation
is `src/management/delegation.py` and `identity_store.py`, vendored and hash-pinned
in Fleet. The canonical human ID is `human:SHA256([issuer, tenant, subject])` with
canonical compact JSON. It does not use a SaaS database row ID. SaaS uses issuer
`opencdr-saas`, the authenticated Clerk organization ID and identity subject.

Registered transport principals have a sticky binding. Omitting an assertion,
using another management tier, or using Fleet's original `/v1` entry point cannot
restore the service role's broader authority. Removing a principal from an issuer
does not delete this restriction. Keep the customer administrator separate from
the issuer roles; issuer credentials cannot administer their own grants.

## Signed request and checks

POST `/delegated` at Core, or `/v1/delegated` at Fleet, over AWS_IAM. The entire
assertion and operation are in the SigV4-signed JSON body:

```json
{
  "identity": {
    "issuer": "opencdr-saas",
    "tenant": "org_customer",
    "subject": "user_analyst",
    "audience": {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"},
    "issued_at": 1794312000,
    "expires_at": 1794312060
  },
  "operation": {
    "method": "GET",
    "path": "/detections",
    "query": {"agent_ids": "111111111111:us-east-1:dev"},
    "body": {}
  }
}
```

Assertions last at most 60 seconds, with no future-issued or expired assertion
accepted. The engine reads issuer and subject grants consistently on every
request; there is no grant cache. Effective authority is the intersection of the
AWS management tier, current subject permissions and owner-local account grant.
All grants remain revocable through the administrator API. Read responses recheck
authority before returning; case, library and handling writes include the issuer
and subject revisions in their DynamoDB transaction. The grant's current revision
is recorded by the engine, not supplied as authority by the issuer. IAM revocation
and identity-provider propagation have their own AWS/provider latencies; this is
not a promise of instantaneous disconnected revocation. Issued identity assertions
expire within 60 seconds, and no assertion is durable queued-job authorization.

`read` permits the detection, handling/outcome history and scoped case views.
`triage` permits synchronous handling and case mutations. `library` permits
owner-wide draft library access; it is explicitly broader than selected detection
accounts. IAM observer roles still cannot write. Library snapshots remain drafts;
delegation does not authorize runtime promotion or armed execution. Account
selection is enforced on the server, including coverage and cross-account cases.

Case/handling/library audit records preserve the stable human ID, service signer,
issuer, tenant, subject, grant revision, issuer revision and expiry. Client-supplied
actor fields and headers are not authentication. Lost write responses are not
retried through a different mode. Existing request IDs and expected revisions
retain their operation-specific meaning.

## Administrator setup and revocation

Use the administrator entry point through Deploy's authenticated request command:

- PUT `/identity/issuers/ISSUER` with `tenant`, `principals`, `enabled`,
  `expected_rev`, `request_id` (32 hex characters) and `reason`.
- PUT `/identity/subjects/HUMAN_ID` with `issuer`, `tenant`, `subject`,
  `permissions`, `agent_ids`, `enabled` and the same revision/idempotency fields.
- GET either path to obtain the current revision. Fleet uses `/v1/identity/...`.
- Disable the subject or issuer with its expected revision to revoke it. Grant
  edits and their previous values have append-only audit and retry records.
  Tenant bindings cannot be retargeted; use a new issuer instead.

Core account IDs use `ACCOUNT:REGION:STAGE`. Fleet grants use registered agent IDs.
Fleet-to-Core triage preserves the original issuer/tenant/subject and expiration,
but binds the new Core audience. Both owners must have a current subject grant,
and Core must trust the exact Fleet management signer as an issuer transport.
No relay extends the original assertion lifetime. Both products must advertise
`trusted_identity: 1.0.0`; unsupported member handling fails closed.

The SaaS detection/case/library adapter uses delegation when this capability is
advertised. Older explicit migration connections keep their prior service audit;
they do not count as delegated-identity acceptance. CLI/MCP connections can select
`identity: {issuer, tenant, subject}`. These values are not secrets or grants.
Deploy's `release connection` accepts `--identity-issuer`, `--identity-tenant`
and `--identity-subject` together and verifies the owner-local access before
writing the connection. A trusted issuer must already have authenticated the
human represented by a CLI/MCP configuration; arbitrary self-assertion is not an
authentication provider.

## Verification and outstanding work

Shared negative tests cover forged subjects, wrong tenants/audiences, role
replacement, expiry, scope escalation, revocation racing an atomic commit,
sticky transport restrictions and forbidden asynchronous operations. Core/Fleet
HTTP tests exercise human case attribution and local scoped queries. Web tests
check provider identities, signed request envelopes and absence of fallback.

Live grant administration, caller-role negatives, both-mode browser workflows,
restore of grants with case/audit state, and complete installed CLI/MCP acceptance
remain required. Extend the identity contract deliberately with P4 before moving
configuration/response job authority behind these issuer bindings.
