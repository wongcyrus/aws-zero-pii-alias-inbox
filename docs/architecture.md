# AWS SES Alias Inbox architecture and flows

- [AWS architecture](#aws-architecture)
- [Alias provisioning and account states](#alias-provisioning-and-account-states)
- [Passkey and email code sign-in](#passkey-and-email-code-sign-in)
- [Admin-only roster export](#admin-only-roster-export)
- [Inbound mail and expiry](#inbound-mail-and-expiry)

## AWS architecture

The site, staff API, and inbound email have separate entry paths. WAF covers requests to CloudFront, not inbound SMTP or the direct IAM-authenticated staff routes.

```mermaid
flowchart LR
    Browser["Student browser"] -->|"HTTPS"| CDN["CloudFront + optional AWS WAF"]
    DNS["Route 53<br/>Site records and mail MX"] -.-> CDN
    TLS["ACM certificate"] -.-> CDN
    CDN -->|"Static site through origin access control"| Site["Private S3 web assets"]
    CDN -->|"/api/*"| API["API Gateway HTTP API"]
    Secret["Secrets Manager<br/>Shared origin proof"] -.-> CDN
    Secret -.-> Student
    Staff["Staff or roster admin CLI"] -->|"IAM-signed /staff requests"| API
    API -->|"Student routes"| Student["Student Lambda"]
    API -->|"Separate IAM routes"| Admin["Import and export Lambdas"]
    Student --> State["DynamoDB<br/>Accounts and auth state"]
    Admin --> State
    Student --> KMS["KMS HMAC key"]
    Admin --> KMS
    Admin -->|"Import Lambda only: invitations"| Sending["SES sending"]
    Student -->|"Codes and alias copies"| Sending
    Sending --> School["School inbox"]
    Sender["Supported outside service"] -->|"SMTP to the alias"| Receiving["SES receiving"]
    DNS -.-> Receiving
    Receiving --> Pipeline["Admission and processing Lambdas<br/>Private S3 mail staging"]
    Pipeline --> Messages["DynamoDB<br/>Short-lived messages"]
    Student -->|"Read account inbox"| Messages
```

In the WAF-enabled configuration, CloudFront adds the shared origin proof on requests to API Gateway. The student Lambda requires it, so callers cannot bypass WAF by using the direct student API. The staff routes instead use IAM and grant separate permissions for import and export.

## Alias provisioning and account states

```mermaid
flowchart TD
    CSV["Staff import: official school email from roster"] --> Match{"Eligible school address?"}
    Match -->|"No"| Reject["Reject the row"]
    Match -->|"Yes"| Key["Normalize address and compute KMS HMAC"]
    Key --> Lookup{"Does the HMAC already have a record?"}
    Lookup -->|"Yes, enabled"| Reuse["Reuse the same alias"]
    Lookup -->|"Yes, revoked"| Disabled["Do not re-enable or issue another alias"]
    Lookup -->|"No"| Pending["Atomically reserve one alias<br/>Account starts pending"]
    Pending --> Invite["Staff invite: SES sends a seven-day link"]
    Reuse -->|"If still pending and invite is due"| Invite
    Invite -->|"Passkey enrollment or successful code sign-in, if enabled"| Active["Existing alias becomes active"]
    Pending -->|"Staff revoke"| Revoked["Account disabled<br/>Alias stays reserved"]
    Active -->|"Staff revoke"| Revoked
```

The uniqueness key is the normalized school address, not the student or the class. Repeated and concurrent imports reuse the same record. For batches, the CLI submits invitations one recipient at a time; the server enforces a ten-second spacing per school domain, and SES sends the email.

## Passkey and email code sign-in

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Device or password manager
    participant A as Student API
    participant S as SES and invited inbox

    alt Sign in with a saved passkey
        B->>A: Start WebAuthn sign-in with no email
        A-->>B: Return a fresh challenge
        B->>P: Ask for a passkey for this site
        P-->>B: Return selected credential ID and signed proof
        B->>A: Submit proof
        A->>A: Look up account by credential ID and verify signature
        A-->>B: Open that account with an eight-hour session if valid
    else Request an email code
        B->>A: Submit invited email address
        opt Account is invited and send limits allow it
            A->>S: Send an eight-digit code
        end
        A-->>B: Return a challenge and the same generic message
        B->>A: Submit code and challenge from the same tab
        A->>A: Verify and consume the code if valid
        A-->>B: Open the linked mailbox with a one-hour session if valid
    end
```

The passkey button ignores the school-email input and sends no email. The code flow is optional; a valid code can activate a pending mailbox but cannot replace an existing passkey. Codes expire after five minutes and allow at most five guesses.

## Admin-only roster export

```mermaid
flowchart LR
    Roster["Original roster CSV<br/>School emails"] --> CLI["Roster admin CLI"]
    CLI -->|"IAM-signed roster lookup"| API["Staff export API"]
    API --> Lambda["Export Lambda<br/>Compute HMAC and look up each row"]
    Lambda -->|"Read only"| State["DynamoDB<br/>Allowlist and account records"]
    Lambda -->|"Alias and status by row"| CLI
    CLI -->|"Join with school addresses locally"| Mapping["Private CSV<br/>Temporary email, school email, status"]
    Mapping --> Teacher["Authorized teacher<br/>Exact-match VLOOKUP"]
```

The API won't list the database or export raw school addresses. The CLI already has the source roster and builds the mapping locally. Unknown and revoked addresses are omitted. See [the README export instructions](../README.md#get-the-email-mapping-admin-only).

## Inbound mail and expiry

```mermaid
flowchart TD
    Send["Outside service emails an alias"] --> SES["SES receipt rule<br/>Requires TLS and scans the message"]
    SES --> Gate{"Admission Lambda<br/>Active recipient, approved sender,<br/>DMARC, spam and virus checks pass?"}
    Gate -->|"No"| Stop["Stop rule before S3 staging"]
    Gate -->|"Yes"| S3["Stage raw MIME in private S3"]
    S3 --> Process["SES invokes processing Lambda<br/>Read staged object and recheck account"]
    Process --> Extract{"Allowed code or HTTPS link?"}
    Extract -->|"Yes"| Store["Save extracted value in DynamoDB<br/>Expiry is 15 minutes after SES receipt"]
    Extract -->|"No"| Skip["Do not create a mailbox item"]
    Store --> Delete["Delete staged raw mail on normal completion"]
    Skip --> Delete
    Store --> Read["Student API displays only unexpired items"]
    Schedule["EventBridge every five minutes"] --> Cleanup["Cleanup Lambda removes expired items<br/>and orphaned raw mail"]
```

For accepted verification email, the inbox displays the subject and a bounded plain-text body, not the raw MIME, rendered HTML, or attachments. Only approved extracted links are clickable. The API enforces the 15-minute cutoff even if physical deletion has not run yet. DynamoDB TTL and the S3 lifecycle policy provide fallback cleanup.
