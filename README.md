# CMS-0057-F FHIR R4 & Prior Authorization Compliance CI Gate (Zero-Egress Wasm64)

The CMS Interoperability and Prior Authorization Final Rule (**CMS-0057-F**) mandates that all impacted payers (Medicare Advantage, Medicaid, CHIP, and ACA QHP issuers on FFEs) operate **4 standardized HL7 FHIR R4 APIs** by **January 1, 2027** — alongside enforced **72-hour urgent** and **7-calendar-day standard** prior authorization decision timeframes and specific denial reason codes (non-compliance triggers CMS Corrective Action Plans, monetary penalties, and contract termination).

`cms-0057-f-fhir-ci-gate` runs **100% locally** with **zero runtime npm dependencies** and a freestanding **`0`-import Wasm64 Idris 2 (`%default total`, QTT `0`-erased proofs)** kernel (`wasm/cms0057_kernel.wasm`) — guaranteeing **zero PHI network egress** from your CI runner.

## What It Verifies

- **HL7 FHIR R4 Version (`CMS001`) & SMART-on-FHIR / OAuth 2.0 Security (`CMS002`):** Validates `CapabilityStatement` declares FHIR `4.0.x` and SMART/OAuth2 security extensions.
- **All 4 Mandatory Jan 1, 2027 CMS-0057-F APIs (`CMS003`):** Verifies Patient Access API, Provider Access API, Payer-to-Payer API (`$member-match`), and Prior Authorization API (Da Vinci PAS `$submit` / CRD / DTR).
- **Exact-Minute Statutory Prior Authorization SLA Proofs (`CMS004`):** Formally proves `0 <= elapsed <= 4,320 min` (72h urgent/expedited) and `0 <= elapsed <= 10,080 min` (7d standard) inside Idris 2 with QTT `0`-erased proof witnesses.
- **Mandatory Specific Denial Reasons (`CMS005`):** Rejects generic or empty denial dispositions on denied/partial prior authorizations.
- **Da Vinci PAS / CRD / DTR Profile & X12 278 Mapping (`CMS006`):** Enforces Da Vinci IG profile URLs and X12 278 request/item identifiers across `ClaimResponse` bundles and SLA CSV logs.
- **PHI Exposure Guard (`CMS007`):** Flags unredacted SSN, MRN, MBI, or DOB patterns leaked into free-text notes/dispositions without echoing raw PHI in SARIF/JSON outputs.
- **SARIF 2.1.0 + Deterministic SHA-256 Attestation Receipt:** Ready for GitHub Code Scanning.

## GitHub Actions Usage

```yaml
name: CMS-0057-F Compliance Gate
on: [push, pull_request]

jobs:
  cms-0057-f:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: NeuramanceHQ/cms-0057-f-fhir-ci-gate@v1
        with:
          path: './fhir-specs'
          require-all-apis: 'true'
          sarif-out: 'cms-0057-f-audit.sarif'
          report-out: 'cms-0057-f-audit.json'
          fail-on-policy: 'true'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'cms-0057-f-audit.sarif'
```

## Need Continuous Healthcare Compliance Screening (OIG LEIE / OFAC / Formal Attestations)?

Upgrade for automated monthly HHS OIG LEIE exclusion checks, federal debarment screening, and signed compliance APIs at **[verify.neuramance.com Pro](https://verify.neuramance.com/go/pro)**, **[Team](https://verify.neuramance.com/go/team)**, or **[Enterprise](https://verify.neuramance.com/go/enterprise)**.

## Managed Cloud API (Pay-Per-Event, Zero Setup)

Need a hosted REST/MCP API without setting up CI runners? Run this exact `0`-import Idris 2 Wasm64 CMS-0057-F FHIR auditor on demand (`$0.004`/audit, SARIF 2.1.0 + SHA-256 receipts) via **[Neuramance 5-Statute Compliance Auditor on Apify](https://apify.com/neuramance/us-gov-contracts-grants-mcp)** (`mode: "statutory_compliance"`, `statute: "cms_0057_fhir"`).
