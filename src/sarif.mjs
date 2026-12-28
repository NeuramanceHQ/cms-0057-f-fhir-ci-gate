const RULES = [
  {
    id: "CMS001",
    name: "FhirR4VersionRequired",
    shortDescription: "CMS-0057-F mandates HL7 FHIR R4 (4.0.1) CapabilityStatement declaration",
    helpUri: "https://verify.neuramance.com/go/pro"
  },
  {
    id: "CMS002",
    name: "SmartOnFhirSecurityRequired",
    shortDescription: "CapabilityStatement must declare SMART-on-FHIR / OAuth 2.0 security",
    helpUri: "https://verify.neuramance.com/go/pro"
  },
  {
    id: "CMS003",
    name: "MandatoryCms0057ApiMissing",
    shortDescription: "Missing one or more of the 4 mandatory Jan 1, 2027 CMS-0057-F FHIR APIs",
    helpUri: "https://verify.neuramance.com/go/team"
  },
  {
    id: "CMS004",
    name: "PriorAuthSlaBreach",
    shortDescription: "Prior authorization exceeded CMS-0057-F statutory SLA (72h urgent / 7d standard)",
    helpUri: "https://verify.neuramance.com/go/team"
  },
  {
    id: "CMS005",
    name: "MissingSpecificDenialReason",
    shortDescription: "Denied or partial prior authorization missing specific statutory denial reason",
    helpUri: "https://verify.neuramance.com/go/pro"
  },
  {
    id: "CMS006",
    name: "DaVinciPasProfileOrX12Error",
    shortDescription: "Missing Da Vinci PAS/CRD/DTR profile, X12 278 mapping, or malformed FHIR artifact",
    helpUri: "https://verify.neuramance.com/go/pro"
  },
  {
    id: "CMS007",
    name: "PhiExposureInFreeText",
    shortDescription: "Unredacted PHI (SSN, MRN, MBI, or DOB) leaked in free-text diagnostic or disposition field",
    helpUri: "https://verify.neuramance.com/go/enterprise"
  }
];

export function buildSarif(audit, kernelMeta) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "cms-0057-f-fhir-ci-gate",
            version: "1.0.0",
            informationUri: "https://verify.neuramance.com/",
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.shortDescription },
              helpUri: r.helpUri,
              defaultConfiguration: { level: "error" }
            }))
          }
        },
        properties: {
          kernel_sha256: kernelMeta.sha256,
          kernel_wasm_imports: kernelMeta.imports,
          decision: audit.verdict.decision,
          reason: audit.verdict.reason,
          score: audit.verdict.score,
          grade: audit.verdict.grade,
          apis_covered: audit.verdict.apis_covered,
          all_four_apis_live: audit.verdict.all_four_apis_live,
          mandate_deadline: audit.verdict.mandate_deadline
        },
        results: audit.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "warning" ? "warning" : "error",
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, Number(f.line) || 1) }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function formatStepSummary(report) {
  const v = report.verdict;
  return [
    `## CMS-0057-F FHIR R4 & Prior Authorization Compliance Gate — ${v.decision} (Grade ${v.grade}, Score ${v.score}/100)`,
    "",
    `| Metric | Value |`,
    `| --- | --- |`,
    `| Formal Verdict | \`${v.decision}\` (\`${v.reason}\`) |`,
    `| Federal Compliance Deadline | \`${v.mandate_deadline}\` |`,
    `| Mandatory FHIR APIs Covered | ${v.apis_covered}/4 (Patient: \`${report.apis.patient_access}\`, Provider: \`${report.apis.provider_access}\`, Payer-to-Payer: \`${report.apis.payer_to_payer}\`, Prior Auth: \`${report.apis.prior_authorization}\`) |`,
    `| Artifacts / Decisions Audited | ${report.artifacts_scanned} artifacts / ${report.decisions_audited} prior-auth decisions |`,
    `| Findings (SLA / Denial / Profile / PHI) | ${report.counts.sla_breaches} / ${report.counts.denial_reason_errors} / ${report.counts.profile_errors} / ${report.counts.phi_leak_errors} |`,
    `| Formal Wasm64 Kernel | \`0\` imports (zero PHI egress), \`proof_erased: true\`, SHA-256 \`${report.kernel.sha256.slice(0, 16)}...\` |`,
    `| Attestation Receipt | \`${report.receipt_sha256}\` |`,
    "",
    "Need continuous HHS OIG LEIE / OFAC / healthcare compliance screening or enterprise attestation APIs? Upgrade at [verify.neuramance.com Pro](https://verify.neuramance.com/go/pro) | [Team](https://verify.neuramance.com/go/team) | [Enterprise](https://verify.neuramance.com/go/enterprise)."
  ].join("\n");
}
