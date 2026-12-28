import crypto from "node:crypto";
import { appendFileSync, writeFileSync } from "node:fs";
import { loadCms0057Kernel } from "./wasm_kernel.mjs";
import { auditCms0057Path } from "./parser.mjs";
import { buildSarif, formatStepSummary } from "./sarif.mjs";

function parseNonNegInt(raw, fallback) {
  if (raw === undefined || raw === null || raw === "") {
    return fallback;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Expected non-negative integer, got: ${raw}`);
  }
  return n;
}

function parseBool(raw, fallback) {
  if (raw === undefined || raw === null || raw === "") {
    return fallback;
  }
  const s = String(raw).trim().toLowerCase();
  if (s === "true" || s === "1" || s === "yes") return true;
  if (s === "false" || s === "0" || s === "no") return false;
  return fallback;
}

function parseArgs(argv, env) {
  const args = {
    path: env.INPUT_PATH || ".",
    requireAllApis: parseBool(env["INPUT_REQUIRE-ALL-APIS"], true),
    maxSlaBreaches: parseNonNegInt(env["INPUT_MAX-SLA-BREACHES"], 0),
    maxDenialReasonErrors: parseNonNegInt(env["INPUT_MAX-DENIAL-REASON-ERRORS"], 0),
    maxProfileErrors: parseNonNegInt(env["INPUT_MAX-PROFILE-ERRORS"], 0),
    maxPhiLeakErrors: parseNonNegInt(env["INPUT_MAX-PHI-LEAK-ERRORS"], 0),
    sarifOut: env["INPUT_SARIF-OUT"] || "cms-0057-f-audit.sarif",
    reportOut: env["INPUT_REPORT-OUT"] || "cms-0057-f-audit.json",
    failOnPolicy: parseBool(env["INPUT_FAIL-ON-POLICY"], true)
  };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === "--path" && v !== undefined) { args.path = v; i++; }
    else if (k === "--require-all-apis" && v !== undefined) { args.requireAllApis = parseBool(v, true); i++; }
    else if (k === "--max-sla-breaches" && v !== undefined) { args.maxSlaBreaches = parseNonNegInt(v, 0); i++; }
    else if (k === "--max-denial-reason-errors" && v !== undefined) { args.maxDenialReasonErrors = parseNonNegInt(v, 0); i++; }
    else if (k === "--max-profile-errors" && v !== undefined) { args.maxProfileErrors = parseNonNegInt(v, 0); i++; }
    else if (k === "--max-phi-leak-errors" && v !== undefined) { args.maxPhiLeakErrors = parseNonNegInt(v, 0); i++; }
    else if (k === "--sarif-out" && v !== undefined) { args.sarifOut = v; i++; }
    else if (k === "--report-out" && v !== undefined) { args.reportOut = v; i++; }
    else if (k === "--fail-on-policy" && v !== undefined) { args.failOnPolicy = parseBool(v, true); i++; }
  }
  return args;
}

function writeGithubOutputs(outputFile, outputs) {
  if (!outputFile) return;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]/g, " ")}`);
  appendFileSync(outputFile, `${lines.join("\n")}\n`, "utf8");
}

export function runGate(argv = process.argv.slice(2), env = process.env) {
  const cfg = parseArgs(argv, env);
  const kernel = loadCms0057Kernel();
  const audit = auditCms0057Path(cfg.path, kernel, cfg);
  const receiptPayload = JSON.stringify({
    kernel_sha256: kernel.meta.sha256,
    artifacts_scanned: audit.artifacts_scanned,
    decisions_audited: audit.decisions_audited,
    api_mask: audit.api_mask,
    verdict: audit.verdict,
    findings: audit.findings
  });
  const receiptSha256 = crypto.createHash("sha256").update(receiptPayload).digest("hex");

  const report = {
    tool: "cms-0057-f-fhir-ci-gate",
    version: "1.0.0",
    kernel: {
      sha256: kernel.meta.sha256,
      wasm_bytes: kernel.meta.wasm_bytes,
      imports: kernel.meta.imports,
      idrc_section_bytes: kernel.meta.idrc_section_bytes
    },
    receipt_sha256: receiptSha256,
    ...audit
  };

  const sarif = buildSarif(audit, kernel.meta);
  if (cfg.sarifOut) {
    writeFileSync(cfg.sarifOut, `${JSON.stringify(sarif, null, 2)}\n`, "utf8");
  }
  if (cfg.reportOut) {
    writeFileSync(cfg.reportOut, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  }

  writeGithubOutputs(env.GITHUB_OUTPUT, {
    decision: report.verdict.decision,
    reason: report.verdict.reason,
    score: report.verdict.score,
    grade: report.verdict.grade,
    "apis-covered": report.verdict.apis_covered,
    "all-four-apis-live": report.verdict.all_four_apis_live,
    "decisions-audited": report.decisions_audited,
    "findings-count": report.findings.length,
    "receipt-sha256": receiptSha256,
    "sarif-path": cfg.sarifOut,
    "report-path": cfg.reportOut
  });

  if (env.GITHUB_STEP_SUMMARY) {
    appendFileSync(env.GITHUB_STEP_SUMMARY, `${formatStepSummary(report)}\n`, "utf8");
  }

  return { report, sarif, shouldFail: cfg.failOnPolicy && report.verdict.decision !== "PASS" };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { report, shouldFail } = runGate();
  console.log(JSON.stringify({
    decision: report.verdict.decision,
    reason: report.verdict.reason,
    score: report.verdict.score,
    grade: report.verdict.grade,
    apis_covered: report.verdict.apis_covered,
    all_four_apis_live: report.verdict.all_four_apis_live,
    decisions_audited: report.decisions_audited,
    findings_count: report.findings.length,
    kernel_imports: report.kernel.imports,
    receipt_sha256: report.receipt_sha256
  }));
  if (shouldFail) {
    process.exitCode = 1;
  }
}
