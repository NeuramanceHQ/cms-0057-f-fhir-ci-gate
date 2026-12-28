import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { loadCms0057Kernel } from "../src/wasm_kernel.mjs";
import { hasPhiLeak } from "../src/parser.mjs";
import { runGate } from "../src/index.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const NATIVE_BIN = path.join(ROOT, "kernel", "cms0057-kernel-native");

test("Wasm64 kernel has 0 imports, idris2ts section, exact 72h/7d SLA proofs, and 0 memory growth over 100k calls", () => {
  const kernel = loadCms0057Kernel();
  assert.equal(kernel.meta.imports, 0);
  assert.ok(kernel.meta.idrc_section_bytes > 0);

  const urgentExact = kernel.evaluatePriorAuthSla({
    isUrgent: true,
    elapsedMinutes: 4320,
    outcomeCode: 1,
    hasDenialReason: false,
    hasPasProfile: true,
    hasX12Mapping: true,
    hasPhiLeak: false
  });
  assert.equal(urgentExact.decision, "PASS");
  assert.equal(urgentExact.sla_limit_minutes, 4320);
  assert.equal(urgentExact.proof_erased, true);
  assert.equal(urgentExact.totality, "total");

  const urgentOver = kernel.evaluatePriorAuthSla({
    isUrgent: true,
    elapsedMinutes: 4321,
    outcomeCode: 1,
    hasDenialReason: false,
    hasPasProfile: true,
    hasX12Mapping: true,
    hasPhiLeak: false
  });
  assert.equal(urgentOver.decision, "FAIL");
  assert.equal(urgentOver.reason, "URGENT_72H_SLA_BREACHED");
  assert.equal(urgentOver.sla_overage_minutes, 1);

  const deniedNoReason = kernel.evaluatePriorAuthSla({
    isUrgent: false,
    elapsedMinutes: 1440,
    outcomeCode: 2,
    hasDenialReason: false,
    hasPasProfile: true,
    hasX12Mapping: true,
    hasPhiLeak: false
  });
  assert.equal(deniedNoReason.decision, "FAIL");
  assert.equal(deniedNoReason.reason, "MISSING_SPECIFIC_DENIAL_REASON");

  const pagesBefore = kernel.memoryPages();
  const t0 = performance.now();
  const iters = 100000;
  for (let i = 0; i < iters; i++) {
    kernel.evaluatePriorAuthSla({
      isUrgent: true,
      elapsedMinutes: 1800,
      outcomeCode: 1,
      hasDenialReason: false,
      hasPasProfile: true,
      hasX12Mapping: true,
      hasPhiLeak: false
    });
  }
  const dtMs = performance.now() - t0;
  const pagesAfter = kernel.memoryPages();
  assert.equal(pagesAfter, pagesBefore);
  assert.ok(dtMs < 5000);
});

test("100% differential parity between Wasm64 kernel and native --stdin-loop libc-only binary", (t) => {
  if (!existsSync(NATIVE_BIN)) {
    t.skip("native binary not built in this checkout");
    return;
  }
  const kernel = loadCms0057Kernel();
  const paVectors = [
    [1, 4320, 1, 0, 1, 1, 0],
    [1, 4321, 1, 0, 1, 1, 0],
    [0, 10080, 2, 1, 1, 1, 0],
    [0, 10081, 1, 0, 1, 1, 0],
    [0, 1200, 2, 0, 1, 1, 0],
    [0, 1200, 4, 0, 1, 1, 0],
    [1, 600, 1, 0, 1, 1, 1],
    [1, 600, 1, 0, 0, 1, 0],
    [1, 600, 1, 0, 1, 0, 0],
    [1, -5, 1, 0, 1, 1, 0],
    [1, 100, 9, 0, 1, 1, 0]
  ];
  const batchVectors = [
    [4, 15, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [4, 7, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [4, 8, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [4, 15, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [4, 15, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [4, 15, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
    [4, 15, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0],
    [0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
  ];

  const stdinLines = [
    ...paVectors.map((v) => `pa ${v.join(" ")}`),
    ...batchVectors.map((v) => `batch ${v.join(" ")}`)
  ].join("\n") + "\n";

  const res = spawnSync(NATIVE_BIN, ["--stdin-loop"], {
    input: stdinLines,
    encoding: "utf8",
    timeout: 5000
  });
  assert.equal(res.status, 0);
  const nativeOut = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(nativeOut.length, paVectors.length + batchVectors.length);

  for (let i = 0; i < paVectors.length; i++) {
    const v = paVectors[i];
    const wasmOut = kernel.evaluatePriorAuthSla({
      isUrgent: v[0] !== 0,
      elapsedMinutes: v[1],
      outcomeCode: v[2],
      hasDenialReason: v[3] !== 0,
      hasPasProfile: v[4] !== 0,
      hasX12Mapping: v[5] !== 0,
      hasPhiLeak: v[6] !== 0
    });
    assert.deepEqual(wasmOut, nativeOut[i]);
  }
  for (let i = 0; i < batchVectors.length; i++) {
    const v = batchVectors[i];
    const wasmOut = kernel.evaluateCms0057Batch({
      artifactsScanned: v[0],
      apiMask: v[1],
      requireAllApis: v[2] !== 0,
      fhirVersionOk: v[3] !== 0,
      smartAuthOk: v[4] !== 0,
      slaBreaches: v[5],
      denialReasonErrors: v[6],
      profileErrors: v[7],
      phiLeakErrors: v[8],
      maxSlaBreaches: v[9],
      maxDenialReasonErrors: v[10],
      maxProfileErrors: v[11],
      maxPhiLeakErrors: v[12]
    });
    assert.deepEqual(wasmOut, nativeOut[paVectors.length + i]);
  }
});

test("PHI detector flags SSN/MRN/DOB patterns and ignores normal clinical policy text", () => {
  assert.equal(hasPhiLeak("Patient MRN:A8849201 chart"), true);
  assert.equal(hasPhiLeak("Member 123-45-6789 note"), true);
  assert.equal(hasPhiLeak("Approved under medical necessity policy CP-412."), false);
});

test("End-to-end clean FHIR R4 + Da Vinci PAS + SLA CSV suite passes with Grade A and 4/4 APIs", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "cms0057-clean-"));
  try {
    const sarifOut = path.join(tmp, "out.sarif");
    const reportOut = path.join(tmp, "out.json");
    const ghOut = path.join(tmp, "gh_output.txt");
    const ghSum = path.join(tmp, "gh_summary.md");
    const { report, sarif, shouldFail } = runGate(
      [
        "--path", path.join(ROOT, "fixtures", "clean"),
        "--require-all-apis", "true",
        "--sarif-out", sarifOut,
        "--report-out", reportOut
      ],
      { GITHUB_OUTPUT: ghOut, GITHUB_STEP_SUMMARY: ghSum }
    );
    assert.equal(shouldFail, false);
    assert.equal(report.verdict.decision, "PASS");
    assert.equal(report.verdict.grade, "A");
    assert.equal(report.verdict.score, 100);
    assert.equal(report.verdict.apis_covered, 4);
    assert.equal(report.verdict.all_four_apis_live, true);
    assert.equal(report.decisions_audited, 4);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results.length, 0);
    const summaryText = readFileSync(ghSum, "utf8");
    assert.equal(summaryText.includes("verify.neuramance.com/go/pro"), true);
    assert.equal(summaryText.includes("verify.neuramance.com/go/team"), true);
    assert.equal(summaryText.includes("verify.neuramance.com/go/enterprise"), true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("End-to-end failing FHIR + SLA suite triggers CMS001-CMS007 without leaking raw PHI", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "cms0057-fail-"));
  try {
    const sarifOut = path.join(tmp, "fail.sarif");
    const reportOut = path.join(tmp, "fail.json");
    const { report, shouldFail } = runGate(
      [
        "--path", path.join(ROOT, "fixtures", "failing"),
        "--require-all-apis", "true",
        "--sarif-out", sarifOut,
        "--report-out", reportOut
      ],
      {}
    );
    assert.equal(shouldFail, true);
    assert.equal(report.verdict.decision, "FAIL");
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    for (const r of ["CMS001", "CMS002", "CMS003", "CMS004", "CMS005", "CMS006", "CMS007"]) {
      assert.equal(ruleIds.has(r), true, `Expected ${r}`);
    }
    const sarifRaw = readFileSync(sarifOut, "utf8");
    assert.equal(sarifRaw.includes("A8849201"), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Hygiene check: zero comments and zero escape hatches in source", () => {
  const srcFiles = [
    "kernel/Cms0057Core.idr",
    "kernel/Cms0057Kernel.idr",
    "kernel/Main.idr",
    "src/wasm_kernel.mjs",
    "src/parser.mjs",
    "src/sarif.mjs",
    "src/index.mjs",
    "test/test_action.mjs"
  ];
  const forbiddenIdris = ["believe_me", "assert_total", "unsafePerformIO", "assert_smaller", "assert_unreachable"];
  for (const rel of srcFiles) {
    const content = readFileSync(path.join(ROOT, rel), "utf8");
    if (rel.endsWith(".idr")) {
      assert.equal(/^\s*--/m.test(content), false, `Comment in ${rel}`);
      for (const tok of forbiddenIdris) {
        assert.equal(content.includes(tok), false, `Forbidden ${tok} in ${rel}`);
      }
    } else {
      assert.equal(/^\s*\/\//m.test(content), false, `Line comment in ${rel}`);
      assert.equal(/\/\*/.test(content), false, `Block comment in ${rel}`);
    }
  }
});
