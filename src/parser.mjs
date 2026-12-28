import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "target", "dist", "build"]);

const API_BIT_PATIENT = 1;
const API_BIT_PROVIDER = 2;
const API_BIT_PAYER_TO_PAYER = 4;
const API_BIT_PRIOR_AUTH = 8;

const GENERIC_DENIAL_PHRASES = new Set([
  "",
  "denied",
  "rejected",
  "not covered",
  "not approved",
  "error"
]);

export function hasPhiLeak(text) {
  const s = String(text || "");
  if (/\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b/.test(s)) {
    return true;
  }
  if (/\b(?:MRN|MBI|SSN|DOB)\s*[:=]\s*[A-Za-z0-9-]{4,}/i.test(s)) {
    return true;
  }
  return false;
}

function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === "\"") {
        if (line[i + 1] === "\"") {
          cur += "\"";
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        cur += ch;
      }
    } else if (ch === "\"") {
      inQuotes = true;
    } else if (ch === ",") {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function normalizeHeader(h) {
  return String(h || "").trim().toLowerCase().replace(/[^a-z0-9]+/g, "_");
}

function decodeOutcomeCode(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "approved" || s === "complete" || s === "certified" || s === "1") return 1;
  if (s === "denied" || s === "error" || s === "not-certified" || s === "2") return 2;
  if (s === "pended" || s === "queued" || s === "pending" || s === "3") return 3;
  if (s === "partial" || s === "modified" || s === "4") return 4;
  return 0;
}

function isUrgentPriority(raw) {
  const s = String(raw || "").trim().toLowerCase();
  return s === "urgent" || s === "stat" || s === "expedited" || s === "1" || s === "true";
}

function computeElapsedMinutes(submittedRaw, decidedRaw, explicitRaw) {
  if (explicitRaw !== undefined && explicitRaw !== null && String(explicitRaw).trim() !== "") {
    const n = Number(explicitRaw);
    return Number.isInteger(n) ? n : -1;
  }
  const t0 = Date.parse(String(submittedRaw || ""));
  const t1 = Date.parse(String(decidedRaw || ""));
  if (!Number.isFinite(t0) || !Number.isFinite(t1)) {
    return -1;
  }
  return Math.ceil((t1 - t0) / 60000);
}

function isSpecificDenialReason(text) {
  const s = String(text || "").trim().toLowerCase();
  if (GENERIC_DENIAL_PHRASES.has(s)) {
    return false;
  }
  return s.length >= 8;
}

function inspectCapabilityStatement(rel, doc) {
  const findings = [];
  const fhirVer = String(doc.fhirVersion || "").trim();
  const r4Ok = /^4\.0(?:\.\d+)?$/.test(fhirVer);
  if (!r4Ok) {
    findings.push({
      ruleId: "CMS001",
      category: "profile",
      severity: "error",
      file: rel,
      line: 1,
      message: `CapabilityStatement declares fhirVersion '${fhirVer || "missing"}'; CMS-0057-F mandates HL7 FHIR R4 (4.0.1).`
    });
  }

  const restList = Array.isArray(doc.rest) ? doc.rest : [];
  let smartAuthOk = false;
  const resourceTypes = new Set();
  const operationNames = new Set();
  const igStrings = [];

  for (const field of [doc.instantiates, doc.implementationGuide]) {
    if (Array.isArray(field)) {
      for (const item of field) {
        igStrings.push(String(item || "").toLowerCase());
      }
    }
  }

  for (const r of restList) {
    const sec = r && r.security;
    if (sec && typeof sec === "object") {
      const secText = JSON.stringify(sec).toLowerCase();
      if (secText.includes("smart-on-fhir") || secText.includes("oauth") || secText.includes("oauth-uris")) {
        smartAuthOk = true;
      }
    }
    for (const res of Array.isArray(r?.resource) ? r.resource : []) {
      if (res?.type) resourceTypes.add(String(res.type));
      if (res?.profile) igStrings.push(String(res.profile).toLowerCase());
      for (const sp of Array.isArray(res?.supportedProfile) ? res.supportedProfile : []) {
        igStrings.push(String(sp).toLowerCase());
      }
      for (const op of Array.isArray(res?.operation) ? res.operation : []) {
        if (op?.name) operationNames.add(String(op.name).toLowerCase());
      }
    }
    for (const op of Array.isArray(r?.operation) ? r.operation : []) {
      if (op?.name) operationNames.add(String(op.name).toLowerCase());
    }
  }

  if (!smartAuthOk) {
    findings.push({
      ruleId: "CMS002",
      category: "profile",
      severity: "error",
      file: rel,
      line: 1,
      message: "CapabilityStatement missing SMART-on-FHIR / OAuth 2.0 security service or oauth-uris extension."
    });
  }

  const igBlob = igStrings.join(" ");
  let apiMask = 0;

  if (
    igBlob.includes("carin-bb") ||
    igBlob.includes("patient-access") ||
    (resourceTypes.has("Patient") && resourceTypes.has("ExplanationOfBenefit"))
  ) {
    apiMask |= API_BIT_PATIENT;
  }
  if (
    igBlob.includes("provider-access") ||
    igBlob.includes("bulk-data") ||
    operationNames.has("export") ||
    (resourceTypes.has("Group") && resourceTypes.has("Patient"))
  ) {
    apiMask |= API_BIT_PROVIDER;
  }
  if (
    igBlob.includes("payer-to-payer") ||
    igBlob.includes("pdex") ||
    operationNames.has("member-match") ||
    operationNames.has("$member-match")
  ) {
    apiMask |= API_BIT_PAYER_TO_PAYER;
  }
  if (
    igBlob.includes("davinci-pas") ||
    igBlob.includes("davinci-crd") ||
    igBlob.includes("davinci-dtr") ||
    operationNames.has("submit") ||
    operationNames.has("$submit") ||
    (resourceTypes.has("Claim") && resourceTypes.has("ClaimResponse"))
  ) {
    apiMask |= API_BIT_PRIOR_AUTH;
  }

  const missing = [];
  if ((apiMask & API_BIT_PATIENT) === 0) missing.push("Patient Access API");
  if ((apiMask & API_BIT_PROVIDER) === 0) missing.push("Provider Access API");
  if ((apiMask & API_BIT_PAYER_TO_PAYER) === 0) missing.push("Payer-to-Payer API");
  if ((apiMask & API_BIT_PRIOR_AUTH) === 0) missing.push("Prior Authorization API (Da Vinci PAS/CRD/DTR)");

  if (missing.length > 0) {
    findings.push({
      ruleId: "CMS003",
      category: "profile",
      severity: "error",
      file: rel,
      line: 1,
      message: `CapabilityStatement missing mandatory Jan 1, 2027 CMS-0057-F APIs: ${missing.join(", ")}.`
    });
  }

  return { r4Ok, smartAuthOk, apiMask, findings };
}

function extractClaimResponses(doc) {
  if (!doc || typeof doc !== "object") return [];
  if (doc.resourceType === "ClaimResponse") {
    return [doc];
  }
  if (doc.resourceType === "Bundle" && Array.isArray(doc.entry)) {
    const out = [];
    for (const e of doc.entry) {
      if (e?.resource?.resourceType === "ClaimResponse") {
        out.push(e.resource);
      }
    }
    return out;
  }
  return [];
}

function inspectClaimResponse(rel, cr, idx) {
  const profiles = Array.isArray(cr?.meta?.profile) ? cr.meta.profile.map((p) => String(p).toLowerCase()) : [];
  const hasPasProfile = profiles.some((p) => p.includes("davinci-pas") || p.includes("davinci-crd") || p.includes("davinci-dtr"));

  const priorityCode =
    cr?.priority?.coding?.[0]?.code ||
    cr?.extension?.find((ex) => String(ex?.url || "").toLowerCase().includes("priority"))?.valueCode ||
    "normal";
  const isUrgent = isUrgentPriority(priorityCode);

  const submittedAt =
    cr?.submittedAt ||
    cr?.extension?.find((ex) => String(ex?.url || "").toLowerCase().includes("submitted"))?.valueDateTime ||
    cr?.requestDate ||
    "";
  const decidedAt = cr?.created || "";
  const elapsedMinutes = computeElapsedMinutes(submittedAt, decidedAt, cr?.elapsedMinutes);

  const outcomeCode = decodeOutcomeCode(cr?.outcome);

  const reasonTexts = [];
  if (typeof cr?.disposition === "string") reasonTexts.push(cr.disposition);
  for (const err of Array.isArray(cr?.error) ? cr.error : []) {
    if (err?.code?.text) reasonTexts.push(String(err.code.text));
    if (err?.code?.coding?.[0]?.display) reasonTexts.push(String(err.code.coding[0].display));
  }
  for (const note of Array.isArray(cr?.processNote) ? cr.processNote : []) {
    if (note?.text) reasonTexts.push(String(note.text));
  }
  for (const item of Array.isArray(cr?.item) ? cr.item : []) {
    for (const adj of Array.isArray(item?.adjudication) ? item.adjudication : []) {
      if (adj?.reason?.text) reasonTexts.push(String(adj.reason.text));
      if (adj?.reason?.coding?.[0]?.display) reasonTexts.push(String(adj.reason.coding[0].display));
    }
  }

  const hasDenialReason = reasonTexts.some((t) => isSpecificDenialReason(t));
  const hasX12Mapping = Boolean(
    (Array.isArray(cr?.identifier) && cr.identifier.length > 0) &&
    (cr?.request?.reference || (Array.isArray(cr?.item) && cr.item.length > 0))
  );
  const freeTextBlob = reasonTexts.join(" ");
  const phiLeak = hasPhiLeak(freeTextBlob);

  return {
    file: rel,
    line: idx + 1,
    id: String(cr?.id || `claim-response-${idx + 1}`),
    isUrgent,
    elapsedMinutes,
    outcomeCode,
    hasDenialReason,
    hasPasProfile,
    hasX12Mapping,
    hasPhiLeak: phiLeak
  };
}

function parsePriorAuthCsv(rel, content) {
  const lines = content.split(/\r?\n/).filter((l) => l.trim() !== "");
  const records = [];
  const findings = [];
  if (lines.length < 2) {
    findings.push({
      ruleId: "CMS006",
      category: "profile",
      severity: "error",
      file: rel,
      line: 1,
      message: "Prior authorization SLA CSV must include header and at least one decision row."
    });
    return { records, findings };
  }
  const headers = parseCsvLine(lines[0]).map(normalizeHeader);
  for (let i = 1; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    if (cols.length !== headers.length) {
      findings.push({
        ruleId: "CMS006",
        category: "profile",
        severity: "error",
        file: rel,
        line: i + 1,
        message: `CSV column count mismatch: expected ${headers.length}, got ${cols.length}.`
      });
      continue;
    }
    const row = {};
    for (let j = 0; j < headers.length; j++) {
      row[headers[j]] = cols[j];
    }
    const reason = row.denial_reason || row.disposition || "";
    const notes = row.notes || "";
    const profileStr = String(row.pas_profile || row.profile || "").toLowerCase();
    const x12 = String(row.x12_278_id || row.x12_mapping || "").trim();
    records.push({
      file: rel,
      line: i + 1,
      id: row.request_id || row.id || `row-${i + 1}`,
      isUrgent: isUrgentPriority(row.priority || row.urgency),
      elapsedMinutes: computeElapsedMinutes(row.submitted_at, row.decided_at, row.elapsed_minutes),
      outcomeCode: decodeOutcomeCode(row.outcome || row.status),
      hasDenialReason: isSpecificDenialReason(reason),
      hasPasProfile: profileStr.includes("davinci-pas") || profileStr.includes("davinci-crd") || profileStr.includes("davinci-dtr") || profileStr === "true" || profileStr === "1",
      hasX12Mapping: x12.length > 0 && x12.toLowerCase() !== "false" && x12 !== "0",
      hasPhiLeak: hasPhiLeak(`${reason} ${notes}`)
    });
  }
  return { records, findings };
}

export function discoverCmsArtifacts(targetPath) {
  const st = statSync(targetPath);
  if (st.isFile()) {
    return [targetPath];
  }
  const files = [];
  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          walk(path.join(dir, entry.name));
        }
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (lower.endsWith(".json") || lower.endsWith(".csv")) {
          if (lower === "package.json" || lower === "package-lock.json") {
            continue;
          }
          files.push(path.join(dir, entry.name));
        }
      }
    }
  }
  walk(targetPath);
  files.sort();
  return files;
}

export function auditCms0057Path(targetPath, kernel, options = {}) {
  const files = discoverCmsArtifacts(targetPath);
  const findings = [];
  let artifactsScanned = 0;
  let decisionsAudited = 0;
  let apiMask = 0;
  let sawCapability = false;
  let r4Ok = false;
  let smartAuthOk = false;
  let slaBreaches = 0;
  let denialReasonErrors = 0;
  let profileErrors = 0;
  let phiLeakErrors = 0;

  for (const f of files) {
    const rel = path.relative(process.cwd(), f) || f;
    const raw = readFileSync(f, "utf8");
    const lower = f.toLowerCase();

    let paRecords = [];

    if (lower.endsWith(".csv")) {
      artifactsScanned++;
      const parsed = parsePriorAuthCsv(rel, raw);
      paRecords = parsed.records;
      for (const fd of parsed.findings) {
        findings.push(fd);
        profileErrors++;
      }
      if (paRecords.length > 0) {
        apiMask |= API_BIT_PRIOR_AUTH;
      }
    } else {
      let doc;
      try {
        doc = JSON.parse(raw);
      } catch {
        artifactsScanned++;
        profileErrors++;
        findings.push({
          ruleId: "CMS006",
          category: "profile",
          severity: "error",
          file: rel,
          line: 1,
          message: "Invalid JSON in FHIR artifact."
        });
        continue;
      }
      const rt = doc?.resourceType;
      if (rt === "CapabilityStatement") {
        artifactsScanned++;
        sawCapability = true;
        const cap = inspectCapabilityStatement(rel, doc);
        r4Ok = r4Ok || cap.r4Ok;
        smartAuthOk = smartAuthOk || cap.smartAuthOk;
        apiMask |= cap.apiMask;
        for (const fd of cap.findings) {
          findings.push(fd);
          profileErrors++;
        }
      } else {
        const crs = extractClaimResponses(doc);
        if (crs.length > 0) {
          artifactsScanned++;
          apiMask |= API_BIT_PRIOR_AUTH;
          paRecords = crs.map((cr, idx) => inspectClaimResponse(rel, cr, idx));
        }
      }
    }

    for (const rec of paRecords) {
      decisionsAudited++;
      const verdict = kernel.evaluatePriorAuthSla({
        isUrgent: rec.isUrgent,
        elapsedMinutes: rec.elapsedMinutes,
        outcomeCode: rec.outcomeCode,
        hasDenialReason: rec.hasDenialReason,
        hasPasProfile: rec.hasPasProfile,
        hasX12Mapping: rec.hasX12Mapping,
        hasPhiLeak: rec.hasPhiLeak
      });
      if (verdict.decision !== "PASS") {
        const r = verdict.reason;
        if (r === "URGENT_72H_SLA_BREACHED" || r === "STANDARD_7D_SLA_BREACHED") {
          slaBreaches++;
          findings.push({
            ruleId: "CMS004",
            category: "sla",
            severity: "error",
            file: rec.file,
            line: rec.line,
            message: `CMS-0057-F SLA breach on ${rec.id} (${verdict.priority}): ${verdict.elapsed_minutes} min > ${verdict.sla_limit_minutes} min limit (+${verdict.sla_overage_minutes} min).`
          });
        } else if (r === "MISSING_SPECIFIC_DENIAL_REASON") {
          denialReasonErrors++;
          findings.push({
            ruleId: "CMS005",
            category: "denial",
            severity: "error",
            file: rec.file,
            line: rec.line,
            message: `Prior authorization denial/partial decision ${rec.id} missing specific statutory denial reason.`
          });
        } else if (r === "PHI_EXPOSURE_IN_FREE_TEXT") {
          phiLeakErrors++;
          findings.push({
            ruleId: "CMS007",
            category: "phi",
            severity: "error",
            file: rec.file,
            line: rec.line,
            message: `Unredacted PHI pattern (SSN/MRN/DOB) detected in free-text field of ${rec.id}.`
          });
        } else {
          profileErrors++;
          findings.push({
            ruleId: "CMS006",
            category: "profile",
            severity: "error",
            file: rec.file,
            line: rec.line,
            message: `Da Vinci PAS / X12 278 conformance error on ${rec.id}: ${r}.`
          });
        }
      }
    }
  }

  const requireAllApis = options.requireAllApis ?? true;
  const effectiveR4Ok = sawCapability ? r4Ok : !requireAllApis;
  const effectiveAuthOk = sawCapability ? smartAuthOk : !requireAllApis;

  const batchVerdict = kernel.evaluateCms0057Batch({
    artifactsScanned,
    apiMask,
    requireAllApis,
    fhirVersionOk: effectiveR4Ok,
    smartAuthOk: effectiveAuthOk,
    slaBreaches,
    denialReasonErrors,
    profileErrors,
    phiLeakErrors,
    maxSlaBreaches: options.maxSlaBreaches ?? 0,
    maxDenialReasonErrors: options.maxDenialReasonErrors ?? 0,
    maxProfileErrors: options.maxProfileErrors ?? 0,
    maxPhiLeakErrors: options.maxPhiLeakErrors ?? 0
  });

  return {
    artifacts_scanned: artifactsScanned,
    decisions_audited: decisionsAudited,
    api_mask: apiMask,
    apis: {
      patient_access: (apiMask & API_BIT_PATIENT) !== 0,
      provider_access: (apiMask & API_BIT_PROVIDER) !== 0,
      payer_to_payer: (apiMask & API_BIT_PAYER_TO_PAYER) !== 0,
      prior_authorization: (apiMask & API_BIT_PRIOR_AUTH) !== 0
    },
    fhir_r4_verified: effectiveR4Ok,
    smart_oauth2_verified: effectiveAuthOk,
    counts: {
      sla_breaches: slaBreaches,
      denial_reason_errors: denialReasonErrors,
      profile_errors: profileErrors,
      phi_leak_errors: phiLeakErrors
    },
    verdict: batchVerdict,
    findings
  };
}
