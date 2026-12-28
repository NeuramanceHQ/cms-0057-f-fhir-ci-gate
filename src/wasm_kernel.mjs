import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WASM_PATH = path.resolve(HERE, "../wasm/cms0057_kernel.wasm");

const METHOD_EVALUATE_BATCH = 0;
const METHOD_EVALUATE_PRIOR_AUTH = 1;

export function loadCms0057Kernel(wasmPath = DEFAULT_WASM_PATH) {
  const bytes = readFileSync(wasmPath);
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`Expected 0 Wasm imports, got ${imports.length}`);
  }
  const sections = WebAssembly.Module.customSections(mod, "idris2ts");
  if (sections.length !== 1) {
    throw new Error(`Expected 1 idris2ts section, got ${sections.length}`);
  }
  const api = new WebAssembly.Instance(mod).exports;
  const utf8 = new TextDecoder("utf-8", { fatal: true });

  function invoke(methodId, payload) {
    const h = api.begin(methodId, BigInt(payload.length));
    if (h < 0) {
      throw new Error(`Wasm begin failed for method ${methodId}: ${h}`);
    }
    try {
      const at = api.input(h);
      new Uint8Array(api.memory.buffer, Number(at), payload.length).set(payload);
      const status = api.run(h);
      if (status !== 0) {
        throw new Error(`Wasm run failed for method ${methodId}: ${status}`);
      }
      const out = api.output(h);
      const size = api.length(h);
      const raw = new Uint8Array(api.memory.buffer, Number(out), Number(size)).slice();
      const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      const strLen = view.getUint32(0, true);
      return JSON.parse(utf8.decode(raw.subarray(4, 4 + strLen)));
    } finally {
      api.end(h);
    }
  }

  function evaluatePriorAuthSla({
    isUrgent,
    elapsedMinutes,
    outcomeCode,
    hasDenialReason,
    hasPasProfile,
    hasX12Mapping,
    hasPhiLeak
  }) {
    const buf = new ArrayBuffer(14);
    const v = new DataView(buf);
    v.setUint8(0, isUrgent ? 1 : 0);
    v.setBigInt64(1, BigInt(elapsedMinutes), true);
    v.setUint8(9, outcomeCode & 0xff);
    v.setUint8(10, hasDenialReason ? 1 : 0);
    v.setUint8(11, hasPasProfile ? 1 : 0);
    v.setUint8(12, hasX12Mapping ? 1 : 0);
    v.setUint8(13, hasPhiLeak ? 1 : 0);
    return invoke(METHOD_EVALUATE_PRIOR_AUTH, new Uint8Array(buf));
  }

  function evaluateCms0057Batch({
    artifactsScanned,
    apiMask,
    requireAllApis,
    fhirVersionOk,
    smartAuthOk,
    slaBreaches,
    denialReasonErrors,
    profileErrors,
    phiLeakErrors,
    maxSlaBreaches,
    maxDenialReasonErrors,
    maxProfileErrors,
    maxPhiLeakErrors
  }) {
    const buf = new ArrayBuffer(40);
    const v = new DataView(buf);
    v.setUint32(0, artifactsScanned >>> 0, true);
    v.setUint8(4, apiMask & 0xff);
    v.setUint8(5, requireAllApis ? 1 : 0);
    v.setUint8(6, fhirVersionOk ? 1 : 0);
    v.setUint8(7, smartAuthOk ? 1 : 0);
    v.setUint32(8, slaBreaches >>> 0, true);
    v.setUint32(12, denialReasonErrors >>> 0, true);
    v.setUint32(16, profileErrors >>> 0, true);
    v.setUint32(20, phiLeakErrors >>> 0, true);
    v.setUint32(24, maxSlaBreaches >>> 0, true);
    v.setUint32(28, maxDenialReasonErrors >>> 0, true);
    v.setUint32(32, maxProfileErrors >>> 0, true);
    v.setUint32(36, maxPhiLeakErrors >>> 0, true);
    return invoke(METHOD_EVALUATE_BATCH, new Uint8Array(buf));
  }

  function memoryPages() {
    return Number(api.memory.grow(0n));
  }

  return {
    meta: {
      wasm_path: wasmPath,
      wasm_bytes: bytes.length,
      sha256,
      imports: imports.length,
      idrc_section_bytes: sections[0].byteLength
    },
    evaluatePriorAuthSla,
    evaluateCms0057Batch,
    memoryPages
  };
}
