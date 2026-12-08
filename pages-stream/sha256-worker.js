/* Three-tier FIPS 180-4 SHA-256 engine + Web Worker entrypoint for PeerSkiff:
 *   Tier 1: Native Web Crypto API (`crypto.subtle.digest`, hardware-accelerated in HTTPS/localhost)
 *   Tier 2: Auditable scalar WebAssembly kernel (`sha256.wasm`, works over plain HTTP LAN)
 *   Tier 3: Optimized pure-JS `IncrementalSha256` fallback (works in every WebView)
 * When Web Crypto is unavailable (plain LAN HTTP), the Worker runs a ~5 ms 256 KiB micro-benchmark
 * to auto-select whichever of WASM vs optimized JS is faster on the current device/WebView.
 */

"use strict";

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const HEX_LUT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

function bytesToHex(u8) {
  let out = "";
  for (let i = 0; i < u8.length; i++) {
    out += HEX_LUT[u8[i]];
  }
  return out;
}

function hexToBytes32(hex) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

class IncrementalSha256 {
  constructor() {
    this.h0 = 0x6a09e667 | 0;
    this.h1 = 0xbb67ae85 | 0;
    this.h2 = 0x3c6ef372 | 0;
    this.h3 = 0xa54ff53a | 0;
    this.h4 = 0x510e527f | 0;
    this.h5 = 0x9b05688c | 0;
    this.h6 = 0x1f83d9ab | 0;
    this.h7 = 0x5be0cd19 | 0;

    this.block = new Uint8Array(64);
    this.blockLen = 0;
    this.totalBytes = 0; // JS safe integer up to 9 PB
    this.w = new Int32Array(64);
  }

  _compress(data, offset) {
    const w = this.w;
    const k = K;
    for (let i = 0, j = offset; i < 16; i++, j += 4) {
      w[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }

    let a = this.h0;
    let b = this.h1;
    let c = this.h2;
    let d = this.h3;
    let e = this.h4;
    let f = this.h5;
    let g = this.h6;
    let h = this.h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = g ^ (e & (f ^ g));
      const t1 = (h + S1 + ch + k[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) | (c & (a | b));
      const t2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }

    this.h0 = (this.h0 + a) | 0;
    this.h1 = (this.h1 + b) | 0;
    this.h2 = (this.h2 + c) | 0;
    this.h3 = (this.h3 + d) | 0;
    this.h4 = (this.h4 + e) | 0;
    this.h5 = (this.h5 + f) | 0;
    this.h6 = (this.h6 + g) | 0;
    this.h7 = (this.h7 + h) | 0;
  }

  update(bytes) {
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let offset = 0;
    const len = data.length;
    this.totalBytes += len;

    if (this.blockLen > 0) {
      const need = 64 - this.blockLen;
      if (len < need) {
        this.block.set(data, this.blockLen);
        this.blockLen += len;
        return this;
      }
      this.block.set(data.subarray(0, need), this.blockLen);
      this._compress(this.block, 0);
      this.blockLen = 0;
      offset = need;
    }

    while (offset + 64 <= len) {
      this._compress(data, offset);
      offset += 64;
    }

    if (offset < len) {
      this.block.set(data.subarray(offset), 0);
      this.blockLen = len - offset;
    }
    return this;
  }

  digestHex() {
    const bitLen = this.totalBytes * 8;
    const hiBits = Math.floor(bitLen / 0x100000000) >>> 0;
    const loBits = bitLen >>> 0;

    this.block[this.blockLen++] = 0x80;
    if (this.blockLen > 56) {
      this.block.fill(0, this.blockLen, 64);
      this._compress(this.block, 0);
      this.blockLen = 0;
    }
    this.block.fill(0, this.blockLen, 56);

    const view = new DataView(this.block.buffer);
    view.setUint32(56, hiBits, false);
    view.setUint32(60, loBits, false);
    this._compress(this.block, 0);

    const out = [
      this.h0 >>> 0,
      this.h1 >>> 0,
      this.h2 >>> 0,
      this.h3 >>> 0,
      this.h4 >>> 0,
      this.h5 >>> 0,
      this.h6 >>> 0,
      this.h7 >>> 0,
    ];
    return out.map((v) => v.toString(16).padStart(8, "0")).join("");
  }
}

function sha256Bytes(bytes) {
  return new IncrementalSha256().update(bytes).digestHex();
}

function sha256String(str) {
  const bytes = new TextEncoder().encode(str);
  return sha256Bytes(bytes);
}

function computeChunkRootV1(size, chunkSize, chunkHexList) {
  const numChunks = chunkHexList.length;
  const header = new TextEncoder().encode(
    `PEERSKIFF-CHUNK-PROOF-V1|${size}|${chunkSize}|${numChunks}|`
  );
  const h = new IncrementalSha256();
  h.update(header);
  for (let i = 0; i < numChunks; i++) {
    h.update(hexToBytes32(chunkHexList[i]));
  }
  return h.digestHex();
}

// ------------------------------------------------------------------
// Web Worker runtime: 3-tier engine (Web Crypto -> WASM -> Optimized JS)
// ------------------------------------------------------------------
if (typeof self !== "undefined" && typeof self.postMessage === "function" && typeof window === "undefined") {
  const WASM_DATA_OFF = 1024;
  const WASM_MAX_FEED = 250 * 1024; // 4000 blocks (multiple of 64) within 256 KiB linear memory
  const MAX_NATIVE_FILE_BYTES = 16 * 1024 * 1024;

  let backendPromise = null;
  let streamingWasmPromise = null;
  let activeBackend = "js"; // "webcrypto" | "wasm" | "js"
  let wasmCtx = null; // { memory, init, compress, u8, u32, dv }

  const streams = new Map();
  const cancelledJobs = new Set();

  function wasmHashBytes(bytes) {
    const { init, compress, u8, u32, memory } = wasmCtx;
    init();
    const len = bytes.length;
    let off = 0;
    while (off + 64 <= len) {
      const avail = len - off;
      const take = Math.min(WASM_MAX_FEED, avail - (avail % 64));
      u8.set(bytes.subarray(off, off + take), WASM_DATA_OFF);
      compress(WASM_DATA_OFF, take >>> 6);
      off += take;
    }
    const rem = len - off;
    u8.fill(0, WASM_DATA_OFF, WASM_DATA_OFF + 128);
    if (rem > 0) u8.set(bytes.subarray(off), WASM_DATA_OFF);
    u8[WASM_DATA_OFF + rem] = 0x80;
    const padBlocks = rem >= 56 ? 2 : 1;
    const totalPad = padBlocks * 64;
    const bitLen = len * 8;
    const dv = new DataView(memory.buffer, WASM_DATA_OFF, totalPad);
    dv.setUint32(totalPad - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);
    dv.setUint32(totalPad - 4, bitLen >>> 0, false);
    compress(WASM_DATA_OFF, padBlocks);
    let hex = "";
    for (let i = 0; i < 8; i++) {
      hex += (u32[i] >>> 0).toString(16).padStart(8, "0");
    }
    return hex;
  }

  class WasmIncrementalSha256 {
    constructor(ctx) {
      this.ctx = ctx;
      this.state = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
      ]);
      this.block = new Uint8Array(64);
      this.blockLen = 0;
      this.totalBytes = 0;
    }

    update(bytes) {
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      const len = data.length;
      if (len === 0) return this;
      const { u8, u32, compress } = this.ctx;
      u32.set(this.state, 0);
      this.totalBytes += len;
      let off = 0;

      if (this.blockLen > 0) {
        const need = 64 - this.blockLen;
        if (len < need) {
          this.block.set(data, this.blockLen);
          this.blockLen += len;
          return this;
        }
        this.block.set(data.subarray(0, need), this.blockLen);
        u8.set(this.block, WASM_DATA_OFF);
        compress(WASM_DATA_OFF, 1);
        this.blockLen = 0;
        off = need;
      }

      while (off + 64 <= len) {
        const avail = len - off;
        const take = Math.min(WASM_MAX_FEED, avail - (avail % 64));
        u8.set(data.subarray(off, off + take), WASM_DATA_OFF);
        compress(WASM_DATA_OFF, take >>> 6);
        off += take;
      }

      if (off < len) {
        this.block.set(data.subarray(off), 0);
        this.blockLen = len - off;
      }
      this.state.set(u32.subarray(0, 8));
      return this;
    }

    digestHex() {
      const { u8, u32, compress, memory } = this.ctx;
      u32.set(this.state, 0);
      u8.fill(0, WASM_DATA_OFF, WASM_DATA_OFF + 128);
      if (this.blockLen > 0) {
        u8.set(this.block.subarray(0, this.blockLen), WASM_DATA_OFF);
      }
      u8[WASM_DATA_OFF + this.blockLen] = 0x80;
      const padBlocks = this.blockLen >= 56 ? 2 : 1;
      const totalPad = padBlocks * 64;
      const bitLen = this.totalBytes * 8;
      const dv = new DataView(memory.buffer, WASM_DATA_OFF, totalPad);
      dv.setUint32(totalPad - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);
      dv.setUint32(totalPad - 4, bitLen >>> 0, false);
      compress(WASM_DATA_OFF, padBlocks);
      let hex = "";
      for (let i = 0; i < 8; i++) {
        hex += (u32[i] >>> 0).toString(16).padStart(8, "0");
      }
      return hex;
    }
  }

  async function tryInitWasm() {
    if (typeof WebAssembly === "undefined" || typeof fetch !== "function") {
      return null;
    }
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timeout = controller && setTimeout(() => controller.abort(), 5000);
    try {
      const wasmUrl = new URL("./sha256.wasm", self.location.href).toString();
      const resp = await fetch(wasmUrl, controller ? { signal: controller.signal } : undefined);
      if (!resp.ok) return null;
      const raw = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(raw);
      const { memory, init, compress } = instance.exports || {};
      if (!memory || typeof init !== "function" || typeof compress !== "function") {
        return null;
      }
      const ctx = {
        memory,
        init,
        compress,
        u8: new Uint8Array(memory.buffer),
        u32: new Uint32Array(memory.buffer),
      };
      wasmCtx = ctx;

      // Strict NIST & multi-block self-test before ever trusting WASM output!
      const hEmpty = wasmHashBytes(new Uint8Array(0));
      const hAbc = wasmHashBytes(new TextEncoder().encode("abc"));
      const multi = new Uint8Array(130);
      for (let i = 0; i < multi.length; i++) multi[i] = (i * 37 + 11) & 0xff;
      const hMultiWasm = wasmHashBytes(multi);
      const hMultiJs = sha256Bytes(multi);
      if (
        hEmpty !== "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ||
        hAbc !== "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ||
        hMultiWasm !== hMultiJs
      ) {
        wasmCtx = null;
        return null;
      }
      return ctx;
    } catch {
      wasmCtx = null;
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }

  async function ensureBackend() {
    if (backendPromise) return backendPromise;
    backendPromise = (async () => {
      // Tier 1: Native Web Crypto (available in HTTPS / localhost)
      try {
        if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function") {
          const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(0));
          const hex = bytesToHex(new Uint8Array(digest));
          if (hex === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
            activeBackend = "webcrypto";
            // Still try initializing WASM quietly for streaming full-file fallback if needed
            streamingWasmPromise = tryInitWasm();
            return activeBackend;
          }
        }
      } catch {}

      // Tier 2 vs Tier 3: Load WASM and run a quick 256 KiB micro-benchmark so we pick what's truly faster here
      const ctx = await tryInitWasm();
      if (ctx) {
        try {
          const warm = new Uint8Array(64 * 1024);
          wasmHashBytes(warm);
          sha256Bytes(warm);

          const probe = new Uint8Array(256 * 1024);
          for (let i = 0; i < probe.length; i += 4096) probe[i] = i & 0xff;

          const t0 = performance.now();
          wasmHashBytes(probe);
          const tWasm = performance.now() - t0;

          const t1 = performance.now();
          sha256Bytes(probe);
          const tJs = performance.now() - t1;

          activeBackend = tWasm <= tJs * 1.05 ? "wasm" : "js";
        } catch {
          activeBackend = "wasm";
        }
        return activeBackend;
      }

      activeBackend = "js";
      return activeBackend;
    })();
    return backendPromise;
  }

  async function hashBytesFast(bytes) {
    await ensureBackend();
    if (activeBackend === "webcrypto") {
      try {
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        return bytesToHex(new Uint8Array(digest));
      } catch {
        // Fall through cleanly if subtle rejects unexpectedly
      }
    }
    if (activeBackend === "wasm" && wasmCtx) {
      return wasmHashBytes(bytes);
    }
    return sha256Bytes(bytes);
  }

  async function createStreamingHasher() {
    await ensureBackend();
    if (streamingWasmPromise) await streamingWasmPromise;
    if (wasmCtx && (activeBackend === "wasm" || activeBackend === "webcrypto")) {
      return new WasmIncrementalSha256(wasmCtx);
    }
    return new IncrementalSha256();
  }

  async function readSliceInWorker(blob) {
    if (blob && typeof blob.arrayBuffer === "function") {
      return blob.arrayBuffer();
    }
    if (typeof FileReaderSync !== "undefined") {
      return new FileReaderSync().readAsArrayBuffer(blob);
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error || new Error("Worker 读取文件切片失败"));
      reader.readAsArrayBuffer(blob);
    });
  }

  self.onmessage = async (event) => {
    const msg = event.data || {};
    const { id, type } = msg;
    try {
      if (type === "cancel_job") {
        if (msg.targetId !== undefined && msg.targetId !== null) {
          cancelledJobs.add(msg.targetId);
        }
        return;
      }
      if (type === "get_backend") {
        const b = await ensureBackend();
        self.postMessage({ id, type: "result", sha256: b, backend: b });
        return;
      }
      if (type === "hash_buffer") {
        const ab = msg.buffer;
        const hash = await hashBytesFast(new Uint8Array(ab));
        if (msg.returnBuffer) {
          self.postMessage({ id, type: "result", sha256: hash, buffer: ab, backend: activeBackend }, [ab]);
        } else {
          self.postMessage({ id, type: "result", sha256: hash, backend: activeBackend });
        }
        return;
      }
      if (type === "hash_string") {
        const hash = sha256String(String(msg.text || ""));
        self.postMessage({ id, type: "result", sha256: hash });
        return;
      }
      if (type === "hash_file_chunks") {
        await ensureBackend();
        const file = msg.file;
        const chunkSize = Number(msg.chunkSize) || 2 * 1024 * 1024;
        const batchSize = Math.max(1, Math.min(64, Number(msg.batchSize) || 8));
        const totalSize = Number(file.size || 0);
        let indices = Array.isArray(msg.indices) ? msg.indices : null;
        const startIndex = Number(msg.startIndex || 0);
        const endIndex = Number(msg.endIndex || 0);
        const totalCount = indices ? indices.length : Math.max(0, endIndex - startIndex);

        let batch = [];
        let doneCount = 0;
        for (let pos = 0; pos < totalCount; pos++) {
          if (cancelledJobs.has(id)) {
            cancelledJobs.delete(id);
            self.postMessage({ id, type: "result", sha256: "cancelled", cancelled: true, backend: activeBackend });
            return;
          }
          const idx = indices ? Number(indices[pos]) : startIndex + pos;
          const off = idx * chunkSize;
          const end = Math.min(totalSize, off + chunkSize);
          const ab = await readSliceInWorker(file.slice(off, end));
          const sha256 = await hashBytesFast(new Uint8Array(ab));
          batch.push({ index: idx, sha256 });
          doneCount++;
          if (batch.length >= batchSize || doneCount >= totalCount) {
            self.postMessage({
              id,
              type: "chunk_batch",
              chunks: batch,
              doneCount,
              totalCount,
              backend: activeBackend,
            });
            batch = [];
          }
        }
        cancelledJobs.delete(id);
        self.postMessage({ id, type: "result", sha256: "ok", doneCount, totalCount, backend: activeBackend });
        return;
      }
      if (type === "hash_file_chunk_root") {
        await ensureBackend();
        const file = msg.file;
        const chunkSize = Number(msg.chunkSize) || 2 * 1024 * 1024;
        const total = Number(file.size || 0);
        const chunkHexList = [];
        let offset = 0;
        let lastReport = 0;
        while (offset < total) {
          if (cancelledJobs.has(id)) {
            cancelledJobs.delete(id);
            self.postMessage({ id, type: "error", message: "cancelled" });
            return;
          }
          const end = Math.min(total, offset + chunkSize);
          const ab = await readSliceInWorker(file.slice(offset, end));
          const hex = await hashBytesFast(new Uint8Array(ab));
          chunkHexList.push(hex);
          offset = end;
          const now = Date.now();
          if (now - lastReport >= 200 || offset >= total) {
            lastReport = now;
            self.postMessage({ id, type: "progress", loaded: offset, total });
          }
        }
        cancelledJobs.delete(id);
        const rootHex = computeChunkRootV1(total, chunkSize, chunkHexList);
        self.postMessage({ id, type: "result", sha256: rootHex, backend: activeBackend });
        return;
      }
      if (type === "stream_start") {
        streams.set(String(msg.streamId), await createStreamingHasher());
        self.postMessage({ id, type: "result", sha256: "" });
        return;
      }
      if (type === "stream_chunk") {
        const bytes = new Uint8Array(msg.buffer);
        const h = streams.get(String(msg.streamId));
        if (!h) throw new Error("SHA-256 stream is closed");
        const chunkSha = await hashBytesFast(bytes);
        h.update(bytes);
        self.postMessage({ id, type: "result", sha256: chunkSha });
        return;
      }
      if (type === "stream_finish") {
        const sid = String(msg.streamId);
        const h = streams.get(sid);
        streams.delete(sid);
        const sha256 = h ? h.digestHex() : "";
        self.postMessage({ id, type: "result", sha256 });
        return;
      }
      if (type === "stream_abort") {
        streams.delete(String(msg.streamId));
        self.postMessage({ id, type: "result", sha256: "" });
        return;
      }
      if (type === "hash_file") {
        await ensureBackend();
        const file = msg.file;
        const total = file.size;
        // Web Crypto is one-shot. Cap its memory use and stream larger files through WASM.
        if (activeBackend === "webcrypto" && total <= MAX_NATIVE_FILE_BYTES) {
          const buffer = await readSliceInWorker(file);
          const hash = await crypto.subtle.digest("SHA-256", buffer).catch(() => null);
          if (cancelledJobs.delete(id)) throw new Error("cancelled");
          if (hash) {
            self.postMessage({ id, type: "progress", loaded: total, total });
            self.postMessage({ id, type: "result", sha256: bytesToHex(new Uint8Array(hash)), backend: "webcrypto" });
            return;
          }
        }
        const sliceSize = msg.sliceSize || 2 * 1024 * 1024;
        const hasher = await createStreamingHasher();
        let offset = 0;
        let lastReport = 0;

        while (offset < total) {
          if (cancelledJobs.has(id)) {
            cancelledJobs.delete(id);
            self.postMessage({ id, type: "error", message: "cancelled" });
            return;
          }
          const end = Math.min(total, offset + sliceSize);
          const buf = await readSliceInWorker(file.slice(offset, end));
          hasher.update(new Uint8Array(buf));
          offset = end;
          const now = Date.now();
          if (now - lastReport >= 200 || offset >= total) {
            lastReport = now;
            self.postMessage({ id, type: "progress", loaded: offset, total });
          }
        }
        cancelledJobs.delete(id);
        const sha256 = hasher.digestHex();
        const backend = hasher instanceof WasmIncrementalSha256 ? "wasm" : "js";
        self.postMessage({ id, type: "result", sha256, backend });
        return;
      }
      throw new Error(`Unknown worker action: ${type}`);
    } catch (err) {
      cancelledJobs.delete(id);
      self.postMessage({ id, type: "error", message: String(err && err.message ? err.message : err) });
    }
  };
}

if (typeof window !== "undefined") {
  window.IncrementalSha256 = IncrementalSha256;
  window.sha256Bytes = sha256Bytes;
  window.sha256String = sha256String;
  window.computeChunkRootV1 = computeChunkRootV1;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { IncrementalSha256, sha256Bytes, sha256String, computeChunkRootV1 };
}
