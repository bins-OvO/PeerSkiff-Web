/* PeerSkiff WebRTC DataChannel Wire Protocol, Adaptive Receive Storage, Backpressure & Diagnostics Engine.
 *
 * Wire-compatible with peerskiff/webrtc_transport.py (protocol v2):
 * - Single ordered DataChannel: "landrop-v2", binaryType = "arraybuffer"
 * - Binary frame header: 28 bytes (!4sI8sQI) magic "LDWF" + file_idx + 8-byte tid_prefix + uint64 offset + payload_len
 * - Single-in-flight chunk_commit / chunk_ack flow control + SCTP bufferedAmount high/low watermarks
 * - Mandatory fingerprint verification gate (connGen-bound) + incoming transfer consent gate
 * - Three-tier adaptive receive sink: FSAA direct disk -> OPFS streaming (writable or Safari sync-worker) -> bounded Blob
 * - Live RTCPeerConnection.getStats() diagnostics distinguishing P2P Direct vs TURN Relay
 */

"use strict";

(function (root, factory) {
  if (typeof module !== "undefined" && module.exports) {
    const cryptoMod = require("./webrtc-crypto.js");
    const shaMod = require("./sha256-worker.js");
    module.exports = factory(cryptoMod, shaMod);
  } else {
    root.LanDropWebRTC = factory(root.LanDropCrypto, {
      IncrementalSha256: root.IncrementalSha256,
      sha256Bytes: root.sha256Bytes,
      sha256String: root.sha256String,
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (cryptoMod, shaMod) {
  const DATACHANNEL_LABEL = "landrop-v2";
  const FRAME_MAGIC = new Uint8Array([0x4c, 0x44, 0x57, 0x46]); // "LDWF"
  const FRAME_HEADER_SIZE = 28;
  const FRAME_PAYLOAD_SIZE = 32 * 1024; // 32 KiB max payload per SCTP frame
  const LEGACY_RTC_DISK_CHUNK_SIZE = 1024 * 1024;
  const RTC_DISK_CHUNK_SIZE = 2 * 1024 * 1024; // Opt in through init_ack; legacy peers keep 1 MiB
  const MAX_RX_CHUNK_BUFFER = 4 * 1024 * 1024;
  const MAX_TOTAL_RX_BUFFER_BYTES = 10 * 1024 * 1024; // Four active commits plus queued frame headers
  const MAX_ACTIVE_RX_TRANSFERS = 4;
  const MAX_PENDING_RX_CONTROL = 24;
  const MAX_CONTROL_MSG_BYTES = 128 * 1024;
  const DEFAULT_REMOTE_MAX_MSG_BYTES = 64 * 1024;
  const MIN_PROTOCOL_MAX_MSG_BYTES = 1024;
  const DC_HIGH_WATERMARK = 512 * 1024;
  const DC_LOW_WATERMARK = 256 * 1024;
  const ICE_GATHER_TIMEOUT_MS = 12000;
  const MAX_ROOM_RESPONSE_BYTES = 64 * 1024;

  // Bounded memory fallback caps (protects mobile browser tabs from OOM when OPFS/FSAA unavailable)
  const MAX_MEMORY_FILE_BYTES = 128 * 1024 * 1024; // 128 MiB per file
  const MAX_MEMORY_TOTAL_BYTES = 200 * 1024 * 1024; // 200 MiB total across active + retained memory blobs

  const STUN_PRESETS = [
    { label: "小米 STUN（国内推荐）", url: "stun:stun.miwifi.com:3478" },
    { label: "B 站 STUN（国内备用）", url: "stun:stun.chat.bilibili.com:3478" },
    { label: "Cloudflare STUN（全球）", url: "stun:stun.cloudflare.com:3478" },
    { label: "Google STUN（海外）", url: "stun:stun.l.google.com:19302" },
    { label: "仅本机/局域网（不使用 STUN）", url: "" },
  ];

  const OPFS_SUBDIR = "landrop_rx_tmp";

  async function sha256ChunkHex(bytes) {
    if (typeof crypto !== "undefined" && crypto.subtle) {
      try {
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        return cryptoMod.bytesToHex(new Uint8Array(digest));
      } catch {}
    }
    return cryptoMod.sha256HexBytes(bytes);
  }

  class WebRTCProtocolError extends Error {
    constructor(message, stage = "webrtc_error") {
      super(message);
      this.name = "WebRTCProtocolError";
      this.stage = stage;
    }
  }

  // ------------------------------------------------------------------
  // Binary Frame Codec (!4sI8sQI)
  // ------------------------------------------------------------------

  function encodeBinaryFrame(fileIdx, tidPrefixBytes, offset, payloadBytes) {
    if (!(tidPrefixBytes instanceof Uint8Array) || tidPrefixBytes.length !== 8) {
      throw new WebRTCProtocolError("tidPrefix 必须为 8 字节", "invalid_frame");
    }
    const payload = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
    const frame = new Uint8Array(FRAME_HEADER_SIZE + payload.length);
    frame.set(FRAME_MAGIC, 0);
    const view = new DataView(frame.buffer);
    view.setUint32(4, fileIdx >>> 0, false);
    frame.set(tidPrefixBytes, 8);
    view.setBigUint64(16, BigInt(offset), false);
    view.setUint32(24, payload.length >>> 0, false);
    frame.set(payload, FRAME_HEADER_SIZE);
    return frame;
  }

  function decodeBinaryFrame(input) {
    const frame = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (frame.length < FRAME_HEADER_SIZE) return null;
    if (
      frame[0] !== FRAME_MAGIC[0] ||
      frame[1] !== FRAME_MAGIC[1] ||
      frame[2] !== FRAME_MAGIC[2] ||
      frame[3] !== FRAME_MAGIC[3]
    ) {
      return null;
    }
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const fileIdx = view.getUint32(4, false);
    const tidPrefix = frame.subarray(8, 16);
    const offsetBig = view.getBigUint64(16, false);
    if (offsetBig > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    const payloadLen = view.getUint32(24, false);
    if (payloadLen !== frame.length - FRAME_HEADER_SIZE) return null;
    return {
      fileIdx,
      tidPrefix,
      tidPrefixHex: cryptoMod.bytesToHex(tidPrefix),
      offset: Number(offsetBig),
      payloadLen,
      payload: frame.subarray(FRAME_HEADER_SIZE),
    };
  }

  // ------------------------------------------------------------------
  // Path Sanitizer & Sliding-Window SpeedMeter (3s window)
  // ------------------------------------------------------------------

  function sanitizeRelPath(relPath) {
    const raw = String(relPath || "").replace(/\\/g, "/");
    const parts = raw
      .split("/")
      .map((p) => p.replace(/[\x00-\x1f]/g, "").trim())
      .filter((p) => p && p !== "." && p !== "..");
    return parts.length ? parts.join("/") : "received_file.bin";
  }

  function basenameFromRel(relPath) {
    const clean = sanitizeRelPath(relPath);
    const idx = clean.lastIndexOf("/");
    return idx >= 0 ? clean.slice(idx + 1) : clean;
  }

  class SpeedMeter {
    constructor(windowMs = 3000) {
      this.windowMs = windowMs;
      this.samples = [];
    }

    reset() {
      this.samples = [];
    }

    record(bytesTotal, nowMs = Date.now()) {
      this.samples.push([nowMs, bytesTotal]);
      const cutoff = nowMs - this.windowMs;
      while (this.samples.length > 2 && this.samples[0][0] < cutoff) {
        this.samples.shift();
      }
      if (this.samples.length < 2) return 0;
      const dtSec = (this.samples[this.samples.length - 1][0] - this.samples[0][0]) / 1000;
      if (dtSec <= 0.05) return 0;
      const dBytes = this.samples[this.samples.length - 1][1] - this.samples[0][1];
      return Math.max(0, dBytes / dtSec);
    }

    estimateEta(remainingBytes, speedBps) {
      if (remainingBytes <= 0) return 0;
      if (!speedBps || speedBps <= 1) return null;
      return remainingBytes / speedBps;
    }
  }

  // ------------------------------------------------------------------
  // Browser-side Trusted Peer Store (IndexedDB)
  // ------------------------------------------------------------------

  const TRUST_DB_NAME = "landrop_webrtc_trust_v1";
  const TRUST_STORE = "trusted_peers";

  function openTrustDB() {
    if (typeof indexedDB === "undefined") return Promise.resolve(null);
    return new Promise((resolve) => {
      try {
        const req = indexedDB.open(TRUST_DB_NAME, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(TRUST_STORE)) {
            db.createObjectStore(TRUST_STORE, { keyPath: "peer_device_id" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  }

  class BrowserTrustStore {
    constructor() {
      this._mem = new Map();
    }

    async get(peerDeviceId) {
      const db = await openTrustDB();
      if (!db) return this._mem.get(peerDeviceId) || null;
      return new Promise((resolve) => {
        try {
          const tx = db.transaction(TRUST_STORE, "readonly");
          const req = tx.objectStore(TRUST_STORE).get(peerDeviceId);
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => resolve(this._mem.get(peerDeviceId) || null);
        } catch {
          resolve(this._mem.get(peerDeviceId) || null);
        }
      });
    }

    async listActive() {
      const db = await openTrustDB();
      if (!db) {
        return Array.from(this._mem.values()).filter((p) => !p.revoked_at);
      }
      return new Promise((resolve) => {
        try {
          const tx = db.transaction(TRUST_STORE, "readonly");
          const req = tx.objectStore(TRUST_STORE).getAll();
          req.onsuccess = () =>
            resolve((req.result || []).filter((p) => !p.revoked_at).sort((a, b) => (b.paired_at || 0) - (a.paired_at || 0)));
          req.onerror = () => resolve([]);
        } catch {
          resolve([]);
        }
      });
    }

    async upsert({ peerDeviceId, peerName, platform, publicKeyB64, fingerprint }) {
      const rec = {
        peer_device_id: peerDeviceId,
        peer_name: peerName || peerDeviceId,
        platform: platform || "Unknown",
        public_key_b64: publicKeyB64,
        fingerprint: fingerprint || cryptoMod.publicKeyFingerprint(publicKeyB64),
        paired_at: Date.now(),
        revoked_at: null,
      };
      this._mem.set(peerDeviceId, rec);
      const db = await openTrustDB();
      if (!db) return rec;
      return new Promise((resolve) => {
        try {
          const tx = db.transaction(TRUST_STORE, "readwrite");
          tx.objectStore(TRUST_STORE).put(rec);
          tx.oncomplete = () => resolve(rec);
          tx.onerror = () => resolve(rec);
        } catch {
          resolve(rec);
        }
      });
    }

    async revoke(peerDeviceId) {
      const cur = await this.get(peerDeviceId);
      if (!cur) return false;
      cur.revoked_at = Date.now();
      this._mem.set(peerDeviceId, cur);
      const db = await openTrustDB();
      if (!db) return true;
      return new Promise((resolve) => {
        try {
          const tx = db.transaction(TRUST_STORE, "readwrite");
          tx.objectStore(TRUST_STORE).put(cur);
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => resolve(false);
        } catch {
          resolve(false);
        }
      });
    }
  }

  // ------------------------------------------------------------------
  // Three-Tier Adaptive Receive Storage (FSAA -> OPFS -> Bounded Memory)
  // ------------------------------------------------------------------

  class OpfsSyncWorkerClient {
    constructor(workerUrl) {
      this._workerUrl = workerUrl;
      this._worker = null;
      this._reqSeq = 1;
      this._pending = new Map();
    }

    _ensureWorker() {
      if (this._worker) return this._worker;
      const w = new Worker(this._workerUrl);
      w.onmessage = (e) => {
        const msg = e.data || {};
        const p = this._pending.get(msg.reqId);
        if (!p) return;
        this._pending.delete(msg.reqId);
        if (msg.ok) p.resolve(msg);
        else p.reject(new Error(msg.error || "OPFS Worker error"));
      };
      w.onerror = (err) => {
        for (const p of this._pending.values()) {
          p.reject(new Error((err && err.message) || "OPFS Worker failed"));
        }
        this._pending.clear();
        this._worker = null;
      };
      this._worker = w;
      return w;
    }

    call(payload, transfer = []) {
      const w = this._ensureWorker();
      const reqId = this._reqSeq++;
      return new Promise((resolve, reject) => {
        this._pending.set(reqId, { resolve, reject });
        w.postMessage({ ...payload, reqId }, transfer);
      });
    }

    terminate() {
      if (this._worker) {
        try {
          this._worker.terminate();
        } catch {}
        this._worker = null;
      }
      this._pending.clear();
    }
  }

  class AdaptiveReceiveStorage {
    constructor({ opfsWorkerUrl = null, maxMemoryFileBytes = MAX_MEMORY_FILE_BYTES, maxMemoryTotalBytes = MAX_MEMORY_TOTAL_BYTES } = {}) {
      this._opfsWorkerUrl = opfsWorkerUrl;
      this._syncWorker = null;
      this.maxMemoryFileBytes = maxMemoryFileBytes;
      this.maxMemoryTotalBytes = maxMemoryTotalBytes;
      this.capabilities = {
        fsaa: false,
        opfsMode: "none", // "writable" | "sync-worker" | "none"
        defaultTier: "memory", // "opfs" | "memory"
      };
      this._memoryReservedBytes = 0;
      this._memoryRetained = new Map(); // id -> { size, objectUrl }
      this._tabId = cryptoMod.randomHex(4);
    }

    async probe() {
      this.capabilities.fsaa =
        typeof window !== "undefined" && typeof window.showSaveFilePicker === "function";

      this.capabilities.opfsMode = "none";
      if (
        typeof navigator !== "undefined" &&
        navigator.storage &&
        typeof navigator.storage.getDirectory === "function"
      ) {
        // 1. Try main-thread createWritable() (Chrome / Edge / Firefox / Safari 26+)
        try {
          const root = await navigator.storage.getDirectory();
          const dir = await root.getDirectoryHandle(OPFS_SUBDIR, { create: true });
          const testName = `_probe_${Date.now()}_${Math.random().toString(16).slice(2)}.tmp`;
          const fh = await dir.getFileHandle(testName, { create: true });
          if (typeof fh.createWritable === "function") {
            const w = await fh.createWritable();
            await w.write(new Uint8Array([1, 2, 3, 4]));
            await w.close();
            this.capabilities.opfsMode = "writable";
          }
          try {
            await dir.removeEntry(testName);
          } catch {}
        } catch {
          this.capabilities.opfsMode = "none";
        }

        // 2. Fallback probe: Worker createSyncAccessHandle() (iOS/macOS Safari 15.2+)
        if (this.capabilities.opfsMode === "none" && this._opfsWorkerUrl && typeof Worker === "function") {
          try {
            const client = new OpfsSyncWorkerClient(this._opfsWorkerUrl);
            await client.call({ action: "probe" });
            this._syncWorker = client;
            this.capabilities.opfsMode = "sync-worker";
          } catch {
            this.capabilities.opfsMode = "none";
          }
        }
      }

      this.capabilities.defaultTier = this.capabilities.opfsMode !== "none" ? "opfs" : "memory";
      return { ...this.capabilities };
    }

    getMemoryUsedBytes() {
      let retained = 0;
      for (const item of this._memoryRetained.values()) retained += item.size;
      return this._memoryReservedBytes + retained;
    }

    checkBudgetForBatch(entries, usingFsaa = false) {
      if (usingFsaa || this.capabilities.opfsMode !== "none") {
        return { ok: true, tier: usingFsaa ? "fsaa" : "opfs" };
      }
      let batchTotal = 0;
      for (const e of entries) {
        if (e.entry_type !== "file") continue;
        const sz = Number(e.size || 0);
        if (sz > this.maxMemoryFileBytes) {
          return {
            ok: false,
            tier: "memory",
            reason: `当前浏览器仅支持受控内存模式，单文件上限 ${Math.round(this.maxMemoryFileBytes / (1024 * 1024))} MiB（文件过大，请改用 HTTPS 或支持 OPFS/磁盘直写的浏览器）`,
          };
        }
        batchTotal += sz;
      }
      if (this.getMemoryUsedBytes() + batchTotal > this.maxMemoryTotalBytes) {
        return {
          ok: false,
          tier: "memory",
          reason: `当前浏览器内存接收配额不足（上限 ${Math.round(this.maxMemoryTotalBytes / (1024 * 1024))} MiB），请先清理已完成文件再接收`,
        };
      }
      return { ok: true, tier: "memory", batchTotal };
    }

    async createFileSink({ transferId, fileId, relPath, size, fsaaHandle = null }) {
      const storage = this;
      const safeName = basenameFromRel(relPath);

      // Tier 1: FSAA direct disk stream
      if (fsaaHandle && typeof fsaaHandle.createWritable === "function") {
        const writable = await fsaaHandle.createWritable();
        let closed = false;
        return {
          tier: "fsaa",
          fileName: fsaaHandle.name || safeName,
          async writeAt(offset, bytes) {
            await writable.write({ type: "write", position: offset, data: bytes });
          },
          async finalize() {
            if (!closed) {
              closed = true;
              await writable.close();
            }
            return { savedDirectly: true, downloadUrl: null, cleanup: async () => {} };
          },
          async abort() {
            if (!closed) {
              closed = true;
              try {
                await writable.abort();
              } catch {}
            }
          },
        };
      }

      // Tier 2A: OPFS main-thread createWritable()
      if (storage.capabilities.opfsMode === "writable") {
        const root = await navigator.storage.getDirectory();
        const dir = await root.getDirectoryHandle(OPFS_SUBDIR, { create: true });
        const tmpName = `${storage._tabId}_${transferId.slice(0, 12)}_${fileId.slice(0, 12)}.part`;
        const fh = await dir.getFileHandle(tmpName, { create: true });
        const writable = await fh.createWritable();
        let closed = false;
        let removed = false;
        const removeEntry = async () => {
          if (removed) return;
          removed = true;
          try {
            await dir.removeEntry(tmpName);
          } catch {}
        };
        return {
          tier: "opfs-writable",
          fileName: safeName,
          async writeAt(offset, bytes) {
            await writable.write({ type: "write", position: offset, data: bytes });
          },
          async finalize() {
            if (!closed) {
              closed = true;
              await writable.close();
            }
            // Disk-backed File handle: does NOT copy the whole file into JS heap!
            const diskFile = await fh.getFile();
            const downloadUrl =
              typeof URL !== "undefined" && typeof URL.createObjectURL === "function"
                ? URL.createObjectURL(diskFile)
                : null;
            return {
              savedDirectly: false,
              downloadUrl,
              blobSize: diskFile.size,
              cleanup: async () => {
                if (downloadUrl && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
                  try {
                    URL.revokeObjectURL(downloadUrl);
                  } catch {}
                }
                await removeEntry();
              },
            };
          },
          async abort() {
            if (!closed) {
              closed = true;
              try {
                await writable.abort();
              } catch {}
            }
            await removeEntry();
          },
        };
      }

      // Tier 2B: OPFS Worker createSyncAccessHandle() (iOS/macOS Safari 15.2+)
      if (storage.capabilities.opfsMode === "sync-worker" && storage._syncWorker) {
        const worker = storage._syncWorker;
        const fileKey = `${storage._tabId}_${transferId}_${fileId}`;
        const tmpName = `${storage._tabId}_${transferId.slice(0, 12)}_${fileId.slice(0, 12)}.part`;
        await worker.call({ action: "open", fileKey, fileName: tmpName, truncateTo: 0 });
        let closed = false;
        return {
          tier: "opfs-sync-worker",
          fileName: safeName,
          async writeAt(offset, bytes) {
            const copy = bytes.slice();
            await worker.call(
              { action: "write", fileKey, offset, buffer: copy.buffer },
              [copy.buffer]
            );
          },
          async finalize() {
            if (!closed) {
              closed = true;
              await worker.call({ action: "close", fileKey });
            }
            const root = await navigator.storage.getDirectory();
            const dir = await root.getDirectoryHandle(OPFS_SUBDIR, { create: false });
            const fh = await dir.getFileHandle(tmpName, { create: false });
            const diskFile = await fh.getFile();
            const downloadUrl =
              typeof URL !== "undefined" && typeof URL.createObjectURL === "function"
                ? URL.createObjectURL(diskFile)
                : null;
            return {
              savedDirectly: false,
              downloadUrl,
              blobSize: diskFile.size,
              cleanup: async () => {
                if (downloadUrl && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
                  try {
                    URL.revokeObjectURL(downloadUrl);
                  } catch {}
                }
                try {
                  await worker.call({ action: "remove", fileKey, fileName: tmpName });
                } catch {}
              },
            };
          },
          async abort() {
            if (!closed) {
              closed = true;
              try {
                await worker.call({ action: "remove", fileKey, fileName: tmpName });
              } catch {}
            }
          },
        };
      }

      // Tier 3: Bounded Memory Blob Fallback
      const reserved = Math.max(0, Number(size || 0));
      if (reserved > storage.maxMemoryFileBytes || storage.getMemoryUsedBytes() + reserved > storage.maxMemoryTotalBytes) {
        throw new WebRTCProtocolError("超出浏览器内存接收配额上限，已拒绝写入", "memory_limit");
      }
      storage._memoryReservedBytes += reserved;
      let releasedReserve = false;
      const releaseReserve = () => {
        if (!releasedReserve) {
          releasedReserve = true;
          storage._memoryReservedBytes = Math.max(0, storage._memoryReservedBytes - reserved);
        }
      };

      const parts = [];
      let currentEnd = 0;
      const retainKey = `${transferId}:${fileId}`;

      return {
        tier: "memory",
        fileName: safeName,
        async writeAt(offset, bytes) {
          if (offset !== currentEnd) {
            throw new WebRTCProtocolError(`内存落盘要求顺序写入 (${offset} != ${currentEnd})`, "offset_mismatch");
          }
          parts.push(bytes.slice());
          currentEnd += bytes.length;
        },
        async finalize() {
          releaseReserve();
          let blob = null;
          let downloadUrl = null;
          try {
            if (typeof Blob !== "undefined") {
              blob = new Blob(parts, { type: "application/octet-stream" });
              // Release original chunk references once Blob owns the backing store!
              parts.length = 0;
              if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
                downloadUrl = URL.createObjectURL(blob);
              }
            }
            storage._memoryRetained.set(retainKey, { size: currentEnd, downloadUrl });
            return {
              savedDirectly: false,
              downloadUrl,
              blob,
              blobSize: currentEnd,
              cleanup: async () => {
                storage._memoryRetained.delete(retainKey);
                if (downloadUrl && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
                  try {
                    URL.revokeObjectURL(downloadUrl);
                  } catch {}
                }
              },
            };
          } catch (err) {
            parts.length = 0;
            storage._memoryRetained.delete(retainKey);
            if (downloadUrl && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
              try {
                URL.revokeObjectURL(downloadUrl);
              } catch {}
            }
            throw err;
          }
        },
        async abort() {
          parts.length = 0;
          releaseReserve();
        },
      };
    }

    async cleanupStaleOpfs(maxAgeMs = 24 * 60 * 60 * 1000) {
      // ONLY clean genuinely expired OPFS files (>24h old) so sibling tabs' active transfers are NEVER disturbed!
      if (this._syncWorker) {
        try {
          await this._syncWorker.call({ action: "cleanup_stale", maxAgeMs });
        } catch {}
        return;
      }
      if (
        typeof navigator !== "undefined" &&
        navigator.storage &&
        typeof navigator.storage.getDirectory === "function"
      ) {
        try {
          const root = await navigator.storage.getDirectory();
          const dir = await root.getDirectoryHandle(OPFS_SUBDIR, { create: false });
          const cutoff = Date.now() - maxAgeMs;
          if (typeof dir.entries === "function") {
            for await (const [name, entry] of dir.entries()) {
              if (entry.kind !== "file") continue;
              try {
                const f = await entry.getFile();
                if (f.lastModified && f.lastModified < cutoff) {
                  await dir.removeEntry(name);
                }
              } catch {}
            }
          }
        } catch {}
      }
    }

    shutdown() {
      if (this._syncWorker) {
        this._syncWorker.terminate();
        this._syncWorker = null;
      }
    }
  }

  // ------------------------------------------------------------------
  // Room Signaling Client (Optional HTTPS-only, mirrors Python helpers)
  // ------------------------------------------------------------------

  function validateRoomSignalingUrl(signalingUrl) {
    const base = String(signalingUrl || "").trim().replace(/\/+$/, "");
    let parsed;
    try {
      parsed = new URL(base);
    } catch {
      throw new WebRTCProtocolError("房间信令服务器 URL 格式无效", "invalid_signal_url");
    }
    const host = (parsed.hostname || "").toLowerCase();
    if (parsed.protocol === "https:" && host) return base;
    if (parsed.protocol === "http:" && (host === "127.0.0.1" || host === "localhost" || host === "::1")) {
      return base;
    }
    throw new WebRTCProtocolError(
      "安全要求：自定义房间信令服务器必须使用 https://（仅本机调试允许 http://localhost）",
      "invalid_signal_url"
    );
  }

  function sanitizeRoomCode(code) {
    const clean = String(code || "")
      .trim()
      .replace(/[^A-Za-z0-9_-]/g, "")
      .slice(0, 32);
    if (!clean) throw new WebRTCProtocolError("房间码不能为空", "invalid_room");
    return clean;
  }

  async function _readBoundedResponseText(resp, maxBytes = MAX_ROOM_RESPONSE_BYTES) {
    const cl = Number(resp.headers && resp.headers.get ? resp.headers.get("content-length") : 0);
    if (Number.isFinite(cl) && cl > maxBytes) {
      try {
        if (resp.body && typeof resp.body.cancel === "function") await resp.body.cancel();
      } catch {}
      throw new WebRTCProtocolError("信令服务器响应体超出安全上限", "signaling_error");
    }
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          total += value.length;
          if (total > maxBytes) {
            try {
              await reader.cancel("response too large");
            } catch {}
            throw new WebRTCProtocolError("信令服务器响应体超出安全上限", "signaling_error");
          }
          chunks.push(value);
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {}
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.length;
      }
      return new TextDecoder("utf-8", { fatal: true }).decode(merged);
    }
    const text = await resp.text();
    if (new TextEncoder().encode(text).length > maxBytes) {
      throw new WebRTCProtocolError("信令服务器响应体超出安全上限", "signaling_error");
    }
    return text;
  }

  async function publishRoomSignal(signalingUrl, roomCode, kind, token, timeoutMs = 10000) {
    const base = validateRoomSignalingUrl(signalingUrl);
    const code = sanitizeRoomCode(roomCode);
    const ac = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ac ? setTimeout(() => ac.abort(), timeoutMs) : null;
    try {
      const resp = await fetch(`${base}/rooms/${encodeURIComponent(code)}/${kind}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
        redirect: "error",
        signal: ac ? ac.signal : undefined,
      });
      if (!resp.ok) {
        throw new WebRTCProtocolError(`上传房间信令失败 (HTTP ${resp.status})`, "signaling_error");
      }
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async function fetchRoomSignal(signalingUrl, roomCode, kind, timeoutMs = 45000, signal = null) {
    const base = validateRoomSignalingUrl(signalingUrl);
    const code = sanitizeRoomCode(roomCode);
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (signal && signal.aborted) {
        throw new WebRTCProtocolError("已取消等待房间信令", "cancelled");
      }
      const reqCtrl = typeof AbortController === "function" ? new AbortController() : null;
      const onCallerAbort = () => {
        if (reqCtrl) reqCtrl.abort();
      };
      if (signal && reqCtrl) signal.addEventListener("abort", onCallerAbort, { once: true });
      const perReqMs = Math.min(8000, Math.max(1000, deadline - Date.now()));
      const reqTimer = reqCtrl ? setTimeout(() => reqCtrl.abort(), perReqMs) : null;
      try {
        const resp = await fetch(`${base}/rooms/${encodeURIComponent(code)}/${kind}`, {
          method: "GET",
          redirect: "error",
          signal: reqCtrl ? reqCtrl.signal : undefined,
        });
        if (resp.status === 200) {
          const text = await _readBoundedResponseText(resp, MAX_ROOM_RESPONSE_BYTES);
          const data = JSON.parse(text);
          if (data && typeof data.token === "string" && data.token) {
            return data.token;
          }
        } else if (resp.status !== 202 && resp.status !== 204 && resp.status !== 404) {
          throw new WebRTCProtocolError(`获取房间信令失败 (HTTP ${resp.status})`, "signaling_error");
        }
      } catch (err) {
        if (signal && signal.aborted) {
          throw new WebRTCProtocolError("已取消等待房间信令", "cancelled");
        }
        if (err instanceof WebRTCProtocolError) throw err;
        // Per-request timeout/network hiccup: continue polling until overall deadline
      } finally {
        if (reqTimer) clearTimeout(reqTimer);
        if (signal && reqCtrl) signal.removeEventListener("abort", onCallerAbort);
      }
      await new Promise((r) => setTimeout(r, 1200));
    }
    throw new WebRTCProtocolError("等待房间内对方口令超时，请确认房间码一致", "signaling_timeout");
  }

  // ------------------------------------------------------------------
  // Connection Diagnostics Analyzer (P2P Direct vs TURN Relay)
  // ------------------------------------------------------------------

  function analyzeRTCStats(statsMap, pc = null, dc = null, remoteMaxMsgBytes = DEFAULT_REMOTE_MAX_MSG_BYTES) {
    const byId = new Map();
    const pairs = [];
    const localCands = [];
    const remoteCands = [];
    let selectedPairId = null;
    let dtlsState = "";

    if (statsMap && typeof statsMap.forEach === "function") {
      statsMap.forEach((stat, id) => {
        const key = stat.id || id;
        byId.set(key, stat);
        if (stat.type === "transport") {
          if (stat.selectedCandidatePairId) selectedPairId = stat.selectedCandidatePairId;
          if (stat.dtlsState) dtlsState = stat.dtlsState;
        } else if (stat.type === "candidate-pair") {
          pairs.push(stat);
        } else if (stat.type === "local-candidate") {
          localCands.push(stat);
        } else if (stat.type === "remote-candidate") {
          remoteCands.push(stat);
        }
      });
    }

    let selectedPair = selectedPairId ? byId.get(selectedPairId) : null;
    if (!selectedPair) {
      // Strict fallback: ONLY if there is a unique succeeded & nominated pair
      const nominated = pairs.filter((p) => p.state === "succeeded" && p.nominated === true);
      if (nominated.length === 1) {
        selectedPair = nominated[0];
      }
    }

    const localCand = selectedPair && selectedPair.localCandidateId ? byId.get(selectedPair.localCandidateId) : null;
    const remoteCand = selectedPair && selectedPair.remoteCandidateId ? byId.get(selectedPair.remoteCandidateId) : null;

    const localType = localCand ? String(localCand.candidateType || "unknown").toLowerCase() : "unknown";
    const remoteType = remoteCand ? String(remoteCand.candidateType || "unknown").toLowerCase() : "unknown";
    const protocol = localCand && localCand.protocol ? String(localCand.protocol).toUpperCase() : "";

    let pathKind = "unknown"; // "direct" | "relay" | "unknown"
    let pathSummary = "通道检测中...";
    if (localType === "relay" || remoteType === "relay") {
      pathKind = "relay";
      pathSummary = `TURN 中转 (${localType} ↔ ${remoteType}${protocol ? " · " + protocol : ""})`;
    } else if (localType !== "unknown" && remoteType !== "unknown") {
      pathKind = "direct";
      pathSummary = `P2P 直连 (${localType} ↔ ${remoteType}${protocol ? " · " + protocol : ""})`;
    } else if (pc && pc.connectionState === "connected") {
      pathSummary = "WebRTC 加密通道（DTLS/SCTP）";
    }

    const gatheredTypes = { host: 0, srflx: 0, prflx: 0, relay: 0 };
    for (const c of localCands) {
      const t = String(c.candidateType || "").toLowerCase();
      if (t in gatheredTypes) gatheredTypes[t]++;
    }

    const rttMs =
      selectedPair && typeof selectedPair.currentRoundTripTime === "number" && Number.isFinite(selectedPair.currentRoundTripTime)
        ? Math.round(selectedPair.currentRoundTripTime * 1000)
        : null;

    const sctpMaxMessageSize =
      pc && pc.sctp && typeof pc.sctp.maxMessageSize === "number" && pc.sctp.maxMessageSize > 0
        ? Math.min(pc.sctp.maxMessageSize, MAX_CONTROL_MSG_BYTES)
        : remoteMaxMsgBytes;

    return {
      pathKind,
      pathSummary,
      localCandidateType: localType,
      remoteCandidateType: remoteType,
      protocol: protocol || "--",
      rttMs,
      bytesSent: selectedPair && typeof selectedPair.bytesSent === "number" ? selectedPair.bytesSent : 0,
      bytesReceived: selectedPair && typeof selectedPair.bytesReceived === "number" ? selectedPair.bytesReceived : 0,
      gatheredTypes,
      iceGatheringState: pc ? pc.iceGatheringState || "" : "",
      iceConnectionState: pc ? pc.iceConnectionState || "" : "",
      connectionState: pc ? pc.connectionState || "" : "",
      signalingState: pc ? pc.signalingState || "" : "",
      dtlsState: dtlsState || "",
      dcReadyState: dc ? dc.readyState || "" : "",
      dcBufferedAmount: dc ? dc.bufferedAmount || 0 : 0,
      maxMessageSize: sctpMaxMessageSize,
    };
  }

  // ------------------------------------------------------------------
  // WebRTCTransferEngine (Browser <-> Python Desktop / Browser <-> Browser)
  // ------------------------------------------------------------------

  class WebRTCTransferEngine {
    constructor({
      identity,
      deviceName = "PeerSkiff 网页端",
      trustStore = null,
      receiveStorage = null,
      hashFileFn = null,
      createFileHasherFn = null,
      rtcPeerConnectionFactory = null,
      onStatusChanged = null,
      onDiagnosticsChanged = null,
      onTransferChanged = null,
      onConsentRequired = null,
      onLog = null,
    }) {
      this.identity = identity;
      this.deviceName = String(deviceName || identity.deviceId).slice(0, 120);
      this.trustStore = trustStore || new BrowserTrustStore();
      this.receiveStorage = receiveStorage || new AdaptiveReceiveStorage();
      this._hashFileFn = hashFileFn;
      this._createFileHasherFn = createFileHasherFn;
      this._pcFactory =
        rtcPeerConnectionFactory ||
        ((cfg) => {
          if (typeof RTCPeerConnection !== "function") {
            throw new WebRTCProtocolError("当前浏览器不支持原生 WebRTC (RTCPeerConnection)", "browser_unsupported");
          }
          return new RTCPeerConnection(cfg);
        });

      this._onStatusChanged = onStatusChanged;
      this._onDiagnosticsChanged = onDiagnosticsChanged;
      this._onTransferChanged = onTransferChanged;
      this._onConsentRequired = onConsentRequired;
      this._onLog = onLog;

      this._connGen = 0;
      this._opSeq = 0;
      this._pc = null;
      this._dc = null;
      this._deferredSha256Channel = null;
      this._localOfferSdp = "";
      this._localOfferHash = "";
      this._remoteMaxMsgBytes = DEFAULT_REMOTE_MAX_MSG_BYTES;
      this._statsTimer = null;

      // RPC correlation
      this._pendingRpcs = new Map(); // req_id -> { resolve, reject, timer }
      this._pendingConsent = new Map(); // remote_tid -> { resolve, reject, timer }
      this._consentResults = new Map(); // remote_tid -> status
      this._lowWaterWaiters = [];

      // Transfers state
      this.transfers = new Map(); // transfer_id -> TransferView
      this._activeSendTasks = new Map(); // local_tid -> { paused, resumeResolve, userCancelled, remoteTid }
      this._activeSendKeys = new Set();

      // Receiver state (strictly serialized via bounded _rxQueue!)
      this._rxQueue = Promise.resolve();
      this._rxPendingControlCount = 0;
      this._rxQueuedBytes = 0;
      this._rxByPrefix = new Map(); // tidPrefixHex -> rxSession
      this._rxById = new Map(); // transfer_id -> rxSession
      this._rxAwaitingConsent = new Map(); // transfer_id -> rxSession
      this._rxChunkBuffers = new Map(); // `${tidPrefixHex}:${fileIdx}` -> { fileId, startOffset, chunks:[], totalLen }
      this._rxTotalBufBytes = 0;

      this.status = {
        state: "idle", // idle | gathering | waiting_answer | connecting | connected | failed | closed
        role: "",
        sessionId: "",
        localFingerprint: identity.fingerprint,
        remoteDeviceId: "",
        remoteName: "",
        remotePlatform: "",
        remotePublicKeyB64: "",
        remoteFingerprint: "",
        safetyCode: "",
        isTrustedPeer: false,
        peerVerified: false,
        pathKind: "unknown",
        pathSummary: "",
        stunUsed: "",
        turnUsed: "",
        errorStage: "",
        errorMessage: "",
      };

      this.diagnostics = analyzeRTCStats(null, null, null, DEFAULT_REMOTE_MAX_MSG_BYTES);
    }

    _log(level, msg) {
      if (this._onLog) {
        try {
          this._onLog(level, msg);
        } catch {}
      }
    }

    setDeviceName(name) {
      this.deviceName = String(name || this.identity.deviceId).slice(0, 120);
    }

    getStatus() {
      return { ...this.status };
    }

    _setStatus(patch) {
      Object.assign(this.status, patch);
      const snap = { ...this.status };
      if (this._onStatusChanged) {
        try {
          this._onStatusChanged(snap);
        } catch {}
      }
      return snap;
    }

    _emitTransfer(tx) {
      if (this._onTransferChanged) {
        try {
          this._onTransferChanged({
            ...tx,
            files: tx.files.map((f) => ({ ...f })),
          });
        } catch {}
      }
    }

    _buildRtcConfig({ stunUrl = "", turnUrl = "", turnUsername = "", turnCredential = "" } = {}) {
      const iceServers = [];
      const sClean = String(stunUrl || "").trim();
      if (sClean) iceServers.push({ urls: sClean });
      const tClean = String(turnUrl || "").trim();
      if (tClean) {
        const entry = { urls: tClean };
        if (String(turnUsername || "").trim()) entry.username = String(turnUsername).trim();
        if (String(turnCredential || "").trim()) entry.credential = String(turnCredential).trim();
        iceServers.push(entry);
      }
      return { iceServers };
    }

    _effectiveControlLimit() {
      let negotiated = this._remoteMaxMsgBytes;
      if (this._pc && this._pc.sctp && typeof this._pc.sctp.maxMessageSize === "number" && this._pc.sctp.maxMessageSize > 0) {
        negotiated = Math.min(negotiated, this._pc.sctp.maxMessageSize);
      }
      const clamped = Math.min(MAX_CONTROL_MSG_BYTES, negotiated);
      if (clamped < MIN_PROTOCOL_MAX_MSG_BYTES) {
        throw new WebRTCProtocolError("对端 SCTP 单条消息上限过小，无法承载传输协议", "sctp_limit_too_small");
      }
      return clamped;
    }

    _effectiveFramePayloadSize() {
      const avail = this._effectiveControlLimit() - FRAME_HEADER_SIZE;
      if (avail <= 0) {
        throw new WebRTCProtocolError("对端 SCTP 单条消息上限不足以承载二进制帧头", "sctp_limit_too_small");
      }
      return Math.min(FRAME_PAYLOAD_SIZE, avail);
    }

    _isChannelLive(dc, connGen) {
      return Boolean(dc && this._connGen === connGen && this._dc === dc && dc.readyState === "open");
    }

    async _waitIceGathering(pc, connGen, timeoutMs = ICE_GATHER_TIMEOUT_MS) {
      if (pc.iceGatheringState === "complete") return;
      await new Promise((resolve) => {
        let finished = false;
        const done = () => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          pc.removeEventListener("icegatheringstatechange", onState);
          pc.removeEventListener("icecandidate", onCand);
          resolve();
        };
        const onState = () => {
          if (this._connGen !== connGen || pc.iceGatheringState === "complete") done();
        };
        const onCand = (ev) => {
          if (this._connGen !== connGen || !ev.candidate) done();
        };
        const timer = setTimeout(done, timeoutMs);
        pc.addEventListener("icegatheringstatechange", onState);
        pc.addEventListener("icecandidate", onCand);
      });
    }

    _normalizeGatheredSdp(sdp) {
      const lines = String(sdp || "").split(/\r?\n/);
      let candCount = 0;
      const kept = [];
      for (const line of lines) {
        if (line.trim().startsWith("a=candidate:")) {
          candCount++;
          if (candCount <= cryptoMod.MAX_ICE_CANDIDATES_IN_SDP) kept.push(line);
        } else {
          kept.push(line);
        }
      }
      const sep = String(sdp || "").includes("\r\n") ? "\r\n" : "\n";
      return { sdp: kept.join(sep), candidateCount: Math.min(candCount, cryptoMod.MAX_ICE_CANDIDATES_IN_SDP) };
    }

    async _checkRemoteTrust(remoteDevId, remotePub) {
      const existing = await this.trustStore.get(remoteDevId);
      if (!existing) return false;
      if (existing.revoked_at) {
        throw new WebRTCProtocolError("对端设备的信任授权已被撤销，已拒绝跨网连接", "peer_revoked");
      }
      if (existing.public_key_b64 !== remotePub) {
        throw new WebRTCProtocolError(
          "警告：对端设备公钥与历史配对记录不一致，请先撤销旧信任后再重新核验",
          "key_mismatch"
        );
      }
      return true;
    }

    _attachPcListeners(pc, connGen) {
      pc.addEventListener("connectionstatechange", () => {
        if (pc !== this._pc || this._connGen !== connGen) return;
        const cs = pc.connectionState;
        this._log("info", `WebRTC connectionState -> ${cs}`);
        if (cs === "connected") {
          this._setStatus({ state: "connected", errorStage: "", errorMessage: "" });
          this.refreshDiagnostics().catch(() => {});
          this._startStatsPolling(connGen);
        } else if (cs === "failed") {
          this._stopStatsPolling();
          const iceSt = pc.iceConnectionState || "";
          const stage = iceSt === "failed" ? "ice_failed" : "dtls_failed";
          const msg =
            stage === "ice_failed"
              ? "ICE 跨网穿透失败（可能双方处于对称型 NAT，请配置 TURN 中继服务器或切换网络）"
              : "DTLS 加密握手或通道连接失败";
          this._setStatus({ state: "failed", errorStage: stage, errorMessage: msg });
          this.refreshDiagnostics().catch(() => {});
        } else if (cs === "disconnected" || cs === "closed") {
          this._stopStatsPolling();
          if (this.status.state === "connected") {
            this._setStatus({
              state: "failed",
              errorStage: "disconnected",
              errorMessage: "WebRTC 连接已断开（已提交的分块断点已保留，重连后可继续续传）",
            });
          }
          this.refreshDiagnostics().catch(() => {});
        }
      });

      pc.addEventListener("iceconnectionstatechange", () => {
        if (pc !== this._pc || this._connGen !== connGen) return;
        this.refreshDiagnostics().catch(() => {});
      });
    }

    _attachDcListeners(dc, connGen) {
      if (this._connGen !== connGen || dc.label !== DATACHANNEL_LABEL || this._dc !== null) {
        try {
          dc.close();
        } catch {}
        return;
      }
      this._dc = dc;
      this._deferredSha256Channel = null;
      try {
        dc.binaryType = "arraybuffer";
      } catch {}
      try {
        dc.bufferedAmountLowThreshold = DC_LOW_WATERMARK;
      } catch {}

      dc.addEventListener("bufferedamountlow", () => {
        if (this._connGen !== connGen) return;
        this._wakeLowWater();
      });

      dc.addEventListener("open", () => {
        if (this._connGen !== connGen) return;
        this._log("info", `WebRTC DataChannel 已打开: ${dc.label}`);
        this._setStatus({ state: "connected", errorStage: "", errorMessage: "" });
        this._startStatsPolling(connGen);
        this.refreshDiagnostics().catch(() => {});
        try {
          this._sendControlOn(dc, connGen, {
            type: "hello",
            device_id: this.identity.deviceId,
            device_name: this.deviceName,
            protocol_version: 2,
          });
        } catch {}
      });

      dc.addEventListener("close", () => {
        if (this._connGen !== connGen) return;
        this._log("info", "WebRTC DataChannel 已关闭");
        this._wakeLowWater();
        this._failPendingRpcs("WebRTC 数据通道已关闭", "disconnected");
        if (this.status.state === "connected") {
          this._setStatus({
            state: "failed",
            errorStage: "disconnected",
            errorMessage: "WebRTC 数据通道已断开（断点已保留）",
          });
        }
      });

      dc.addEventListener("message", (ev) => {
        if (this._connGen !== connGen) return;
        const data = ev.data;
        if (typeof data === "string") {
          if (new TextEncoder().encode(data).length > MAX_CONTROL_MSG_BYTES) {
            this._log("warn", "忽略超长 WebRTC 控制消息");
            return;
          }
          // Handle RPC ACKs & consent updates immediately so in-flight sends never deadlock on RX queue!
          let parsed = null;
          try {
            parsed = JSON.parse(data);
          } catch {
            return;
          }
          if (!parsed || typeof parsed !== "object") return;
          if (parsed.type === "hello") {
            if (parsed.deferred_sha256 === true) this._deferredSha256Channel = dc;
            const name = String(parsed.device_name || "").trim();
            if (name) this._setStatus({ remoteName: name.slice(0, 120) });
            return;
          }
          if (parsed.type === "init_ack" || parsed.type === "chunk_ack" || parsed.type === "complete_ack") {
            if (parsed.type === "init_ack" && parsed.ok && parsed.session) {
              const s = parsed.session;
              if (s.status === "awaiting_consent" && s.transfer_id) {
                this._ensureConsentWaiter(String(s.transfer_id));
              }
            }
            const reqId = String(parsed.req_id || "");
            const pending = this._pendingRpcs.get(reqId);
            if (pending) {
              this._pendingRpcs.delete(reqId);
              clearTimeout(pending.timer);
              pending.resolve(parsed);
            }
            return;
          }
          if (parsed.type === "consent_update") {
            if (!this.status.peerVerified) return;
            const tid = String(parsed.transfer_id || "");
            const st = String(parsed.status || "");
            this._consentResults.set(tid, st);
            const waiter = this._pendingConsent.get(tid);
            if (waiter) {
              this._pendingConsent.delete(tid);
              clearTimeout(waiter.timer);
              waiter.resolve(st);
            }
            return;
          }
          // Pre-enqueue verification & bounded control queue check (prevents OOM flooding!)
          if (!this.status.peerVerified) {
            if (parsed.type === "init") {
              try {
                this._sendControlOn(dc, connGen, {
                  type: "init_ack",
                  req_id: String(parsed.req_id || ""),
                  client_transfer_key: String(parsed.client_transfer_key || ""),
                  ok: false,
                  error: "接收端尚未核验您的设备公钥指纹，请在网页端点击「确认指纹无误」后再发送",
                });
              } catch {}
            }
            return;
          }
          if (this._rxPendingControlCount >= MAX_PENDING_RX_CONTROL) {
            this._log("warn", "WebRTC 接收控制队列已满，关闭异常通道以保护内存");
            try {
              dc.close();
            } catch {}
            return;
          }
          this._rxPendingControlCount++;
          // Serialize receiver-side control commands strictly in arrival order after preceding binary frames!
          this._rxQueue = this._rxQueue
            .then(() => this._handleRxControl(parsed, dc, connGen))
            .catch((err) => this._log("error", `RX 控制消息处理异常: ${err && err.message ? err.message : err}`))
            .finally(() => {
              this._rxPendingControlCount = Math.max(0, this._rxPendingControlCount - 1);
            });
        } else if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
          if (!this.status.peerVerified) return;
          const u8 =
            data instanceof ArrayBuffer
              ? new Uint8Array(data)
              : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
          if (this._rxQueuedBytes + this._rxTotalBufBytes + u8.byteLength > MAX_TOTAL_RX_BUFFER_BYTES) {
            this._log("warn", "WebRTC 接收帧缓冲队列超过 8 MiB 上限，关闭异常通道以保护内存");
            try {
              dc.close();
            } catch {}
            return;
          }
          const copy = u8.slice();
          this._rxQueuedBytes += copy.byteLength;
          this._rxQueue = this._rxQueue
            .then(() => this._handleRxBinaryFrame(copy, connGen))
            .catch(() => {})
            .finally(() => {
              this._rxQueuedBytes = Math.max(0, this._rxQueuedBytes - copy.byteLength);
            });
        } else if (typeof Blob !== "undefined" && data instanceof Blob) {
          if (!this.status.peerVerified) return;
          if (this._rxQueuedBytes + this._rxTotalBufBytes + data.size > MAX_TOTAL_RX_BUFFER_BYTES) {
            this._log("warn", "WebRTC Blob 接收队列超过 8 MiB 上限，关闭异常通道");
            try {
              dc.close();
            } catch {}
            return;
          }
          const blobSize = data.size;
          this._rxQueuedBytes += blobSize;
          this._rxQueue = this._rxQueue
            .then(async () => {
              const ab = await data.arrayBuffer();
              this._handleRxBinaryFrame(new Uint8Array(ab), connGen);
            })
            .catch(() => {})
            .finally(() => {
              this._rxQueuedBytes = Math.max(0, this._rxQueuedBytes - blobSize);
            });
        }
      });
    }

    _wakeLowWater() {
      const list = this._lowWaterWaiters.splice(0, this._lowWaterWaiters.length);
      for (const fn of list) {
        try {
          fn();
        } catch {}
      }
    }

    _failPendingRpcs(message, stage) {
      for (const [reqId, entry] of this._pendingRpcs.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new WebRTCProtocolError(message, stage));
        this._pendingRpcs.delete(reqId);
      }
      for (const [tid, entry] of this._pendingConsent.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new WebRTCProtocolError(message, stage));
        this._pendingConsent.delete(tid);
      }
      this._consentResults.clear();
    }

    _startStatsPolling(connGen) {
      this._stopStatsPolling();
      this._statsTimer = setInterval(() => {
        if (this._connGen !== connGen || !this._pc) {
          this._stopStatsPolling();
          return;
        }
        this.refreshDiagnostics().catch(() => {});
      }, 2000);
    }

    _stopStatsPolling() {
      if (this._statsTimer) {
        clearInterval(this._statsTimer);
        this._statsTimer = null;
      }
    }

    async refreshDiagnostics() {
      if (!this._pc || typeof this._pc.getStats !== "function") {
        this.diagnostics = analyzeRTCStats(null, this._pc, this._dc, this._remoteMaxMsgBytes);
      } else {
        try {
          const stats = await this._pc.getStats();
          this.diagnostics = analyzeRTCStats(stats, this._pc, this._dc, this._remoteMaxMsgBytes);
        } catch {
          this.diagnostics = analyzeRTCStats(null, this._pc, this._dc, this._remoteMaxMsgBytes);
        }
      }
      if (this.status.state === "connected" && this.diagnostics.pathSummary) {
        const changed =
          this.status.pathKind !== this.diagnostics.pathKind ||
          this.status.pathSummary !== this.diagnostics.pathSummary;
        if (changed) {
          this._setStatus({
            pathKind: this.diagnostics.pathKind,
            pathSummary: this.diagnostics.pathSummary,
          });
        }
      }
      if (this._onDiagnosticsChanged) {
        try {
          this._onDiagnosticsChanged({ ...this.diagnostics });
        } catch {}
      }
      return { ...this.diagnostics };
    }

    // ------------------------------------------------------------------
    // Connection Handshake API (LDW1 / LDW2)
    // ------------------------------------------------------------------

    async createOffer({
      stunUrl = STUN_PRESETS[0].url,
      turnUrl = "",
      turnUsername = "",
      turnCredential = "",
      gatherTimeoutMs = ICE_GATHER_TIMEOUT_MS,
    } = {}) {
      const op = ++this._opSeq;
      await this._disconnectInternal();
      if (this._opSeq !== op) {
        throw new WebRTCProtocolError("生成邀请前连接已被重置", "connection_changed");
      }
      this._connGen++;
      const gen = this._connGen;
      const sid = cryptoMod.randomHex(8);

      this._setStatus({
        state: "gathering",
        role: "offerer",
        sessionId: sid,
        stunUsed: stunUrl || "无 (仅局域网)",
        turnUsed: turnUrl || "",
        errorStage: "",
        errorMessage: "",
      });

      const pc = this._pcFactory(this._buildRtcConfig({ stunUrl, turnUrl, turnUsername, turnCredential }));
      this._pc = pc;
      this._attachPcListeners(pc, gen);

      const dc = pc.createDataChannel(DATACHANNEL_LABEL, { ordered: true });
      this._attachDcListeners(dc, gen);

      const assertCurrent = () => {
        if (this._connGen !== gen || this._opSeq !== op || this._pc !== pc) {
          throw new WebRTCProtocolError("生成邀请期间连接已被重置", "connection_changed");
        }
      };

      try {
        const offer = await pc.createOffer();
        assertCurrent();
        await pc.setLocalDescription(offer);
        assertCurrent();
        await this._waitIceGathering(pc, gen, gatherTimeoutMs);
        assertCurrent();
        const rawSdp = pc.localDescription && pc.localDescription.sdp ? pc.localDescription.sdp : "";
        const { sdp: localSdp, candidateCount } = this._normalizeGatheredSdp(rawSdp);
        if (candidateCount === 0 && stunUrl) {
          this._log("warn", "ICE 收集未得到候选地址（可能网络受限或被浏览器策略拦截）");
        }
        const offerHash = cryptoMod.sha256HexString(localSdp);
        const token = await cryptoMod.encodeSignalToken({
          kind: "offer",
          sid,
          sdp: localSdp,
          deviceId: this.identity.deviceId,
          deviceName: this.deviceName,
          identity: this.identity,
        });
        assertCurrent();
        this._localOfferSdp = localSdp;
        this._localOfferHash = offerHash;
        const st = this._setStatus({ state: "waiting_answer" });
        this.refreshDiagnostics().catch(() => {});
        return { token, status: st };
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        const stage = err && err.stage ? err.stage : "gathering_failed";
        if (this._connGen === gen && this._opSeq === op) {
          await this._disconnectInternal();
          if (this._opSeq === op && this._pc === null) {
            this._setStatus({ state: "failed", errorStage: stage, errorMessage: msg });
          }
        } else {
          try {
            pc.close();
          } catch {}
        }
        throw err instanceof WebRTCProtocolError ? err : new WebRTCProtocolError(msg, stage);
      }
    }

    async acceptOffer(
      offerToken,
      {
        stunUrl = STUN_PRESETS[0].url,
        turnUrl = "",
        turnUsername = "",
        turnCredential = "",
        gatherTimeoutMs = ICE_GATHER_TIMEOUT_MS,
      } = {}
    ) {
      const op = ++this._opSeq;
      const offerObj = await cryptoMod.decodeSignalToken(offerToken, { expectedKind: "offer" });
      if (this._opSeq !== op) {
        throw new WebRTCProtocolError("解析邀请期间连接已被重置", "connection_changed");
      }
      const remoteDevId = String(offerObj.device_id);
      const remotePub = String(offerObj.public_key_b64);
      if (remoteDevId === this.identity.deviceId) {
        throw new WebRTCProtocolError("不能与本机自身建立 WebRTC 连接", "self_connect");
      }
      const offerMaxMsg = offerObj.max_message_size || DEFAULT_REMOTE_MAX_MSG_BYTES;
      if (offerMaxMsg < MIN_PROTOCOL_MAX_MSG_BYTES) {
        throw new WebRTCProtocolError("对端 SCTP 单条消息上限过小，无法建立传输协议", "sctp_limit_too_small");
      }
      const isTrusted = await this._checkRemoteTrust(remoteDevId, remotePub);
      if (this._opSeq !== op) {
        throw new WebRTCProtocolError("核验信任期间连接已被重置", "connection_changed");
      }

      await this._disconnectInternal();
      if (this._opSeq !== op) {
        throw new WebRTCProtocolError("接受邀请前连接已被重置", "connection_changed");
      }
      this._connGen++;
      const gen = this._connGen;
      const sid = String(offerObj.sid);

      this._setStatus({
        state: "gathering",
        role: "answerer",
        sessionId: sid,
        remoteDeviceId: remoteDevId,
        remoteName: String(offerObj.device_name || remoteDevId),
        remotePlatform: String(offerObj.platform || "Unknown"),
        remotePublicKeyB64: remotePub,
        remoteFingerprint: String(offerObj.key_fingerprint),
        isTrustedPeer: isTrusted,
        peerVerified: isTrusted,
        stunUsed: stunUrl || "无 (仅局域网)",
        turnUsed: turnUrl || "",
        errorStage: "",
        errorMessage: "",
      });

      const pc = this._pcFactory(this._buildRtcConfig({ stunUrl, turnUrl, turnUsername, turnCredential }));
      this._pc = pc;
      this._remoteMaxMsgBytes = offerMaxMsg;
      this._attachPcListeners(pc, gen);

      pc.addEventListener("datachannel", (ev) => {
        if (ev && ev.channel) this._attachDcListeners(ev.channel, gen);
      });

      const assertCurrent = () => {
        if (this._connGen !== gen || this._opSeq !== op || this._pc !== pc) {
          throw new WebRTCProtocolError("接受邀请期间连接已被重置", "connection_changed");
        }
      };

      try {
        const remoteSdp = String(offerObj.sdp);
        await pc.setRemoteDescription({ type: "offer", sdp: remoteSdp });
        assertCurrent();
        const answer = await pc.createAnswer();
        assertCurrent();
        await pc.setLocalDescription(answer);
        assertCurrent();
        await this._waitIceGathering(pc, gen, gatherTimeoutMs);
        assertCurrent();
        const rawSdp = pc.localDescription && pc.localDescription.sdp ? pc.localDescription.sdp : "";
        const { sdp: localSdp } = this._normalizeGatheredSdp(rawSdp);
        const offerHash = cryptoMod.sha256HexString(remoteSdp);
        const safetyCode = cryptoMod.deriveWebRTCSafetyCode({
          sid,
          localPub: this.identity.publicKeyB64,
          remotePub,
          localDtlsFp: cryptoMod.extractDtlsFingerprint(localSdp),
          remoteDtlsFp: String(offerObj.dtls_fingerprint || ""),
        });
        const token = await cryptoMod.encodeSignalToken({
          kind: "answer",
          sid,
          sdp: localSdp,
          deviceId: this.identity.deviceId,
          deviceName: this.deviceName,
          identity: this.identity,
          offerHash,
        });
        assertCurrent();
        const st = this._setStatus({ state: "connecting", safetyCode });
        this.refreshDiagnostics().catch(() => {});
        return { token, status: st };
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        const stage = err && err.stage ? err.stage : "gathering_failed";
        if (this._connGen === gen && this._opSeq === op) {
          await this._disconnectInternal();
          if (this._opSeq === op && this._pc === null) {
            this._setStatus({ state: "failed", errorStage: stage, errorMessage: msg });
          }
        } else {
          try {
            pc.close();
          } catch {}
        }
        throw err instanceof WebRTCProtocolError ? err : new WebRTCProtocolError(msg, stage);
      }
    }

    async applyAnswer(answerToken) {
      if (
        !this._pc ||
        this.status.role !== "offerer" ||
        this.status.state !== "waiting_answer" ||
        this._pc.signalingState !== "have-local-offer"
      ) {
        throw new WebRTCProtocolError(
          "当前不在等待应答状态（已连接或未生成邀请），拒绝重复应用应答口令",
          "bad_state"
        );
      }
      const op = ++this._opSeq;
      const gen = this._connGen;
      const pcRef = this._pc;
      const curSid = this.status.sessionId;
      const assertCurrent = () => {
        if (this._connGen !== gen || this._opSeq !== op || this._pc !== pcRef) {
          throw new WebRTCProtocolError("应用应答期间连接已被重置", "connection_changed");
        }
      };

      const ansObj = await cryptoMod.decodeSignalToken(answerToken, { expectedKind: "answer" });
      assertCurrent();
      if (String(ansObj.sid || "") !== curSid) {
        throw new WebRTCProtocolError("应答口令与当前邀请会话不匹配，请确认复制了最新应答码", "sid_mismatch");
      }
      if (String(ansObj.offer_hash || "") !== this._localOfferHash) {
        throw new WebRTCProtocolError("应答口令未绑定到当前邀请 SDP，已拒绝", "offer_hash_mismatch");
      }
      const remoteDevId = String(ansObj.device_id);
      const remotePub = String(ansObj.public_key_b64);
      if (remoteDevId === this.identity.deviceId) {
        throw new WebRTCProtocolError("不能与本机自身建立 WebRTC 连接", "self_connect");
      }
      const isTrusted = await this._checkRemoteTrust(remoteDevId, remotePub);
      assertCurrent();

      const safetyCode = cryptoMod.deriveWebRTCSafetyCode({
        sid: curSid,
        localPub: this.identity.publicKeyB64,
        remotePub,
        localDtlsFp: cryptoMod.extractDtlsFingerprint(this._localOfferSdp),
        remoteDtlsFp: String(ansObj.dtls_fingerprint || ""),
      });

      const ansMaxMsg = ansObj.max_message_size || DEFAULT_REMOTE_MAX_MSG_BYTES;
      if (ansMaxMsg < MIN_PROTOCOL_MAX_MSG_BYTES) {
        throw new WebRTCProtocolError("对端 SCTP 单条消息上限过小，无法建立传输协议", "sctp_limit_too_small");
      }
      // Apply remote description FIRST; only commit peer identity AFTER RTCPeerConnection accepts it!
      await pcRef.setRemoteDescription({ type: "answer", sdp: String(ansObj.sdp) });
      assertCurrent();
      this._remoteMaxMsgBytes = ansMaxMsg;
      const st = this._setStatus({
        state: "connecting",
        remoteDeviceId: remoteDevId,
        remoteName: String(ansObj.device_name || remoteDevId),
        remotePlatform: String(ansObj.platform || "Unknown"),
        remotePublicKeyB64: remotePub,
        remoteFingerprint: String(ansObj.key_fingerprint),
        safetyCode,
        isTrustedPeer: isTrusted,
        peerVerified: isTrusted,
      });
      this.refreshDiagnostics().catch(() => {});
      return st;
    }

    async confirmRemoteFingerprint({
      expectedSessionId = null,
      expectedFingerprint = null,
      saveTrusted = false,
    } = {}) {
      const connGen = this._connGen;
      const pcRef = this._pc;
      const dcRef = this._dc;
      const snap = this.getStatus();
      if (
        (snap.state !== "connecting" && snap.state !== "connected") ||
        !snap.remoteDeviceId ||
        !snap.remotePublicKeyB64
      ) {
        return false;
      }
      if (expectedSessionId !== null && snap.sessionId !== expectedSessionId) return false;
      if (expectedFingerprint !== null && snap.remoteFingerprint !== expectedFingerprint) return false;

      if (saveTrusted) {
        await this.trustStore.upsert({
          peerDeviceId: snap.remoteDeviceId,
          peerName: snap.remoteName || snap.remoteDeviceId,
          platform: snap.remotePlatform || "Unknown",
          publicKeyB64: snap.remotePublicKeyB64,
          fingerprint: snap.remoteFingerprint,
        });
        // Re-verify exact connection generation & peer identity after async IDB write!
        if (
          this._connGen !== connGen ||
          this._pc !== pcRef ||
          this._dc !== dcRef ||
          (this.status.state !== "connecting" && this.status.state !== "connected") ||
          this.status.sessionId !== snap.sessionId ||
          this.status.remoteDeviceId !== snap.remoteDeviceId ||
          this.status.remotePublicKeyB64 !== snap.remotePublicKeyB64
        ) {
          return false;
        }
        this._setStatus({ peerVerified: true, isTrustedPeer: true });
      } else {
        this._setStatus({ peerVerified: true });
      }
      return true;
    }

    async disconnect() {
      this._opSeq++;
      await this._disconnectInternal();
    }

    async _disconnectInternal() {
      this._connGen++;
      this._stopStatsPolling();
      const pc = this._pc;
      const dc = this._dc;
      this._pc = null;
      this._dc = null;
      this._deferredSha256Channel = null;
      this._localOfferSdp = "";
      this._localOfferHash = "";
      this._remoteMaxMsgBytes = DEFAULT_REMOTE_MAX_MSG_BYTES;

      if (dc) {
        try {
          dc.close();
        } catch {}
      }
      if (pc) {
        try {
          pc.close();
        } catch {}
      }

      this._wakeLowWater();
      this._failPendingRpcs("WebRTC 连接已断开（断点已保留）", "disconnected");

      // Pause active sends WITHOUT userCancelled (so receiver keeps checkpoint!)
      for (const [, task] of this._activeSendTasks.entries()) {
        if (task.resumeResolve) task.resumeResolve();
      }

      // Pause ONLY consented active transfers on disconnect (NEVER bypass awaiting_consent!)
      this._rxChunkBuffers.clear();
      this._rxTotalBufBytes = 0;
      this._rxPendingControlCount = 0;
      this._rxQueuedBytes = 0;
      for (const rx of this._rxById.values()) {
        if (rx.status === "transferring" && rx.consentGranted) {
          rx.status = "paused";
          rx.speedBps = 0;
          rx.etaSeconds = null;
          this._emitTransfer(rx);
        } else if (rx.status === "awaiting_consent") {
          rx.dcRef = null;
          rx.connGen = -1;
          this._emitTransfer(rx);
        }
      }
      this._rxByPrefix.clear();
      this._rxAwaitingConsent.clear();

      this._setStatus({
        state: "idle",
        role: "",
        sessionId: "",
        remoteDeviceId: "",
        remoteName: "",
        remotePlatform: "",
        remotePublicKeyB64: "",
        remoteFingerprint: "",
        safetyCode: "",
        isTrustedPeer: false,
        peerVerified: false,
        pathKind: "unknown",
        pathSummary: "",
        errorStage: "",
        errorMessage: "",
      });
      this.refreshDiagnostics().catch(() => {});
    }

    // ------------------------------------------------------------------
    // Control Message & Backpressure Helpers
    // ------------------------------------------------------------------

    _sendControlOn(dc, connGen, payload) {
      if (!this._isChannelLive(dc, connGen)) {
        throw new WebRTCProtocolError("WebRTC 数据通道已切换或关闭", "disconnected");
      }
      const raw = JSON.stringify(payload);
      const byteLen = new TextEncoder().encode(raw).length;
      if (byteLen > this._effectiveControlLimit()) {
        throw new WebRTCProtocolError("控制消息体积超过单条 SCTP 安全上限（请减少单批文件数）", "manifest_too_large");
      }
      dc.send(raw);
    }

    _rpcCall(dc, connGen, payload, timeoutMs = 30000) {
      const reqId = cryptoMod.randomHex(8);
      const msg = { ...payload, req_id: reqId };
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._pendingRpcs.delete(reqId);
          reject(new WebRTCProtocolError(`WebRTC RPC 超时 (${payload.type})`, "rpc_timeout"));
        }, timeoutMs);
        this._pendingRpcs.set(reqId, { resolve, reject, timer });
        try {
          this._sendControlOn(dc, connGen, msg);
        } catch (err) {
          this._pendingRpcs.delete(reqId);
          clearTimeout(timer);
          reject(err);
        }
      });
    }

    _ensureConsentWaiter(remoteTid) {
      if (this._consentResults.has(remoteTid) || this._pendingConsent.has(remoteTid)) return;
      // Marker created on demand when _waitForConsent is called
    }

    _waitForConsent(remoteTid, timeoutMs = 180000) {
      if (this._consentResults.has(remoteTid)) {
        const res = this._consentResults.get(remoteTid);
        this._consentResults.delete(remoteTid);
        return Promise.resolve(res);
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._pendingConsent.delete(remoteTid);
          reject(new WebRTCProtocolError("等待对端确认接收超时", "consent_timeout"));
        }, timeoutMs);
        this._pendingConsent.set(remoteTid, { resolve, reject, timer });
      });
    }

    async _waitBackpressureOn(dc, connGen, isCancelledFn) {
      if (!this._isChannelLive(dc, connGen)) {
        throw new WebRTCProtocolError("WebRTC 数据通道已断开", "disconnected");
      }
      const deadline = Date.now() + 30000;
      while (dc.bufferedAmount > DC_HIGH_WATERMARK) {
        if (isCancelledFn()) throw new WebRTCProtocolError("用户已取消发送", "cancelled");
        if (!this._isChannelLive(dc, connGen)) {
          throw new WebRTCProtocolError("WebRTC 数据通道已断开", "disconnected");
        }
        if (Date.now() > deadline) {
          throw new WebRTCProtocolError("WebRTC 发送缓冲拥塞超时", "backpressure_timeout");
        }
        await new Promise((resolve) => {
          let done = false;
          const wake = () => {
            if (done) return;
            done = true;
            clearTimeout(t);
            resolve();
          };
          const t = setTimeout(wake, 80);
          this._lowWaterWaiters.push(wake);
        });
      }
    }

    // ------------------------------------------------------------------
    // Receiver State Machine (Browser Receiving from Python Desktop / Browser)
    // ------------------------------------------------------------------

    _dropRxChunkBuffer(key) {
      const rxBuf = this._rxChunkBuffers.get(key);
      if (rxBuf) {
        this._rxChunkBuffers.delete(key);
        this._rxTotalBufBytes = Math.max(0, this._rxTotalBufBytes - rxBuf.totalLen);
      }
      return rxBuf || null;
    }

    _handleRxBinaryFrame(u8, connGen) {
      if (this._connGen !== connGen || !this.status.peerVerified) return;
      const frame = decodeBinaryFrame(u8);
      if (!frame) return;
      const rxSess = this._rxByPrefix.get(frame.tidPrefixHex);
      if (!rxSess) return; // Unknown or still awaiting_consent -> drop!
      if (frame.fileIdx < 0 || frame.fileIdx >= rxSess.files.length) return;
      if (this._rxTotalBufBytes + frame.payloadLen > MAX_TOTAL_RX_BUFFER_BYTES) return;

      const fileObj = rxSess.files[frame.fileIdx];
      if (!fileObj || fileObj.entry_type !== "file") return;

      const key = `${frame.tidPrefixHex}:${frame.fileIdx}`;
      let buf = this._rxChunkBuffers.get(key);
      const copy = frame.payload.slice();
      if (!buf) {
        if (copy.length > MAX_RX_CHUNK_BUFFER) return;
        buf = {
          fileId: fileObj.file_id,
          startOffset: frame.offset,
          chunks: [copy],
          totalLen: copy.length,
        };
        this._rxChunkBuffers.set(key, buf);
        this._rxTotalBufBytes += copy.length;
        return;
      }

      const expectedNext = buf.startOffset + buf.totalLen;
      if (frame.offset !== expectedNext || buf.totalLen + copy.length > MAX_RX_CHUNK_BUFFER) {
        this._dropRxChunkBuffer(key);
        return;
      }
      buf.chunks.push(copy);
      buf.totalLen += copy.length;
      this._rxTotalBufBytes += copy.length;
    }

    _buildRxSessionPayload(rxSess, compact = false) {
      const files = rxSess.files.map((f) =>
        compact
          ? {
              file_id: f.file_id,
              entry_type: f.entry_type,
              rel_path: f.rel_path,
              size: f.size,
              committed_offset: f.committed_offset,
              status: f.status,
            }
          : {
              file_id: f.file_id,
              transfer_id: rxSess.transfer_id,
              entry_type: f.entry_type,
              rel_path: f.rel_path,
              size: f.size,
              expected_sha256: f.expected_sha256,
              committed_offset: f.committed_offset,
              status: f.status,
              final_path: "",
              verified_sha256: f.verified_sha256 || "",
              error: f.error || "",
            }
      );
      return {
        transfer_id: rxSess.transfer_id,
        client_transfer_key: rxSess.client_transfer_key,
        direction: "receive",
        source_kind: "webrtc",
        peer_device_id: this.status.remoteDeviceId,
        peer_name: this.status.remoteName,
        peer_ip: "WebRTC-P2P",
        status: rxSess.status,
        total_files: rxSess.total_files,
        total_bytes: rxSess.total_bytes,
        transferred_bytes: rxSess.transferred_bytes,
        verified_all: rxSess.verified_all,
        error: rxSess.error || "",
        title: rxSess.title,
        files,
      };
    }

    _fitSessionAck(base, rxSess) {
      const limit = this._effectiveControlLimit();
      const full = { ...base, session: this._buildRxSessionPayload(rxSess, false) };
      if (new TextEncoder().encode(JSON.stringify(full)).length <= limit) return full;
      const compact = { ...base, session: this._buildRxSessionPayload(rxSess, true) };
      if (new TextEncoder().encode(JSON.stringify(compact)).length <= limit) return compact;
      throw new WebRTCProtocolError("接收确认清单超过 SCTP 单条消息上限（请减少单批文件数）", "manifest_too_large");
    }

    async _handleRxControl(msg, dc, connGen) {
      if (this._connGen !== connGen) return;
      const type = msg.type;
      if (type === "init") {
        await this._onRxInit(msg, dc, connGen);
      } else if (type === "chunk_commit") {
        await this._onRxChunkCommit(msg, dc, connGen);
      } else if (type === "complete") {
        await this._onRxComplete(msg, dc, connGen);
      } else if (type === "pause") {
        this._onRxPause(msg);
      } else if (type === "cancel") {
        await this._onRxCancel(msg);
      }
    }

    _currentRxOwnerId() {
      const devId = this.status.remoteDeviceId;
      const pub = this.status.remotePublicKeyB64;
      if (!devId || !pub) return "";
      return `rtc:${devId}:${cryptoMod.publicKeyFingerprint(pub)}`;
    }

    _canonicalManifestHash(entries) {
      const norm = entries.map((e) => [e.entry_type, e.rel_path, e.size, e.sha256]);
      return cryptoMod.sha256HexString(JSON.stringify(norm));
    }

    async _releaseRxResources(rxSess, { removeResult = true } = {}) {
      if (!rxSess) return;
      this._rxByPrefix.delete(rxSess.tidPrefixHex);
      this._rxAwaitingConsent.delete(rxSess.transfer_id);
      for (const k of Array.from(this._rxChunkBuffers.keys())) {
        if (k.startsWith(`${rxSess.tidPrefixHex}:`)) this._dropRxChunkBuffer(k);
      }
      for (const f of rxSess.files || []) {
        if (f.sink) {
          try {
            await f.sink.abort();
          } catch {}
          f.sink = null;
        }
        if (removeResult && f.result && typeof f.result.cleanup === "function") {
          try {
            await f.result.cleanup();
          } catch {}
          f.result = null;
        }
      }
    }

    async _onRxInit(msg, dc, connGen) {
      const reqId = String(msg.req_id || "");
      const clientKey = String(msg.client_transfer_key || "").trim();
      try {
        if (!this.status.peerVerified) {
          throw new WebRTCProtocolError(
            "接收端尚未核验您的设备公钥指纹，请在网页端点击「确认指纹无误」后再发送",
            "peer_unverified"
          );
        }
        const ownerId = this._currentRxOwnerId();
        if (!ownerId) {
          throw new WebRTCProtocolError("未识别的对端设备身份", "unauthenticated");
        }
        const activeCount = this._rxByPrefix.size + this._rxAwaitingConsent.size;
        if (activeCount >= MAX_ACTIVE_RX_TRANSFERS) {
          throw new WebRTCProtocolError("当前同时接收任务数已达上限，请等待完成", "rx_limit");
        }
        const rawEntries = msg.entries;
        if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
          throw new WebRTCProtocolError("传输清单为空", "invalid_manifest");
        }

        const sanitizedEntries = rawEntries
          .filter((item) => item && typeof item === "object")
          .map((item) => ({
            entry_type: item.entry_type === "dir" ? "dir" : "file",
            rel_path: sanitizeRelPath(item.rel_path),
            size: Math.max(0, Number(item.size || 0)),
            sha256: String(item.sha256 || "").trim().toLowerCase(),
          }));
        const manifestHash = this._canonicalManifestHash(sanitizedEntries);

        // Reuse existing transfer ONLY if owner_id + pubkey + device_id + client_key + manifest_hash ALL match!
        let rxSess = null;
        for (const existing of this._rxById.values()) {
          if (
            existing.client_transfer_key === clientKey &&
            existing.owner_id === ownerId &&
            existing.peer_device_id === this.status.remoteDeviceId &&
            existing.peer_public_key_b64 === this.status.remotePublicKeyB64 &&
            existing.status !== "cancelled" &&
            existing.status !== "rejected" &&
            existing.status !== "failed"
          ) {
            if (existing.manifest_hash !== manifestHash) {
              throw new WebRTCProtocolError("相同的 client_transfer_key 对应了不同的文件清单", "manifest_conflict");
            }
            rxSess = existing;
            break;
          }
        }

        let createdNow = false;
        if (!rxSess) {
          // Check memory fallback caps upfront (unless FSAA or OPFS is available)
          const budget = this.receiveStorage.checkBudgetForBatch(sanitizedEntries, false);
          if (!budget.ok) {
            throw new WebRTCProtocolError(budget.reason, "memory_limit");
          }
          // MUST be 32 lowercase hex chars so Python bytes.fromhex(tid[:16]) succeeds!
          const transferId = cryptoMod.randomHex(16);
          const tidPrefixHex = transferId.slice(0, 16);
          const files = sanitizedEntries.map((e) => ({
            file_id: cryptoMod.randomHex(8),
            entry_type: e.entry_type,
            rel_path: e.rel_path,
            file_name: basenameFromRel(e.rel_path),
            size: e.entry_type === "file" ? e.size : 0,
            expected_sha256: e.sha256,
            committed_offset: 0,
            status: "pending",
            verified_sha256: "",
            verified: false,
            error: "",
            sink: null,
            hasher: null,
            result: null,
          }));
          const fileEntries = files.filter((f) => f.entry_type === "file");
          const totalBytes = fileEntries.reduce((acc, f) => acc + f.size, 0);
          const title =
            fileEntries.length === 1
              ? fileEntries[0].file_name
              : `${fileEntries[0] ? fileEntries[0].file_name : "文件夹"} 等 ${fileEntries.length} 个文件`;

          rxSess = {
            transfer_id: transferId,
            tidPrefixHex,
            client_transfer_key: clientKey,
            owner_id: ownerId,
            manifest_hash: manifestHash,
            consentGranted: false,
            direction: "receive",
            peer_device_id: this.status.remoteDeviceId,
            peer_public_key_b64: this.status.remotePublicKeyB64,
            peer_name: this.status.remoteName || this.status.remoteDeviceId,
            status: "awaiting_consent", // Browser ALWAYS asks user consent (also allows FSAA save picker!)
            total_files: fileEntries.length,
            total_bytes: totalBytes,
            transferred_bytes: 0,
            verified_all: false,
            speedBps: 0,
            etaSeconds: null,
            meter: new SpeedMeter(3000),
            storageTier: budget.tier,
            title,
            error: "",
            files,
            connGen,
            dcRef: dc,
          };
          createdNow = true;
        }

        const ackPayload = this._fitSessionAck(
          { type: "init_ack", req_id: reqId, client_transfer_key: clientKey, ok: true, max_chunk_bytes: RTC_DISK_CHUNK_SIZE },
          rxSess
        );

        if (createdNow) {
          this._rxById.set(rxSess.transfer_id, rxSess);
          this.transfers.set(rxSess.transfer_id, rxSess);
        } else {
          rxSess.connGen = connGen;
          rxSess.dcRef = dc;
          if (rxSess.status === "paused") {
            const allSinksOpen = rxSess.files.every(
              (f) => f.entry_type !== "file" || f.status === "completed" || f.sink !== null
            );
            if (rxSess.consentGranted && allSinksOpen) {
              rxSess.status = "transferring";
            } else {
              rxSess.consentGranted = false;
              rxSess.status = "awaiting_consent";
            }
            // Refresh ACK status after state resolution
            ackPayload.session.status = rxSess.status;
          }
        }

        if (rxSess.status === "awaiting_consent") {
          this._rxAwaitingConsent.set(rxSess.transfer_id, rxSess);
        } else if (rxSess.status !== "completed") {
          this._rxByPrefix.set(rxSess.tidPrefixHex, rxSess);
        }

        // Send init_ack STRICTLY BEFORE notifying UI consent callback!
        this._sendControlOn(dc, connGen, ackPayload);
        this._emitTransfer(rxSess);
        if (rxSess.status === "awaiting_consent" && this._onConsentRequired) {
          try {
            this._onConsentRequired({
              ...rxSess,
              files: rxSess.files.map((f) => ({ ...f })),
            });
          } catch {}
        }
      } catch (err) {
        try {
          this._sendControlOn(dc, connGen, {
            type: "init_ack",
            req_id: reqId,
            client_transfer_key: clientKey,
            ok: false,
            error: err && err.message ? err.message : String(err),
          });
        } catch {}
      }
    }

    async respondReceiveConsent(transferId, accepted, { fsaaHandlesByFileId = null } = {}) {
      const rxSess = this._rxAwaitingConsent.get(transferId);
      if (!rxSess) return false;
      this._rxAwaitingConsent.delete(transferId);

      if (!accepted) {
        rxSess.consentGranted = false;
        rxSess.status = "rejected";
        rxSess.error = "已拒绝接收";
        await this._releaseRxResources(rxSess, { removeResult: true });
        this._emitTransfer(rxSess);
        try {
          this._sendControlOn(rxSess.dcRef, rxSess.connGen, {
            type: "consent_update",
            transfer_id: transferId,
            status: "rejected",
          });
        } catch {}
        return true;
      }

      try {
        if (!this._isChannelLive(rxSess.dcRef, rxSess.connGen) || rxSess.owner_id !== this._currentRxOwnerId()) {
          throw new WebRTCProtocolError("同意接收时连接已断开或切换，请对方重新发起", "disconnected");
        }
        // Initialize sinks for all files before accepting frames
        let usedTier = this.receiveStorage.capabilities.defaultTier;
        for (const f of rxSess.files) {
          if (f.entry_type !== "file") continue;
          const fsaaHandle = fsaaHandlesByFileId ? fsaaHandlesByFileId.get(f.file_id) || null : null;
          f.sink = await this.receiveStorage.createFileSink({
            transferId: rxSess.transfer_id,
            fileId: f.file_id,
            relPath: f.rel_path,
            size: f.size,
            fsaaHandle,
          });
          f.hasher = new shaMod.IncrementalSha256();
          f.committed_offset = 0;
          usedTier = f.sink.tier;
        }
        rxSess.consentGranted = true;
        rxSess.storageTier = usedTier;
        rxSess.status = "transferring";
        rxSess.meter.reset();
        this._rxByPrefix.set(rxSess.tidPrefixHex, rxSess);
        this._emitTransfer(rxSess);
        this._sendControlOn(rxSess.dcRef, rxSess.connGen, {
          type: "consent_update",
          transfer_id: transferId,
          status: "transferring",
        });
        return true;
      } catch (err) {
        rxSess.consentGranted = false;
        rxSess.status = "failed";
        rxSess.error = err && err.message ? err.message : String(err);
        await this._releaseRxResources(rxSess, { removeResult: true });
        this._emitTransfer(rxSess);
        try {
          this._sendControlOn(rxSess.dcRef, rxSess.connGen, {
            type: "consent_update",
            transfer_id: transferId,
            status: "rejected",
          });
        } catch {}
        return false;
      }
    }

    async _onRxChunkCommit(msg, dc, connGen) {
      const reqId = String(msg.req_id || "");
      const tid = String(msg.transfer_id || "");
      const fid = String(msg.file_id || "");
      const fileIdx = Number(msg.file_idx);
      const offset = Number(msg.offset);
      const length = Number(msg.length);
      const chunkSha = String(msg.chunk_sha256 || "").trim().toLowerCase();
      let heldBytes = 0;

      try {
        if (!this.status.peerVerified) {
          throw new WebRTCProtocolError("对端尚未核验指纹", "peer_unverified");
        }
        const rxSess = this._rxById.get(tid);
        if (
          !rxSess ||
          rxSess.owner_id !== this._currentRxOwnerId() ||
          rxSess.connGen !== connGen ||
          !rxSess.consentGranted ||
          rxSess.status === "cancelled" ||
          rxSess.status === "rejected" ||
          rxSess.status === "awaiting_consent"
        ) {
          throw new WebRTCProtocolError("接收任务不存在、未授权或已取消", "forbidden");
        }
        const fileObj = rxSess.files[fileIdx];
        if (!fileObj || fileObj.file_id !== fid || fileObj.entry_type !== "file" || !fileObj.sink) {
          throw new WebRTCProtocolError("文件索引、标识或写入句柄无效", "invalid_file");
        }

        const key = `${rxSess.tidPrefixHex}:${fileIdx}`;
        const rxBuf = this._rxChunkBuffers.get(key);
        this._rxChunkBuffers.delete(key);
        heldBytes = rxBuf ? rxBuf.totalLen : 0;

        if (!rxBuf || rxBuf.fileId !== fid || rxBuf.startOffset !== offset || heldBytes !== length) {
          this._sendControlOn(dc, connGen, {
            type: "chunk_ack",
            req_id: reqId,
            transfer_id: tid,
            file_id: fid,
            ok: false,
            error: "分块帧不完整或偏移不一致",
            committed_offset: fileObj.committed_offset,
          });
          return;
        }

        if (offset !== fileObj.committed_offset) {
          this._sendControlOn(dc, connGen, {
            type: "chunk_ack",
            req_id: reqId,
            transfer_id: tid,
            file_id: fid,
            ok: false,
            error: `偏移冲突 (got ${offset}, expected ${fileObj.committed_offset})`,
            committed_offset: fileObj.committed_offset,
          });
          return;
        }

        if (offset + length > fileObj.size) {
          throw new WebRTCProtocolError("分块写入超出声明文件长度", "size_overflow");
        }

        const chunkBytes = new Uint8Array(heldBytes);
        let pos = 0;
        for (const c of rxBuf.chunks) {
          chunkBytes.set(c, pos);
          pos += c.length;
        }

        if (chunkSha) {
          const actualChunkSha = await sha256ChunkHex(chunkBytes);
          if (actualChunkSha !== chunkSha) {
            throw new WebRTCProtocolError("分块 SHA-256 校验失败，数据可能损坏", "chunk_corrupt");
          }
        }

        if (!this._isChannelLive(dc, connGen) || !fileObj.sink) {
          throw new WebRTCProtocolError("接收任务或数据通道已关闭", "disconnected");
        }
        await fileObj.sink.writeAt(offset, chunkBytes);
        fileObj.hasher.update(chunkBytes);
        fileObj.committed_offset = offset + length;
        fileObj.status = fileObj.committed_offset >= fileObj.size ? "verifying" : "transferring";

        rxSess.status = "transferring";
        rxSess.transferred_bytes = rxSess.files.reduce(
          (acc, f) => acc + (f.entry_type === "file" ? f.committed_offset : 0),
          0
        );
        rxSess.speedBps = rxSess.meter.record(rxSess.transferred_bytes);
        rxSess.etaSeconds = rxSess.meter.estimateEta(
          rxSess.total_bytes - rxSess.transferred_bytes,
          rxSess.speedBps
        );
        this._emitTransfer(rxSess);

        this._sendControlOn(dc, connGen, {
          type: "chunk_ack",
          req_id: reqId,
          transfer_id: tid,
          file_id: fid,
          ok: true,
          committed_offset: fileObj.committed_offset,
          file_status: fileObj.status,
          transfer_status: rxSess.status,
          transferred_bytes: rxSess.transferred_bytes,
          total_bytes: rxSess.total_bytes,
        });
      } catch (err) {
        try {
          this._sendControlOn(dc, connGen, {
            type: "chunk_ack",
            req_id: reqId,
            transfer_id: tid,
            file_id: fid,
            ok: false,
            error: err && err.message ? err.message : String(err),
          });
        } catch {}
      } finally {
        if (heldBytes > 0) {
          this._rxTotalBufBytes = Math.max(0, this._rxTotalBufBytes - heldBytes);
        }
      }
    }

    async _onRxComplete(msg, dc, connGen) {
      const reqId = String(msg.req_id || "");
      const tid = String(msg.transfer_id || "");
      try {
        if (!this.status.peerVerified) {
          throw new WebRTCProtocolError("对端尚未核验指纹", "peer_unverified");
        }
        const rxSess = this._rxById.get(tid);
        if (
          !rxSess ||
          rxSess.owner_id !== this._currentRxOwnerId() ||
          rxSess.connGen !== connGen ||
          !rxSess.consentGranted
        ) {
          throw new WebRTCProtocolError("接收任务不存在或无权完成", "forbidden");
        }

        rxSess.status = "verifying";
        rxSess.speedBps = 0;
        rxSess.etaSeconds = 0;
        this._emitTransfer(rxSess);

        let allVerified = true;
        for (const f of rxSess.files) {
          if (f.entry_type !== "file") {
            f.status = "completed";
            continue;
          }
          if (f.committed_offset !== f.size) {
            throw new WebRTCProtocolError(
              `文件 ${f.file_name} 尚未接收完整 (${f.committed_offset}/${f.size})`,
              "incomplete_file"
            );
          }
          const actualSha = f.hasher ? f.hasher.digestHex() : cryptoMod.sha256HexBytes(new Uint8Array(0));
          f.verified_sha256 = actualSha;
          if (f.expected_sha256) {
            if (actualSha !== f.expected_sha256) {
              if (f.sink) await f.sink.abort();
              f.status = "failed";
              f.error = "全文件 SHA-256 校验失败";
              throw new WebRTCProtocolError(`文件 ${f.file_name} 全文件 SHA-256 校验失败`, "sha256_mismatch");
            }
            f.verified = true;
          } else {
            f.verified = false;
            allVerified = false;
          }
          if (f.sink) {
            f.result = await f.sink.finalize();
            f.sink = null;
          }
          f.status = "completed";
        }

        rxSess.status = "completed";
        rxSess.verified_all = allVerified;
        rxSess.transferred_bytes = rxSess.total_bytes;
        rxSess.speedBps = 0;
        rxSess.etaSeconds = 0;
        this._rxByPrefix.delete(rxSess.tidPrefixHex);
        this._rxAwaitingConsent.delete(tid);
        for (const k of Array.from(this._rxChunkBuffers.keys())) {
          if (k.startsWith(`${rxSess.tidPrefixHex}:`)) this._dropRxChunkBuffer(k);
        }
        this._emitTransfer(rxSess);

        const ack = this._fitSessionAck(
          { type: "complete_ack", req_id: reqId, transfer_id: tid, ok: true },
          rxSess
        );
        this._sendControlOn(dc, connGen, ack);
      } catch (err) {
        const rxSess = this._rxById.get(tid);
        if (rxSess && rxSess.status !== "completed" && rxSess.owner_id === this._currentRxOwnerId()) {
          rxSess.status = "failed";
          rxSess.error = err && err.message ? err.message : String(err);
          await this._releaseRxResources(rxSess, { removeResult: true });
          this._emitTransfer(rxSess);
        }
        try {
          this._sendControlOn(dc, connGen, {
            type: "complete_ack",
            req_id: reqId,
            transfer_id: tid,
            ok: false,
            error: err && err.message ? err.message : String(err),
          });
        } catch {}
      }
    }

    _onRxPause(msg) {
      if (!this.status.peerVerified) return;
      const tid = String(msg.transfer_id || "");
      const rxSess = this._rxById.get(tid);
      if (
        !rxSess ||
        rxSess.owner_id !== this._currentRxOwnerId() ||
        !rxSess.consentGranted ||
        rxSess.status !== "transferring"
      ) {
        return;
      }
      rxSess.status = "paused";
      rxSess.speedBps = 0;
      rxSess.etaSeconds = null;
      rxSess.meter.reset();
      this._emitTransfer(rxSess);
    }

    async _onRxCancel(msg) {
      if (!this.status.peerVerified) return;
      const tid = String(msg.transfer_id || "");
      const rxSess = this._rxById.get(tid);
      if (!rxSess || rxSess.owner_id !== this._currentRxOwnerId()) return;
      rxSess.consentGranted = false;
      rxSess.status = "cancelled";
      rxSess.speedBps = 0;
      rxSess.etaSeconds = null;
      await this._releaseRxResources(rxSess, { removeResult: true });
      this._emitTransfer(rxSess);
    }

    async cleanupCompletedTransfer(transferId) {
      const tx = this.transfers.get(transferId);
      if (!tx) return;
      if (tx.direction === "receive") {
        await this._releaseRxResources(tx, { removeResult: true });
      }
      this.transfers.delete(transferId);
      this._rxById.delete(transferId);
    }

    // ------------------------------------------------------------------
    // Outgoing Sender State Machine (Browser -> Python Desktop / Browser)
    // ------------------------------------------------------------------

    async _computeFileSha256(fileObj, onProgress) {
      if (this._hashFileFn) {
        return this._hashFileFn(fileObj, onProgress);
      }
      const hasher = new shaMod.IncrementalSha256();
      const total = fileObj.size;
      const sliceSize = 2 * 1024 * 1024;
      let off = 0;
      while (off < total) {
        const end = Math.min(total, off + sliceSize);
        const ab = await fileObj.slice(off, end).arrayBuffer();
        hasher.update(new Uint8Array(ab));
        off = end;
        if (onProgress) onProgress(off, total);
      }
      return hasher.digestHex();
    }

    async sendFiles(
      fileItems,
      { clientTransferKey = null, expectedSessionId = "", expectedFingerprint = "" } = {}
    ) {
      // fileItems: Array<{ file: File|Blob, relPath?: string }> OR Array<File>
      const st = this.getStatus();
      const connGen = this._connGen;
      const dcRef = this._dc;
      if (st.state !== "connected" || !this._isChannelLive(dcRef, connGen)) {
        throw new WebRTCProtocolError("WebRTC 通道尚未连接，请先完成口令交换", "not_connected");
      }
      if (!st.peerVerified) {
        throw new WebRTCProtocolError(
          "首次跨网连接尚未核验对端公钥指纹，请核对双方完整指纹并点击「确认指纹无误」后再发送",
          "peer_unverified"
        );
      }
      if (expectedSessionId && st.sessionId !== expectedSessionId) {
        throw new WebRTCProtocolError("跨网连接会话已变更，已取消发送", "connection_changed");
      }
      if (expectedFingerprint && st.remoteFingerprint !== expectedFingerprint) {
        throw new WebRTCProtocolError("跨网对端设备已变更，已取消发送", "connection_changed");
      }

      const normalized = [];
      const seenPaths = new Set();
      for (const item of fileItems || []) {
        const file = item && item.file ? item.file : item;
        if (!file || typeof file.size !== "number" || typeof file.slice !== "function") continue;
        let rel =
          (item && item.relPath) ||
          (file.webkitRelativePath ? file.webkitRelativePath : "") ||
          file.name ||
          "file.bin";
        rel = sanitizeRelPath(rel);
        // Deduplicate colliding filenames inside the same batch
        if (seenPaths.has(rel)) {
          const dot = rel.lastIndexOf(".");
          const stem = dot > 0 ? rel.slice(0, dot) : rel;
          const ext = dot > 0 ? rel.slice(dot) : "";
          let n = 2;
          while (seenPaths.has(`${stem} (${n})${ext}`)) n++;
          rel = `${stem} (${n})${ext}`;
        }
        seenPaths.add(rel);
        normalized.push({ file, relPath: rel, name: basenameFromRel(rel), size: file.size });
      }
      if (!normalized.length) {
        throw new WebRTCProtocolError("未找到可发送的有效文件", "empty_paths");
      }

      const deferredSha256 = this._deferredSha256Channel === dcRef && this._createFileHasherFn &&
        normalized.length === 1 && normalized[0].size > 0 &&
        (!clientTransferKey || String(clientTransferKey).startsWith("rtc-web-stream-"));
      // Keep prehashed and deferred manifests in separate resume namespaces.
      const keySig = normalized
        .map((n) => `${n.relPath}:${n.size}:${n.file.lastModified || 0}`)
        .sort()
        .join("|");
      const keyPrefix = deferredSha256 ? "rtc-web-stream" : "rtc-web";
      const ckey = clientTransferKey || `${keyPrefix}-${cryptoMod.sha256HexString(keySig).slice(0, 24)}`;
      if (this._activeSendKeys.has(ckey)) {
        throw new WebRTCProtocolError("相同的文件批次正在发送中，请勿重复提交", "duplicate_send");
      }
      this._activeSendKeys.add(ckey);

      const localTid = cryptoMod.randomHex(16);
      const totalBytes = normalized.reduce((acc, f) => acc + f.size, 0);
      const title =
        normalized.length === 1
          ? normalized[0].name
          : `${normalized[0].name} 等 ${normalized.length} 个文件`;

      const txView = {
        transfer_id: localTid,
        client_transfer_key: ckey,
        direction: "send",
        peer_device_id: st.remoteDeviceId,
        peer_name: st.remoteName || st.remoteDeviceId,
        status: deferredSha256 ? "awaiting_consent" : "preparing",
        total_files: normalized.length,
        total_bytes: totalBytes,
        transferred_bytes: 0,
        verified_all: false,
        speedBps: 0,
        etaSeconds: null,
        title,
        error: "",
        prepProgress: 0,
        files: normalized.map((n) => ({
          file_id: cryptoMod.randomHex(8),
          entry_type: "file",
          rel_path: n.relPath,
          file_name: n.name,
          size: n.size,
          committed_offset: 0,
          status: "pending",
          expected_sha256: "",
        })),
      };
      this.transfers.set(localTid, txView);
      this._emitTransfer(txView);

      const ctrl = {
        paused: false,
        resumeResolve: null,
        userCancelled: false,
        remoteTid: "",
      };
      this._activeSendTasks.set(localTid, ctrl);

      // Run async send loop without blocking caller
      const donePromise = this._runSendLoop({
        localTid,
        ckey,
        txView,
        normalized,
        ctrl,
        dcRef,
        connGen,
        deferredSha256,
        expectedPeerId: st.remoteDeviceId,
        expectedPeerPub: st.remotePublicKeyB64,
      });

      return { transferId: localTid, done: donePromise };
    }

    pauseSend(localTid) {
      const ctrl = this._activeSendTasks.get(localTid);
      const tx = this.transfers.get(localTid);
      if (!ctrl || !tx) return false;
      ctrl.paused = true;
      tx.status = "paused";
      tx.speedBps = 0;
      tx.etaSeconds = null;
      this._emitTransfer(tx);
      return true;
    }

    resumeSend(localTid) {
      const ctrl = this._activeSendTasks.get(localTid);
      const tx = this.transfers.get(localTid);
      if (!ctrl || !tx) return false;
      ctrl.paused = false;
      if (tx.status === "paused") {
        tx.status = "transferring";
        this._emitTransfer(tx);
      }
      if (ctrl.resumeResolve) {
        const fn = ctrl.resumeResolve;
        ctrl.resumeResolve = null;
        fn();
      }
      return true;
    }

    cancelSend(localTid) {
      const ctrl = this._activeSendTasks.get(localTid);
      const tx = this.transfers.get(localTid);
      if (!ctrl || !tx) return false;
      ctrl.userCancelled = true;
      ctrl.paused = false;
      if (ctrl.resumeResolve) {
        const fn = ctrl.resumeResolve;
        ctrl.resumeResolve = null;
        fn();
      }
      tx.status = "cancelled";
      tx.speedBps = 0;
      tx.etaSeconds = null;
      this._emitTransfer(tx);
      return true;
    }

    async _runSendLoop({
      localTid,
      ckey,
      txView,
      normalized,
      ctrl,
      dcRef,
      connGen,
      deferredSha256,
      expectedPeerId,
      expectedPeerPub,
    }) {
      const meter = new SpeedMeter(3000);
      let fileHasher = null;
      const discardFileHasher = () => {
        if (!fileHasher) return;
        fileHasher.abort().catch(() => {});
        fileHasher = null;
      };
      const assertSamePeer = () => {
        if (ctrl.userCancelled) throw new WebRTCProtocolError("用户已取消发送", "cancelled");
        if (
          !this._isChannelLive(dcRef, connGen) ||
          this.status.remoteDeviceId !== expectedPeerId ||
          this.status.remotePublicKeyB64 !== expectedPeerPub ||
          !this.status.peerVerified
        ) {
          throw new WebRTCProtocolError("WebRTC 连接已断开或目标变更，发送已暂停（断点已保留）", "disconnected");
        }
      };

      try {
        // Legacy receivers and multi-file jobs require a full digest in the initial manifest.
        let hashedDone = 0;
        const entries = [];
        for (let i = 0; i < normalized.length; i++) {
          assertSamePeer();
          const item = normalized[i];
          const sha = deferredSha256 ? "" : await this._computeFileSha256(item.file, (loaded) => {
            txView.prepProgress =
              txView.total_bytes > 0 ? Math.min(100, Math.round(((hashedDone + loaded) / txView.total_bytes) * 100)) : 100;
            this._emitTransfer(txView);
          });
          hashedDone += item.size;
          txView.files[i].expected_sha256 = sha;
          entries.push({
            entry_type: "file",
            rel_path: item.relPath,
            size: item.size,
            sha256: sha,
          });
        }

        // 2. Send init RPC
        assertSamePeer();
        const ack = await this._rpcCall(
          dcRef,
          connGen,
          {
            type: "init",
            client_transfer_key: ckey,
            sender_name: this.deviceName,
            entries,
            ...(deferredSha256 ? { deferred_sha256: true } : {}),
          },
          25000
        );
        if (!ack || !ack.ok) {
          throw new WebRTCProtocolError((ack && ack.error) || "对端初始化接收失败", "init_failed");
        }

        const chunkSize = Number.isSafeInteger(ack.max_chunk_bytes) && ack.max_chunk_bytes >= RTC_DISK_CHUNK_SIZE
          ? RTC_DISK_CHUNK_SIZE
          : LEGACY_RTC_DISK_CHUNK_SIZE;
        const remoteSess = ack.session;
        const remoteTid = String(remoteSess.transfer_id);
        ctrl.remoteTid = remoteTid;
        const tidPrefixBytes = cryptoMod.hexToBytes(remoteTid.slice(0, 16));

        // 3. Await consent if required by receiver
        if (remoteSess.status === "awaiting_consent") {
          txView.status = "awaiting_consent";
          this._emitTransfer(txView);
          const decision = await this._waitForConsent(remoteTid, 180000);
          if (decision === "rejected") {
            txView.status = "rejected";
            txView.error = "对方已拒绝接收";
            this._emitTransfer(txView);
            return txView;
          }
        }

        if (remoteSess.status === "completed" && !deferredSha256) {
          txView.status = "completed";
          txView.transferred_bytes = txView.total_bytes;
          txView.verified_all = Boolean(remoteSess.verified_all);
          for (const f of txView.files) {
            f.committed_offset = f.size;
            f.status = "completed";
          }
          this._emitTransfer(txView);
          return txView;
        }

        // Map remote files by rel_path preserving exact remote array index (file_idx)!
        const remoteFileByRel = new Map();
        const rFiles = Array.isArray(remoteSess.files) ? remoteSess.files : [];
        for (let idx = 0; idx < rFiles.length; idx++) {
          const rf = rFiles[idx];
          remoteFileByRel.set(rf.rel_path, {
            fileIdx: idx,
            fileId: rf.file_id,
            offset: Number(rf.committed_offset || 0),
          });
        }

        for (let i = 0; i < txView.files.length; i++) {
          const rm = remoteFileByRel.get(txView.files[i].rel_path);
          if (rm) txView.files[i].committed_offset = rm.offset;
        }
        txView.transferred_bytes = txView.files.reduce((acc, f) => acc + f.committed_offset, 0);
        txView.status = "transferring";
        meter.record(txView.transferred_bytes);
        this._emitTransfer(txView);

        const fileHashes = Object.create(null);
        // 4. Stream negotiated disk chunks split into <=32 KiB LDWF SCTP frames
        for (let i = 0; i < normalized.length; i++) {
          const item = normalized[i];
          const localFileView = txView.files[i];
          if (item.size === 0) {
            localFileView.status = "completed";
            continue;
          }
          const rm = remoteFileByRel.get(item.relPath);
          if (!rm) throw new WebRTCProtocolError(`对端清单缺少文件 ${item.relPath}`, "manifest_mismatch");

          let offset = rm.offset;
          let retries = 0;
          if (deferredSha256 && offset === 0) {
            fileHasher = await this._createFileHasherFn().catch(() => null);
          }

          while (offset < item.size) {
            if (ctrl.userCancelled) {
              if (this._isChannelLive(dcRef, connGen)) {
                try {
                  this._sendControlOn(dcRef, connGen, { type: "cancel", transfer_id: remoteTid });
                } catch {}
              }
              return txView;
            }
            if (ctrl.paused) {
              if (this._isChannelLive(dcRef, connGen)) {
                try {
                  this._sendControlOn(dcRef, connGen, { type: "pause", transfer_id: remoteTid });
                } catch {}
              }
              meter.reset();
              await new Promise((resolve) => {
                ctrl.resumeResolve = resolve;
              });
              if (ctrl.userCancelled) {
                if (this._isChannelLive(dcRef, connGen)) {
                  try {
                    this._sendControlOn(dcRef, connGen, { type: "cancel", transfer_id: remoteTid });
                  } catch {}
                }
                return txView;
              }
            }

            assertSamePeer();
            const readLen = Math.min(chunkSize, item.size - offset);
            const ab = await item.file.slice(offset, offset + readLen).arrayBuffer();
            const chunkBytes = new Uint8Array(ab);
            if (!chunkBytes.length) break;
            let chunkSha = fileHasher && await fileHasher.addChunk(chunkBytes).catch(() => "");
            if (!chunkSha) {
              discardFileHasher();
              chunkSha = await sha256ChunkHex(chunkBytes);
            }

            let pos = 0;
            while (pos < chunkBytes.length) {
              assertSamePeer();
              await this._waitBackpressureOn(dcRef, connGen, () => ctrl.userCancelled);
              const frameCap = this._effectiveFramePayloadSize();
              const piece = chunkBytes.subarray(pos, pos + frameCap);
              const frame = encodeBinaryFrame(rm.fileIdx, tidPrefixBytes, offset + pos, piece);
              dcRef.send(frame);
              pos += piece.length;
            }

            const cAck = await this._rpcCall(
              dcRef,
              connGen,
              {
                type: "chunk_commit",
                transfer_id: remoteTid,
                file_id: rm.fileId,
                file_idx: rm.fileIdx,
                offset,
                length: chunkBytes.length,
                chunk_sha256: chunkSha,
              },
              45000
            );

            if (!cAck || !cAck.ok) {
              discardFileHasher();
              if (cAck && typeof cAck.committed_offset === "number") {
                offset = cAck.committed_offset;
                localFileView.committed_offset = offset;
                retries++;
                if (retries > 8) {
                  throw new WebRTCProtocolError("WebRTC 偏移重同步重试次数过多", "offset_sync_failed");
                }
                continue;
              }
              throw new WebRTCProtocolError((cAck && cAck.error) || "分块落盘失败", "chunk_failed");
            }

            retries = 0;
            const nextOffset = Number(cAck.committed_offset);
            if (nextOffset !== offset + chunkBytes.length) discardFileHasher();
            offset = nextOffset;
            localFileView.committed_offset = offset;
            localFileView.status = offset >= item.size ? "verifying" : "transferring";
            txView.transferred_bytes = txView.files.reduce((acc, f) => acc + f.committed_offset, 0);
            txView.speedBps = meter.record(txView.transferred_bytes);
            txView.etaSeconds = meter.estimateEta(txView.total_bytes - txView.transferred_bytes, txView.speedBps);
            this._emitTransfer(txView);
          }

          if (deferredSha256) {
            assertSamePeer();
            txView.status = "verifying";
            txView.speedBps = 0;
            txView.etaSeconds = 0;
            this._emitTransfer(txView);
            let hash = fileHasher && await fileHasher.finish().catch(() => "");
            if (!hash) {
              // Resumed or resynchronized sends need the full digest, including the committed prefix.
              discardFileHasher();
              hash = await this._computeFileSha256(item.file);
            }
            fileHasher = null;
            fileHashes[rm.fileId] = hash;
          }
        }

        // 5. Complete & wait for remote SHA-256 verification + publish
        assertSamePeer();
        txView.status = "verifying";
        txView.speedBps = 0;
        txView.etaSeconds = 0;
        this._emitTransfer(txView);

        const compAck = await this._rpcCall(
          dcRef,
          connGen,
          { type: "complete", transfer_id: remoteTid, ...(deferredSha256 ? { file_hashes: fileHashes } : {}) },
          180000
        );
        if (!compAck || !compAck.ok) {
          throw new WebRTCProtocolError((compAck && compAck.error) || "对端完整性校验失败", "verify_failed");
        }
        const compSess = compAck.session || {};
        if (compSess.status !== "completed") {
          throw new WebRTCProtocolError(compSess.error || "对端文件发布未完成", "publish_failed");
        }

        txView.status = "completed";
        txView.verified_all = Boolean(compSess.verified_all);
        txView.transferred_bytes = txView.total_bytes;
        txView.speedBps = 0;
        txView.etaSeconds = 0;
        for (const f of txView.files) f.status = "completed";
        this._emitTransfer(txView);
        return txView;
      } catch (err) {
        if (ctrl.userCancelled) {
          if (ctrl.remoteTid && this._isChannelLive(dcRef, connGen)) {
            try {
              this._sendControlOn(dcRef, connGen, { type: "cancel", transfer_id: ctrl.remoteTid });
            } catch {}
          }
          txView.status = "cancelled";
          txView.speedBps = 0;
          txView.etaSeconds = null;
          this._emitTransfer(txView);
          return txView;
        }
        const isDisconnect = err && err.stage === "disconnected";
        txView.status = isDisconnect ? "paused" : "failed";
        txView.error = err && err.message ? err.message : String(err);
        txView.speedBps = 0;
        txView.etaSeconds = null;
        this._emitTransfer(txView);
        throw err;
      } finally {
        discardFileHasher();
        this._activeSendTasks.delete(localTid);
        this._activeSendKeys.delete(ckey);
      }
    }
  }

  return {
    DATACHANNEL_LABEL,
    FRAME_MAGIC,
    FRAME_HEADER_SIZE,
    FRAME_PAYLOAD_SIZE,
    RTC_DISK_CHUNK_SIZE,
    MAX_RX_CHUNK_BUFFER,
    MAX_TOTAL_RX_BUFFER_BYTES,
    MAX_ACTIVE_RX_TRANSFERS,
    MAX_CONTROL_MSG_BYTES,
    DEFAULT_REMOTE_MAX_MSG_BYTES,
    DC_HIGH_WATERMARK,
    DC_LOW_WATERMARK,
    MAX_MEMORY_FILE_BYTES,
    MAX_MEMORY_TOTAL_BYTES,
    STUN_PRESETS,
    WebRTCProtocolError,
    encodeBinaryFrame,
    decodeBinaryFrame,
    sanitizeRelPath,
    basenameFromRel,
    SpeedMeter,
    BrowserTrustStore,
    AdaptiveReceiveStorage,
    validateRoomSignalingUrl,
    publishRoomSignal,
    fetchRoomSignal,
    analyzeRTCStats,
    WebRTCTransferEngine,
  };
});
