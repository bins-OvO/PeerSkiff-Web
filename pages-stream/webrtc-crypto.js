/* PeerSkiff WebRTC Cryptographic Identity, Signal Token (LDW1/LDW2), and RFC 8032 Ed25519 Module.
 *
 * Strictly wire-compatible with peerskiff/webrtc_transport.py and peerskiff/identity.py:
 * - Signal tokens: LDW1: (offer) / LDW2: (answer) + base64url(zlib(utf8_json))
 * - Canonical framing: 4-byte big-endian UTF-8 byte-length prefixes
 * - Signature domain: "LANDROP-WEBRTC-SIG-V2"
 * - Safety code domain: "LanDrop-RTC-SAS-V2" (64-bit unsigned BE % 1_000_000)
 * - Ed25519 backend: native WebCrypto (non-extractable IndexedDB CryptoKey) probed once at startup,
 *   with audited RFC 8032 pure-JS BigInt fallback ONLY when native WebCrypto Ed25519 is unavailable.
 */

"use strict";

(function (root, factory) {
  if (typeof module !== "undefined" && module.exports) {
    const shaMod = require("./sha256-worker.js");
    module.exports = factory(shaMod);
  } else {
    root.LanDropCrypto = factory({
      IncrementalSha256: root.IncrementalSha256,
      sha256Bytes: root.sha256Bytes,
      sha256String: root.sha256String,
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (shaMod) {
  const OFFER_PREFIX = "LDW1:";
  const ANSWER_PREFIX = "LDW2:";
  const MAX_RAW_PASTE_LEN = 48 * 1024;
  const MAX_SIGNAL_ENCODED_LEN = 32 * 1024;
  const MAX_SIGNAL_DECOMPRESSED_LEN = 64 * 1024;
  const MAX_SDP_LEN = 48 * 1024;
  const MAX_ICE_CANDIDATES_IN_SDP = 64;
  const SIGNAL_TTL_SECONDS = 600;
  const MAX_SIGNAL_TTL_SECONDS = 3600;
  const DEFAULT_REMOTE_MAX_MSG_BYTES = 64 * 1024;
  const MIN_PROTOCOL_MAX_MSG_BYTES = 1024;
  const MAX_CONTROL_MSG_BYTES = 128 * 1024;

  const TEXT_ENC = new TextEncoder();
  const TEXT_DEC_FATAL = new TextDecoder("utf-8", { fatal: true });

  class WebRTCSignalError extends Error {
    constructor(message, stage = "invalid_signal") {
      super(message);
      this.name = "WebRTCSignalError";
      this.stage = stage;
    }
  }

  // ------------------------------------------------------------------
  // Byte & Encoding Utilities
  // ------------------------------------------------------------------

  function getRandomBytes(len) {
    const out = new Uint8Array(len);
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      crypto.getRandomValues(out);
      return out;
    }
    if (typeof require === "function") {
      const nodeCrypto = require("node:crypto");
      return new Uint8Array(nodeCrypto.randomBytes(len));
    }
    throw new WebRTCSignalError("当前运行环境缺少安全随机数生成器 (CSPRNG)", "crypto_unavailable");
  }

  function randomHex(byteCount) {
    return bytesToHex(getRandomBytes(byteCount));
  }

  function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function hexToBytes(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new Error("无效的十六进制字符串");
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function concatBytes(arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let pos = 0;
    for (const a of arrays) {
      out.set(a, pos);
      pos += a.length;
    }
    return out;
  }

  function b64uEncode(bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (typeof Buffer !== "undefined" && typeof Buffer.from === "function") {
      return Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength)
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
    }
    const chunks = [];
    const step = 0x8000;
    for (let i = 0; i < u8.length; i += step) {
      chunks.push(String.fromCharCode.apply(null, u8.subarray(i, i + step)));
    }
    return btoa(chunks.join(""))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }

  function b64uDecode(text) {
    if (typeof text !== "string" || !text || text.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(text)) {
      throw new WebRTCSignalError("base64url 格式无效", "invalid_signal");
    }
    const padLen = (4 - (text.length % 4)) % 4;
    const std = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
    if (typeof Buffer !== "undefined" && typeof Buffer.from === "function") {
      const buf = Buffer.from(std, "base64");
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    const bin = atob(std);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function sha256HexBytes(bytes) {
    return shaMod.sha256Bytes(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  }

  function sha256HexString(str) {
    return shaMod.sha256String(String(str));
  }

  function sha256RawBytes(bytes) {
    return hexToBytes(sha256HexBytes(bytes));
  }

  function lenFramed(domainStr, fields) {
    const domainBytes = TEXT_ENC.encode(domainStr);
    const encodedFields = fields.map((f) => TEXT_ENC.encode(String(f)));
    let total = 4 + domainBytes.length;
    for (const f of encodedFields) total += 4 + f.length;

    const out = new Uint8Array(total);
    const view = new DataView(out.buffer);
    let pos = 0;
    view.setUint32(pos, domainBytes.length, false);
    pos += 4;
    out.set(domainBytes, pos);
    pos += domainBytes.length;

    for (const f of encodedFields) {
      view.setUint32(pos, f.length, false);
      pos += 4;
      out.set(f, pos);
      pos += f.length;
    }
    return out;
  }

  function publicKeyFingerprint(publicKeyB64) {
    let raw;
    try {
      raw = b64uDecode(publicKeyB64);
    } catch {
      raw = TEXT_ENC.encode(String(publicKeyB64 || ""));
    }
    const digest = sha256HexBytes(raw).slice(0, 16).toUpperCase();
    return `${digest.slice(0, 4)}-${digest.slice(4, 8)}-${digest.slice(8, 12)}-${digest.slice(12, 16)}`;
  }

  function asciiCompare(a, b) {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
  }

  function deriveWebRTCSafetyCode({ sid, localPub, remotePub, localDtlsFp, remoteDtlsFp }) {
    const pubs = [String(localPub || ""), String(remotePub || "")].sort(asciiCompare);
    const fps = [
      String(localDtlsFp || "").toLowerCase(),
      String(remoteDtlsFp || "").toLowerCase(),
    ].sort(asciiCompare);
    const material = lenFramed("LanDrop-RTC-SAS-V2", [
      String(sid || ""),
      pubs[0],
      pubs[1],
      fps[0],
      fps[1],
    ]);
    const digest = sha256RawBytes(material);
    const view = new DataView(digest.buffer, digest.byteOffset, 8);
    const val = view.getBigUint64(0, false) % 1000000n;
    return val.toString().padStart(6, "0");
  }

  // ------------------------------------------------------------------
  // FIPS 180-4 SHA-512 + RFC 8032 Ed25519 Pure-JS Fallback
  // (Used ONLY when native WebCrypto Ed25519 is unavailable at startup)
  // ------------------------------------------------------------------

  const MASK64 = 0xffffffffffffffffn;
  const SHA512_K = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
  ];
  const SHA512_IV = [
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
  ];

  function rotr64(x, n) {
    return ((x >> n) | (x << (64n - n))) & MASK64;
  }

  function sha512Bytes(input) {
    const data = input instanceof Uint8Array ? input : new Uint8Array(input);
    const bitLen = BigInt(data.length) * 8n;
    const rem = (data.length + 17) % 128;
    const padZeroLen = rem === 0 ? 0 : 128 - rem;
    const padded = new Uint8Array(data.length + 1 + padZeroLen + 16);
    padded.set(data, 0);
    padded[data.length] = 0x80;
    const pView = new DataView(padded.buffer);
    pView.setBigUint64(padded.length - 16, bitLen >> 64n, false);
    pView.setBigUint64(padded.length - 8, bitLen & MASK64, false);

    const H = SHA512_IV.slice();
    const W = new Array(80);
    for (let off = 0; off < padded.length; off += 128) {
      for (let i = 0; i < 16; i++) {
        W[i] = pView.getBigUint64(off + i * 8, false);
      }
      for (let i = 16; i < 80; i++) {
        const s0 = rotr64(W[i - 15], 1n) ^ rotr64(W[i - 15], 8n) ^ (W[i - 15] >> 7n);
        const s1 = rotr64(W[i - 2], 19n) ^ rotr64(W[i - 2], 61n) ^ (W[i - 2] >> 6n);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & MASK64;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 80; i++) {
        const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
        const ch = (e & f) ^ ((~e & MASK64) & g);
        const t1 = (h + S1 + ch + SHA512_K[i] + W[i]) & MASK64;
        const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & MASK64;
        h = g;
        g = f;
        f = e;
        e = (d + t1) & MASK64;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) & MASK64;
      }
      H[0] = (H[0] + a) & MASK64;
      H[1] = (H[1] + b) & MASK64;
      H[2] = (H[2] + c) & MASK64;
      H[3] = (H[3] + d) & MASK64;
      H[4] = (H[4] + e) & MASK64;
      H[5] = (H[5] + f) & MASK64;
      H[6] = (H[6] + g) & MASK64;
      H[7] = (H[7] + h) & MASK64;
    }

    const out = new Uint8Array(64);
    const oView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) {
      oView.setBigUint64(i * 8, H[i], false);
    }
    return out;
  }

  // RFC 8032 Ed25519 curve constants
  const ED_P = (1n << 255n) - 19n;
  const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;

  function modP(a) {
    const r = a % ED_P;
    return r >= 0n ? r : r + ED_P;
  }

  function modL(a) {
    const r = a % ED_L;
    return r >= 0n ? r : r + ED_L;
  }

  function modPow(base, exp, mod) {
    let result = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % mod;
      b = (b * b) % mod;
      e >>= 1n;
    }
    return result;
  }

  function modInvP(a) {
    return modPow(a, ED_P - 2n, ED_P);
  }

  const ED_D = modP(-121665n * modInvP(121666n));
  const ED_I = modPow(2n, (ED_P - 1n) / 4n, ED_P); // sqrt(-1) mod p
  const ED_BY = modP(4n * modInvP(5n));
  const ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
  const ED_BASE = [ED_BX, ED_BY, 1n, modP(ED_BX * ED_BY)];
  const ED_ZERO = [0n, 1n, 1n, 0n];

  function edPointAdd(P, Q) {
    const [X1, Y1, Z1, T1] = P;
    const [X2, Y2, Z2, T2] = Q;
    const A = modP((Y1 - X1) * (Y2 - X2));
    const B = modP((Y1 + X1) * (Y2 + X2));
    const C = modP(2n * T1 * T2 * ED_D);
    const D = modP(2n * Z1 * Z2);
    const E = modP(B - A);
    const F = modP(D - C);
    const G = modP(D + C);
    const H = modP(B + A);
    return [modP(E * F), modP(G * H), modP(F * G), modP(E * H)];
  }

  function edPointDouble(P) {
    return edPointAdd(P, P);
  }

  function edPointMul(P, scalar) {
    let Q = ED_ZERO;
    let R = P;
    let k = scalar;
    while (k > 0n) {
      if (k & 1n) Q = edPointAdd(Q, R);
      R = edPointDouble(R);
      k >>= 1n;
    }
    return Q;
  }

  function edPointEqual(P, Q) {
    return modP(P[0] * Q[2] - Q[0] * P[2]) === 0n && modP(P[1] * Q[2] - Q[1] * P[2]) === 0n;
  }

  function bytesToBigIntLE(bytes) {
    let val = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) {
      val = (val << 8n) | BigInt(bytes[i]);
    }
    return val;
  }

  function bigIntToBytes32LE(val) {
    const out = new Uint8Array(32);
    let n = val;
    for (let i = 0; i < 32; i++) {
      out[i] = Number(n & 0xffn);
      n >>= 8n;
    }
    return out;
  }

  function edEncodePoint(P) {
    const zInv = modInvP(P[2]);
    const x = modP(P[0] * zInv);
    const y = modP(P[1] * zInv);
    const enc = bigIntToBytes32LE(y);
    if (x & 1n) enc[31] |= 0x80;
    return enc;
  }

  function edDecodePoint(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return null;
    const signBit = (bytes[31] >> 7) & 1;
    const copy = bytes.slice();
    copy[31] &= 0x7f;
    const y = bytesToBigIntLE(copy);
    if (y >= ED_P) return null;
    const y2 = modP(y * y);
    const u = modP(y2 - 1n);
    const v = modP(ED_D * y2 + 1n);
    const v3 = modP(v * v * v);
    const v7 = modP(v3 * v3 * v);
    let x = modP(u * v3 * modPow(modP(u * v7), (ED_P - 5n) / 8n, ED_P));
    const vx2 = modP(v * x * x);
    if (vx2 !== u) {
      if (vx2 === modP(-u)) {
        x = modP(x * ED_I);
      } else {
        return null;
      }
    }
    if (x === 0n && signBit === 1) return null;
    if (Number(x & 1n) !== signBit) x = modP(-x);
    return [x, y, 1n, modP(x * y)];
  }

  function edClampScalar(h32) {
    const c = h32.slice(0, 32);
    c[0] &= 248;
    c[31] &= 127;
    c[31] |= 64;
    return bytesToBigIntLE(c);
  }

  const rfc8032Ed25519 = {
    name: "rfc8032-js",
    generateSeed() {
      return getRandomBytes(32);
    },
    publicKeyFromSeed(seed) {
      if (!(seed instanceof Uint8Array) || seed.length !== 32) {
        throw new Error("Ed25519 私钥种子必须为 32 字节");
      }
      const h = sha512Bytes(seed);
      const a = edClampScalar(h);
      return edEncodePoint(edPointMul(ED_BASE, a));
    },
    sign(seed, message) {
      const msg = message instanceof Uint8Array ? message : new Uint8Array(message);
      const h = sha512Bytes(seed);
      const a = edClampScalar(h);
      const prefix = h.subarray(32, 64);
      const pub = edEncodePoint(edPointMul(ED_BASE, a));
      const r = modL(bytesToBigIntLE(sha512Bytes(concatBytes([prefix, msg]))));
      const R = edEncodePoint(edPointMul(ED_BASE, r));
      const k = modL(bytesToBigIntLE(sha512Bytes(concatBytes([R, pub, msg]))));
      const S = modL(r + k * a);
      return concatBytes([R, bigIntToBytes32LE(S)]);
    },
    verify(publicKeyBytes, message, signatureBytes) {
      try {
        if (
          !(publicKeyBytes instanceof Uint8Array) ||
          publicKeyBytes.length !== 32 ||
          !(signatureBytes instanceof Uint8Array) ||
          signatureBytes.length !== 64
        ) {
          return false;
        }
        const msg = message instanceof Uint8Array ? message : new Uint8Array(message);
        const A = edDecodePoint(publicKeyBytes);
        if (!A) return false;
        // Reject identity & all small-order (order 1, 2, 4, 8) degenerate public keys!
        if (edPointEqual(edPointMul(A, 8n), ED_ZERO)) return false;
        const Rbytes = signatureBytes.subarray(0, 32);
        const Sbytes = signatureBytes.subarray(32, 64);
        const R = edDecodePoint(Rbytes);
        if (!R) return false;
        const S = bytesToBigIntLE(Sbytes);
        if (S >= ED_L) return false;
        const k = modL(bytesToBigIntLE(sha512Bytes(concatBytes([Rbytes, publicKeyBytes, msg]))));
        // Cofactor-multiplied verification per RFC 8032 Section 5.1.7: [8][S]B == [8]R + [8][k]A
        const lhs = edPointMul(edPointMul(ED_BASE, S), 8n);
        const rhs = edPointMul(edPointAdd(R, edPointMul(A, k)), 8n);
        return edPointEqual(lhs, rhs);
      } catch {
        return false;
      }
    },
  };

  // ------------------------------------------------------------------
  // Startup-Probed Ed25519 Backend Selection (Never switches on verify error)
  // ------------------------------------------------------------------

  let _ed25519BackendPromise = null;

  async function probeEd25519Backend(forceBackend = null) {
    if (forceBackend === "rfc8032-js") return "rfc8032-js";
    if (forceBackend === "webcrypto") return "webcrypto";
    if (_ed25519BackendPromise) return _ed25519BackendPromise;

    _ed25519BackendPromise = (async () => {
      try {
        if (typeof crypto === "undefined" || !crypto.subtle) return "rfc8032-js";
        const kp = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
        const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
        if (pub.length !== 32) return "rfc8032-js";
        const sample = TEXT_ENC.encode("landrop-probe");
        const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", kp.privateKey, sample));
        const imported = await crypto.subtle.importKey("raw", pub, "Ed25519", false, ["verify"]);
        const ok = await crypto.subtle.verify("Ed25519", imported, sig, sample);
        return ok && sig.length === 64 ? "webcrypto" : "rfc8032-js";
      } catch {
        return "rfc8032-js";
      }
    })();
    return _ed25519BackendPromise;
  }

  async function verifyEd25519Signature(publicKeyB64, dataBytes, signatureB64, forceBackend = null) {
    let pubRaw;
    let sigRaw;
    try {
      pubRaw = b64uDecode(publicKeyB64);
      sigRaw = b64uDecode(signatureB64);
    } catch {
      return false;
    }
    if (pubRaw.length !== 32 || sigRaw.length !== 64) return false;

    const backend = await probeEd25519Backend(forceBackend);
    const msg = dataBytes instanceof Uint8Array ? dataBytes : new Uint8Array(dataBytes);
    if (backend === "webcrypto") {
      try {
        const key = await crypto.subtle.importKey("raw", pubRaw, "Ed25519", false, ["verify"]);
        return Boolean(await crypto.subtle.verify("Ed25519", key, sigRaw, msg));
      } catch {
        // NEVER fall back on verification failure!
        return false;
      }
    }
    return rfc8032Ed25519.verify(pubRaw, msg, sigRaw);
  }

  // ------------------------------------------------------------------
  // Browser Identity Persistence (IndexedDB only, never localStorage)
  // ------------------------------------------------------------------

  const IDB_NAME = "landrop_webrtc_identity_v1";
  const IDB_STORE = "identity";
  const IDB_RECORD_KEY = "local_device";

  function openIdentityDB() {
    if (typeof indexedDB === "undefined") return Promise.resolve(null);
    return new Promise((resolve) => {
      try {
        const req = indexedDB.open(IDB_NAME, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(IDB_STORE)) {
            db.createObjectStore(IDB_STORE);
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  }

  function idbGet(db, key) {
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, "readonly");
        const req = tx.objectStore(IDB_STORE).get(key);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  }

  function idbPut(db, key, val) {
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, "readwrite");
        tx.objectStore(IDB_STORE).put(val, key);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch {
        resolve(false);
      }
    });
  }

  function idbDelete(db, key) {
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, "readwrite");
        tx.objectStore(IDB_STORE).delete(key);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch {
        resolve(false);
      }
    });
  }

  class BrowserDeviceIdentity {
    constructor({ deviceId, backend, publicKeyBytes, privateKey = null, seed = null, persisted = false }) {
      this.deviceId = deviceId;
      this.backend = backend; // "webcrypto" | "rfc8032-js"
      this.publicKeyBytes = publicKeyBytes;
      this.publicKeyB64 = b64uEncode(publicKeyBytes);
      this.fingerprint = publicKeyFingerprint(this.publicKeyB64);
      this._privateKey = privateKey;
      this._seed = seed;
      this.persisted = persisted;
    }

    async sign(dataBytes) {
      const msg = dataBytes instanceof Uint8Array ? dataBytes : new Uint8Array(dataBytes);
      if (this.backend === "webcrypto") {
        const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", this._privateKey, msg));
        return b64uEncode(sig);
      }
      return b64uEncode(rfc8032Ed25519.sign(this._seed, msg));
    }

    static async createEphemeral({ deviceId = null, forceBackend = null } = {}) {
      const backend = await probeEd25519Backend(forceBackend);
      const id = deviceId || `web-${randomHex(6)}`;
      if (backend === "webcrypto") {
        const kp = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
        const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
        return new BrowserDeviceIdentity({
          deviceId: id,
          backend: "webcrypto",
          publicKeyBytes: pub,
          privateKey: kp.privateKey,
          persisted: false,
        });
      }
      const seed = rfc8032Ed25519.generateSeed();
      const pub = rfc8032Ed25519.publicKeyFromSeed(seed);
      return new BrowserDeviceIdentity({
        deviceId: id,
        backend: "rfc8032-js",
        publicKeyBytes: pub,
        seed,
        persisted: false,
      });
    }

    static async loadOrCreate({ forceReset = false } = {}) {
      const backend = await probeEd25519Backend();
      const db = await openIdentityDB();

      if (db && !forceReset) {
        const saved = await idbGet(db, IDB_RECORD_KEY);
        if (saved && saved.backend === backend && typeof saved.deviceId === "string" && saved.publicKeyBytes) {
          const pubBytes =
            saved.publicKeyBytes instanceof Uint8Array
              ? saved.publicKeyBytes
              : new Uint8Array(saved.publicKeyBytes);
          if (backend === "webcrypto" && saved.privateKey && pubBytes.length === 32) {
            return new BrowserDeviceIdentity({
              deviceId: saved.deviceId,
              backend: "webcrypto",
              publicKeyBytes: pubBytes,
              privateKey: saved.privateKey,
              persisted: true,
            });
          }
          if (backend === "rfc8032-js" && saved.seed) {
            const seed = saved.seed instanceof Uint8Array ? saved.seed : new Uint8Array(saved.seed);
            if (seed.length === 32 && pubBytes.length === 32) {
              return new BrowserDeviceIdentity({
                deviceId: saved.deviceId,
                backend: "rfc8032-js",
                publicKeyBytes: pubBytes,
                seed,
                persisted: true,
              });
            }
          }
        }
      }

      const fresh = await BrowserDeviceIdentity.createEphemeral();
      if (db) {
        const rec =
          fresh.backend === "webcrypto"
            ? {
                version: 1,
                backend: "webcrypto",
                deviceId: fresh.deviceId,
                publicKeyBytes: fresh.publicKeyBytes,
                privateKey: fresh._privateKey,
                createdAt: Date.now(),
              }
            : {
                version: 1,
                backend: "rfc8032-js",
                deviceId: fresh.deviceId,
                publicKeyBytes: fresh.publicKeyBytes,
                seed: fresh._seed,
                createdAt: Date.now(),
              };
        fresh.persisted = await idbPut(db, IDB_RECORD_KEY, rec);
      }
      return fresh;
    }

    static async clearPersisted() {
      const db = await openIdentityDB();
      if (db) await idbDelete(db, IDB_RECORD_KEY);
    }
  }

  // ------------------------------------------------------------------
  // Bounded RFC 1950 Zlib Compression / Decompression
  // ------------------------------------------------------------------

  async function compressZlib(rawBytes) {
    const data = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    if (typeof CompressionStream === "function") {
      const cs = new CompressionStream("deflate");
      const writer = cs.writable.getWriter();
      const writePromise = writer
        .write(data)
        .then(() => writer.close())
        .catch((err) => {
          throw err;
        });
      // Prevent unhandled rejection if reader fails early
      writePromise.catch(() => {});
      const reader = cs.readable.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.length;
        }
        await writePromise;
      } finally {
        try {
          reader.releaseLock();
        } catch {}
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.length;
      }
      return out;
    }
    if (typeof require === "function") {
      const zlib = require("node:zlib");
      const buf = zlib.deflateSync(Buffer.from(data), { level: 9 });
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    throw new WebRTCSignalError(
      "当前浏览器不支持标准 CompressionStream (deflate)，请升级浏览器（Chrome 80+ / Safari 16.4+ / Firefox 113+）",
      "browser_unsupported"
    );
  }

  function validateZlibHeader(buf) {
    if (!(buf instanceof Uint8Array) || buf.length < 6) {
      throw new WebRTCSignalError("口令压缩数据不完整", "invalid_signal");
    }
    const cmf = buf[0];
    const flg = buf[1];
    if ((cmf & 0x0f) !== 8 || ((cmf << 8) + flg) % 31 !== 0 || (flg & 0x20) !== 0) {
      throw new WebRTCSignalError("口令 zlib 压缩头无效", "invalid_signal");
    }
  }

  async function decompressZlibBounded(compressedBytes, maxBytes = MAX_SIGNAL_DECOMPRESSED_LEN) {
    const data = compressedBytes instanceof Uint8Array ? compressedBytes : new Uint8Array(compressedBytes);
    validateZlibHeader(data);

    if (typeof DecompressionStream === "function") {
      const ds = new DecompressionStream("deflate");
      const writer = ds.writable.getWriter();
      let writeErr = null;
      const writePromise = writer
        .write(data)
        .then(() => writer.close())
        .catch((err) => {
          writeErr = err;
        });

      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          total += value.length;
          if (total > maxBytes) {
            try {
              await reader.cancel("decompression limit exceeded");
            } catch {}
            try {
              await writer.abort("decompression limit exceeded");
            } catch {}
            throw new WebRTCSignalError("口令解压数据超出 64 KiB 安全上限，已拒绝", "invalid_signal");
          }
          chunks.push(value);
        }
        await writePromise;
        if (writeErr) {
          throw new WebRTCSignalError("口令解压失败或包含多余尾部数据", "invalid_signal");
        }
      } catch (err) {
        if (err instanceof WebRTCSignalError) throw err;
        throw new WebRTCSignalError(`口令解压失败或格式损坏: ${err && err.message ? err.message : err}`, "invalid_signal");
      } finally {
        try {
          reader.releaseLock();
        } catch {}
      }

      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.length;
      }
      return out;
    }

    throw new WebRTCSignalError(
      "当前浏览器不支持标准 DecompressionStream (deflate)，请升级浏览器（Chrome 80+ / Safari 16.4+ / Firefox 113+）",
      "browser_unsupported"
    );
  }

  // ------------------------------------------------------------------
  // SDP Inspection & Signal Token Codec (LDW1 / LDW2)
  // ------------------------------------------------------------------

  function extractDtlsFingerprint(sdp) {
    const lines = String(sdp || "").split(/\r?\n/);
    for (const line of lines) {
      const s = line.trim();
      if (s.toLowerCase().startsWith("a=fingerprint:")) {
        return s.slice("a=fingerprint:".length).trim().toLowerCase();
      }
    }
    return "";
  }

  function extractMaxMessageSize(sdp) {
    const lines = String(sdp || "").split(/\r?\n/);
    for (const line of lines) {
      const s = line.trim();
      if (s.toLowerCase().startsWith("a=max-message-size:")) {
        const raw = s.slice("a=max-message-size:".length).trim();
        const val = Number.parseInt(raw, 10);
        if (Number.isFinite(val)) {
          if (val === 0) return MAX_CONTROL_MSG_BYTES;
          if (val > 0) {
            return Math.min(val, MAX_CONTROL_MSG_BYTES);
          }
        }
      }
    }
    return DEFAULT_REMOTE_MAX_MSG_BYTES;
  }

  function validateSdpStructure(sdp) {
    if (typeof sdp !== "string" || !sdp || sdp.length > MAX_SDP_LEN) {
      throw new WebRTCSignalError("SDP 内容为空或超过安全长度上限", "invalid_signal");
    }
    let hasUfrag = false;
    let hasPwd = false;
    let hasFp = false;
    let candCount = 0;
    const lines = sdp.split(/\r?\n/);
    for (const line of lines) {
      const s = line.trim();
      if (s.startsWith("a=ice-ufrag:")) hasUfrag = true;
      else if (s.startsWith("a=ice-pwd:")) hasPwd = true;
      else if (s.startsWith("a=fingerprint:")) hasFp = true;
      else if (s.startsWith("a=candidate:")) candCount++;
    }
    if (!hasUfrag || !hasPwd || !hasFp) {
      throw new WebRTCSignalError("信令 SDP 缺少必需的 ICE/DTLS 安全参数", "invalid_signal");
    }
    if (candCount > MAX_ICE_CANDIDATES_IN_SDP) {
      throw new WebRTCSignalError(`信令 SDP 候选地址数量超限 (${candCount})`, "invalid_signal");
    }
    return candCount;
  }

  function signalSigningBytes(envelope) {
    const sdpHash = sha256HexString(String(envelope.sdp || ""));
    return lenFramed("LANDROP-WEBRTC-SIG-V2", [
      String(envelope.kind || ""),
      String(envelope.sid || ""),
      String(envelope.exp !== undefined && envelope.exp !== null ? envelope.exp : ""),
      String(envelope.offer_hash || ""),
      String(envelope.device_id || ""),
      String(envelope.public_key_b64 || ""),
      sdpHash,
    ]);
  }

  function detectBrowserPlatform() {
    if (typeof navigator === "undefined") return "Web";
    const ua = navigator.userAgent || "";
    if (/iPhone|iPad|iPod/i.test(ua)) return "Web-iOS";
    if (/Android/i.test(ua)) return "Web-Android";
    if (/Windows/i.test(ua)) return "Web-Windows";
    if (/Mac OS X|Macintosh/i.test(ua)) return "Web-macOS";
    if (/Linux/i.test(ua)) return "Web-Linux";
    return "Web";
  }

  async function encodeSignalToken({
    kind,
    sid,
    sdp,
    deviceId,
    deviceName,
    identity,
    platformName = null,
    offerHash = "",
    ttlSeconds = SIGNAL_TTL_SECONDS,
    nowSec = null,
  }) {
    if (kind !== "offer" && kind !== "answer") {
      throw new WebRTCSignalError("未知的信令类型", "invalid_signal");
    }
    validateSdpStructure(sdp);
    const now = nowSec !== null ? Math.floor(nowSec) : Math.floor(Date.now() / 1000);
    const envelope = {
      v: 1,
      kind,
      sid: String(sid),
      exp: now + Math.floor(ttlSeconds),
      offer_hash: String(offerHash || ""),
      device_id: String(deviceId),
      device_name: String(deviceName || deviceId).slice(0, 120),
      platform: String(platformName || detectBrowserPlatform()).slice(0, 64),
      public_key_b64: identity.publicKeyB64,
      sdp,
    };
    envelope.sig = await identity.sign(signalSigningBytes(envelope));
    const raw = TEXT_ENC.encode(JSON.stringify(envelope));
    const compressed = await compressZlib(raw);
    const encoded = b64uEncode(compressed);
    const token = (kind === "offer" ? OFFER_PREFIX : ANSWER_PREFIX) + encoded;
    if (token.length > MAX_SIGNAL_ENCODED_LEN) {
      throw new WebRTCSignalError("生成的连接口令超出 32 KiB 长度限制", "invalid_signal");
    }
    return token;
  }

  async function decodeSignalToken(token, { expectedKind = null, nowSec = null, forceBackend = null } = {}) {
    if (typeof token !== "string") {
      throw new WebRTCSignalError("连接口令类型无效", "invalid_signal");
    }
    if (token.length > MAX_RAW_PASTE_LEN) {
      throw new WebRTCSignalError("粘贴的连接口令过长，已拒绝解析", "invalid_signal");
    }
    const cleaned = token.replace(/\s+/g, "");
    if (!cleaned) {
      throw new WebRTCSignalError("连接口令不能为空", "invalid_signal");
    }
    if (cleaned.length > MAX_SIGNAL_ENCODED_LEN) {
      throw new WebRTCSignalError("连接口令超过 32 KiB 上限，已拒绝解析", "invalid_signal");
    }

    let kindFromPrefix = "";
    let bodyB64 = "";
    if (cleaned.startsWith(OFFER_PREFIX)) {
      kindFromPrefix = "offer";
      bodyB64 = cleaned.slice(OFFER_PREFIX.length);
    } else if (cleaned.startsWith(ANSWER_PREFIX)) {
      kindFromPrefix = "answer";
      bodyB64 = cleaned.slice(ANSWER_PREFIX.length);
    } else {
      throw new WebRTCSignalError("无法识别的口令格式（应以 LDW1: 或 LDW2: 开头）", "invalid_signal");
    }

    if (expectedKind && kindFromPrefix !== expectedKind) {
      const want = expectedKind === "offer" ? "邀请口令 (LDW1:...)" : "应答口令 (LDW2:...)";
      throw new WebRTCSignalError(`口令类型不匹配，请粘贴${want}`, "invalid_signal");
    }

    let obj;
    try {
      const compressed = b64uDecode(bodyB64);
      const raw = await decompressZlibBounded(compressed, MAX_SIGNAL_DECOMPRESSED_LEN);
      const text = TEXT_DEC_FATAL.decode(raw);
      obj = JSON.parse(text);
    } catch (err) {
      if (err instanceof WebRTCSignalError) throw err;
      throw new WebRTCSignalError(
        `口令格式损坏或被截断，请完整复制后重试: ${err && err.message ? err.message : err}`,
        "invalid_signal"
      );
    }

    if (!obj || typeof obj !== "object" || Array.isArray(obj) || obj.v !== 1 || obj.kind !== kindFromPrefix) {
      throw new WebRTCSignalError("口令协议版本或类型不合法", "invalid_signal");
    }

    for (const field of ["sid", "device_id", "public_key_b64", "sdp", "sig"]) {
      const val = obj[field];
      if (typeof val !== "string" || !val.trim()) {
        throw new WebRTCSignalError(`口令缺少有效字段: ${field}`, "invalid_signal");
      }
    }
    if (obj.offer_hash !== undefined && typeof obj.offer_hash !== "string") {
      throw new WebRTCSignalError("offer_hash 字段类型无效", "invalid_signal");
    }
    if (obj.device_id.length > 64 || obj.sid.length > 64) {
      throw new WebRTCSignalError("口令标识字段超长", "invalid_signal");
    }

    const expRaw = obj.exp;
    if (typeof expRaw !== "number" || !Number.isSafeInteger(expRaw)) {
      throw new WebRTCSignalError("口令有效期字段无效", "invalid_signal");
    }
    const now = nowSec !== null ? nowSec : Date.now() / 1000;
    if (expRaw < now - 60) {
      throw new WebRTCSignalError("该连接口令已过期，请重新生成", "signal_expired");
    }
    if (expRaw > now + MAX_SIGNAL_TTL_SECONDS) {
      throw new WebRTCSignalError("该连接口令有效期超出安全上限，已拒绝", "invalid_signal");
    }

    validateSdpStructure(obj.sdp);

    const validSig = await verifyEd25519Signature(
      obj.public_key_b64,
      signalSigningBytes(obj),
      obj.sig,
      forceBackend
    );
    if (!validSig) {
      throw new WebRTCSignalError("连接口令数字签名校验失败，可能被篡改", "invalid_signature");
    }

    obj.dtls_fingerprint = extractDtlsFingerprint(obj.sdp);
    obj.key_fingerprint = publicKeyFingerprint(obj.public_key_b64);
    obj.max_message_size = extractMaxMessageSize(obj.sdp);
    return obj;
  }

  return {
    OFFER_PREFIX,
    ANSWER_PREFIX,
    MAX_SIGNAL_ENCODED_LEN,
    MAX_SIGNAL_DECOMPRESSED_LEN,
    MAX_ICE_CANDIDATES_IN_SDP,
    SIGNAL_TTL_SECONDS,
    MAX_SIGNAL_TTL_SECONDS,
    DEFAULT_REMOTE_MAX_MSG_BYTES,
    MIN_PROTOCOL_MAX_MSG_BYTES,
    MAX_CONTROL_MSG_BYTES,
    WebRTCSignalError,
    getRandomBytes,
    randomHex,
    bytesToHex,
    hexToBytes,
    b64uEncode,
    b64uDecode,
    sha256HexBytes,
    sha256HexString,
    sha512Bytes,
    lenFramed,
    publicKeyFingerprint,
    deriveWebRTCSafetyCode,
    rfc8032Ed25519,
    probeEd25519Backend,
    verifyEd25519Signature,
    BrowserDeviceIdentity,
    compressZlib,
    decompressZlibBounded,
    extractDtlsFingerprint,
    extractMaxMessageSize,
    validateSdpStructure,
    signalSigningBytes,
    encodeSignalToken,
    decodeSignalToken,
    detectBrowserPlatform,
  };
});
