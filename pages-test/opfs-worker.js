/* Dedicated Web Worker for OPFS createSyncAccessHandle() streaming disk I/O.
 * Enables low-memory large-file reception on Safari 15.2+ (iOS & macOS) where
 * main-thread FileSystemFileHandle.createWritable() is unavailable.
 */

"use strict";

const handles = new Map(); // id -> { handle, dirHandle, name }
const OPFS_SUBDIR = "landrop_rx_tmp";

async function getTmpDir() {
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(OPFS_SUBDIR, { create: true });
}

self.onmessage = async (event) => {
  const msg = event.data || {};
  const { reqId, action } = msg;
  try {
    if (action === "probe") {
      if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
        self.postMessage({ reqId, ok: false, error: "OPFS unavailable" });
        return;
      }
      const dir = await getTmpDir();
      const testName = `_probe_${Date.now()}_${Math.random().toString(16).slice(2)}.tmp`;
      const fh = await dir.getFileHandle(testName, { create: true });
      if (typeof fh.createSyncAccessHandle !== "function") {
        try {
          await dir.removeEntry(testName);
        } catch {}
        self.postMessage({ reqId, ok: false, error: "createSyncAccessHandle unsupported" });
        return;
      }
      const sync = await fh.createSyncAccessHandle();
      try {
        const sample = new Uint8Array([1, 2, 3, 4]);
        const written = sync.write(sample, { at: 0 });
        sync.flush();
        if (written !== sample.length) throw new Error("short probe write");
      } finally {
        sync.close();
        try {
          await dir.removeEntry(testName);
        } catch {}
      }
      self.postMessage({ reqId, ok: true });
      return;
    }

    if (action === "open") {
      const { fileKey, fileName, truncateTo } = msg;
      const dir = await getTmpDir();
      const fh = await dir.getFileHandle(fileName, { create: true });
      const sync = await fh.createSyncAccessHandle();
      if (typeof truncateTo === "number" && truncateTo >= 0) {
        sync.truncate(truncateTo);
        sync.flush();
      }
      handles.set(fileKey, { sync, dir, fileName });
      self.postMessage({ reqId, ok: true, size: sync.getSize() });
      return;
    }

    if (action === "write") {
      const { fileKey, offset, buffer } = msg;
      const entry = handles.get(fileKey);
      if (!entry) throw new Error("OPFS handle not open");
      const data = new Uint8Array(buffer);
      const written = entry.sync.write(data, { at: offset });
      if (written !== data.length) {
        throw new Error(`OPFS short write: ${written}/${data.length}`);
      }
      entry.sync.flush();
      self.postMessage({ reqId, ok: true, written, size: entry.sync.getSize() });
      return;
    }

    if (action === "close") {
      const { fileKey } = msg;
      const entry = handles.get(fileKey);
      if (entry) {
        handles.delete(fileKey);
        try {
          entry.sync.flush();
        } catch {}
        entry.sync.close();
      }
      self.postMessage({ reqId, ok: true });
      return;
    }

    if (action === "remove") {
      const { fileKey, fileName } = msg;
      const entry = handles.get(fileKey);
      if (entry) {
        handles.delete(fileKey);
        try {
          entry.sync.close();
        } catch {}
      }
      try {
        const dir = await getTmpDir();
        if (fileName) await dir.removeEntry(fileName);
      } catch {}
      self.postMessage({ reqId, ok: true });
      return;
    }

    if (action === "cleanup_stale") {
      const maxAgeMs = typeof msg.maxAgeMs === "number" ? msg.maxAgeMs : 24 * 60 * 60 * 1000;
      const cutoff = Date.now() - maxAgeMs;
      let removed = 0;
      try {
        const dir = await getTmpDir();
        const activeNames = new Set(Array.from(handles.values()).map((h) => h.fileName));
        for await (const [name, entry] of dir.entries()) {
          if (entry.kind !== "file" || activeNames.has(name)) continue;
          try {
            const f = await entry.getFile();
            if (f.lastModified && f.lastModified < cutoff) {
              await dir.removeEntry(name);
              removed++;
            }
          } catch {}
        }
      } catch {}
      self.postMessage({ reqId, ok: true, removed });
      return;
    }

    throw new Error(`Unknown OPFS worker action: ${action}`);
  } catch (err) {
    self.postMessage({
      reqId,
      ok: false,
      error: String(err && err.message ? err.message : err),
    });
  }
};
