/* PeerSkiff (轻舟快传) Cross-Network WebRTC Web Application UI Controller.
 * Zero-dependency browser entrypoint compatible with static HTTPS deployment & local PeerSkiff server.
 */

"use strict";

(() => {
  const C = window.LanDropCrypto;
  const W = window.LanDropWebRTC;
  if (!C || !W) return;

  const STORAGE_THEME_KEY = "landrop_theme";
  const STORAGE_NAME_KEY = "landrop_webrtc_device_name";
  const STORAGE_STUN_KEY = "landrop_webrtc_stun_url";
  const STORAGE_ROOM_URL_KEY = "landrop_webrtc_room_url";

  const $ = (id) => document.getElementById(id);

  const el = {
    headerStatusDot: $("headerStatusDot"),
    headerStatusText: $("headerStatusText"),
    themeToggleBtn: $("themeToggleBtn"),
    themeIcon: $("themeIcon"),
    themeLabel: $("themeLabel"),
    insecureBanner: $("insecureBanner"),
    txCountBadge: $("txCountBadge"),
    panelConnect: $("panelConnect"),
    panelTransfer: $("panelTransfer"),
    panelDiag: $("panelDiag"),

    connStateBadge: $("connStateBadge"),
    connPathBadge: $("connPathBadge"),
    connSummaryText: $("connSummaryText"),
    connErrorBanner: $("connErrorBanner"),
    connErrorText: $("connErrorText"),
    verifyBox: $("verifyBox"),
    verifyBadge: $("verifyBadge"),
    sasCodeText: $("sasCodeText"),
    localFpText: $("localFpText"),
    remoteFpLabel: $("remoteFpLabel"),
    remoteFpText: $("remoteFpText"),
    verifyHintText: $("verifyHintText"),
    btnVerifyOnce: $("btnVerifyOnce"),
    btnVerifyTrust: $("btnVerifyTrust"),
    btnGoTransfer: $("btnGoTransfer"),
    btnDisconnect: $("btnDisconnect"),
    idleFpBar: $("idleFpBar"),
    idleLocalFpText: $("idleLocalFpText"),

    roleOfferBtn: $("roleOfferBtn"),
    roleAnswerBtn: $("roleAnswerBtn"),
    offerFlowBox: $("offerFlowBox"),
    answerFlowBox: $("answerFlowBox"),
    offerStep2: $("offerStep2"),
    answerStep2: $("answerStep2"),
    btnCreateOffer: $("btnCreateOffer"),
    btnCopyOffer: $("btnCopyOffer"),
    offerOutText: $("offerOutText"),
    answerInText: $("answerInText"),
    btnPasteAnswer: $("btnPasteAnswer"),
    btnApplyAnswer: $("btnApplyAnswer"),
    offerInText: $("offerInText"),
    btnPasteOffer: $("btnPasteOffer"),
    btnAcceptOffer: $("btnAcceptOffer"),
    answerOutText: $("answerOutText"),
    btnCopyAnswer: $("btnCopyAnswer"),

    stunSelect: $("stunSelect"),
    turnUrlInput: $("turnUrlInput"),
    turnUserInput: $("turnUserInput"),
    turnPassInput: $("turnPassInput"),
    roomUrlInput: $("roomUrlInput"),
    roomCodeInput: $("roomCodeInput"),
    btnRoomCreate: $("btnRoomCreate"),
    btnRoomJoin: $("btnRoomJoin"),
    deviceNameInput: $("deviceNameInput"),
    btnSaveDeviceName: $("btnSaveDeviceName"),
    btnResetIdentity: $("btnResetIdentity"),
    trustedPeersList: $("trustedPeersList"),

    txGateBanner: $("txGateBanner"),
    txGateText: $("txGateText"),
    btnBackToConnect: $("btnBackToConnect"),
    consentQueueBox: $("consentQueueBox"),
    storageTierText: $("storageTierText"),
    rtcDropzone: $("rtcDropzone"),
    btnPickFiles: $("btnPickFiles"),
    btnPickFolder: $("btnPickFolder"),
    rtcFileInput: $("rtcFileInput"),
    rtcFolderInput: $("rtcFolderInput"),
    btnClearFinished: $("btnClearFinished"),
    txList: $("txList"),
    txEmptyState: $("txEmptyState"),

    btnRefreshDiag: $("btnRefreshDiag"),
    diagHero: $("diagHero"),
    diagPathTitle: $("diagPathTitle"),
    diagPathSub: $("diagPathSub"),
    diagPathTypeBadge: $("diagPathTypeBadge"),
    diagLocalCand: $("diagLocalCand"),
    diagRemoteCand: $("diagRemoteCand"),
    diagProtoRtt: $("diagProtoRtt"),
    diagMaxMsg: $("diagMaxMsg"),
    diagIceState: $("diagIceState"),
    diagDtlsDc: $("diagDtlsDc"),
    diagTraffic: $("diagTraffic"),
    diagGathered: $("diagGathered"),
    diagEnvInfo: $("diagEnvInfo"),
    diagAdviceText: $("diagAdviceText"),
    diagLogBox: $("diagLogBox"),
    toast: $("toast"),
  };

  let engine = null;
  let identity = null;
  let receiveStorage = null;
  let shaClient = null;
  let activeTab = "connect";
  let toastTimer = null;
  let roomAbortCtrl = null;
  let activeOpKind = ""; // "" | "offer" | "answer" | "apply" | "room_create" | "room_join"
  let handshakeOpSeq = 0;
  let lastRtcState = "idle";
  let pendingPickerTarget = null;
  const logLines = [];
  const pendingConsents = new Map(); // transfer_id -> session snapshot
  const transfersMap = new Map(); // transfer_id -> transfer snapshot

  // ------------------------------------------------------------------
  // Utilities & Formatting
  // ------------------------------------------------------------------

  function formatBytes(bytes) {
    let val = Math.max(0, Number(bytes) || 0);
    const units = ["B", "KB", "MB", "GB", "TB"];
    for (let i = 0; i < units.length; i++) {
      if (val < 1024 || i === units.length - 1) {
        if (i === 0) return `${Math.round(val)} B`;
        return `${val < 10 ? val.toFixed(2) : val.toFixed(1)} ${units[i]}`;
      }
      val /= 1024;
    }
    return `${bytes} B`;
  }

  function formatSpeed(bps) {
    if (!bps || bps <= 0) return "0 B/s";
    return `${formatBytes(bps)}/s`;
  }

  function formatEta(seconds) {
    if (seconds === null || seconds === undefined || !isFinite(seconds) || seconds < 0) return "--:--";
    const total = Math.round(seconds);
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
  }

  function escapeHtml(text) {
    return String(text || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.add("hidden"), 2800);
  }

  function appendLog(level, msg) {
    const ts = new Date().toTimeString().slice(0, 8);
    logLines.push(`[${ts}] [${level.toUpperCase()}] ${msg}`);
    if (logLines.length > 80) logLines.shift();
    el.diagLogBox.textContent = logLines.join("\n");
    el.diagLogBox.scrollTop = el.diagLogBox.scrollHeight;
  }

  async function copyText(text, okMsg) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast(okMsg);
        return;
      }
    } catch {}
    // Fallback for non-HTTPS or older mobile browsers
    const tmp = document.createElement("textarea");
    tmp.value = text;
    tmp.style.position = "fixed";
    tmp.style.opacity = "0";
    document.body.appendChild(tmp);
    tmp.focus();
    tmp.select();
    try {
      document.execCommand("copy");
      showToast(okMsg);
    } catch {
      showToast("自动复制受限，请手动全选复制");
    } finally {
      document.body.removeChild(tmp);
    }
  }

  async function pasteToTextarea(targetEl) {
    try {
      if (navigator.clipboard && navigator.clipboard.readText) {
        const txt = await navigator.clipboard.readText();
        if (txt) {
          targetEl.value = txt.trim();
          syncHandshakeControls();
          showToast("已从剪贴板粘贴");
          return;
        }
      }
    } catch {}
    targetEl.focus();
    showToast("浏览器限制自动读取剪贴板，请长按输入框手动粘贴");
  }

  // ------------------------------------------------------------------
  // Relative-Path SHA-256 Worker Client (Reuses ./sha256-worker.js!)
  // ------------------------------------------------------------------

  class RelativeSha256Client {
    constructor() {
      this.worker = null;
      this.nextId = 1;
      this.pending = new Map();
      try {
        const workerUrl = new URL("./sha256-worker.js", window.location.href).href;
        this.worker = new Worker(workerUrl);
        this.worker.onmessage = (e) => {
          const msg = e.data || {};
          const entry = this.pending.get(msg.id);
          if (!entry) return;
          if (msg.type === "progress") {
            if (entry.onProgress) entry.onProgress(msg.loaded, msg.total);
            return;
          }
          this.pending.delete(msg.id);
          if (msg.type === "error") entry.reject(new Error(msg.message || "SHA-256 计算失败"));
          else entry.resolve(msg.sha256);
        };
        this.worker.onerror = () => {
          this.worker = null;
          for (const entry of this.pending.values()) {
            entry.reject(new Error("Worker fallback"));
          }
          this.pending.clear();
        };
      } catch {
        this.worker = null;
      }
    }

    _request(type, payload, onProgress) {
      return new Promise((resolve, reject) => {
        if (!this.worker) {
          reject(new Error("SHA-256 Worker 不可用"));
          return;
        }
        const id = this.nextId++;
        this.pending.set(id, { resolve, reject, onProgress });
        try {
          this.worker.postMessage({ ...payload, id, type });
        } catch (err) {
          this.pending.delete(id);
          reject(err);
        }
      });
    }

    async createFileHasher() {
      const streamId = String(this.nextId++);
      await this._request("stream_start", { streamId });
      return {
        addChunk: (bytes) => this._request("stream_chunk", { streamId, buffer: bytes.buffer }),
        finish: () => this._request("stream_finish", { streamId }),
        abort: () => this._request("stream_abort", { streamId }),
      };
    }

    async hashFile(file, onProgress) {
      if (this.worker) {
        try {
          return await this._request("hash_file", { file, sliceSize: 2 * 1024 * 1024 }, onProgress);
        } catch {}
      }
      // Main-thread chunked fallback (yields between 1 MiB slices to keep mobile UI responsive)
      const hasher = new window.IncrementalSha256();
      const total = file.size;
      const sliceSize = 1 * 1024 * 1024;
      let off = 0;
      while (off < total) {
        const end = Math.min(total, off + sliceSize);
        const ab = await file.slice(off, end).arrayBuffer();
        hasher.update(new Uint8Array(ab));
        off = end;
        if (onProgress) onProgress(off, total);
        await new Promise((r) => setTimeout(r, 0));
      }
      return hasher.digestHex();
    }
  }

  // ------------------------------------------------------------------
  // Theme & Navigation
  // ------------------------------------------------------------------

  let themeSwitchFrame = 0;

  function applyTheme(theme) {
    const resolved = theme === "light" ? "light" : "dark";
    const root = document.documentElement;
    if (root.dataset.theme !== resolved) {
      root.classList.add("theme-switching");
      root.dataset.theme = resolved;
      cancelAnimationFrame(themeSwitchFrame);
      // Paint the new palette before restoring individual control transitions.
      themeSwitchFrame = requestAnimationFrame(() => {
        themeSwitchFrame = requestAnimationFrame(() => root.classList.remove("theme-switching"));
      });
    }
    el.themeIcon.textContent = resolved === "dark" ? "☀️" : "🌙";
    el.themeLabel.textContent = resolved === "dark" ? "浅色" : "深色";
    try {
      localStorage.setItem(STORAGE_THEME_KEY, resolved);
    } catch {}
  }

  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll(".tab-bar .tab-btn").forEach((btn) => {
      const on = btn.dataset.tab === tab;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    el.panelConnect.classList.toggle("hidden", tab !== "connect");
    el.panelTransfer.classList.toggle("hidden", tab !== "transfer");
    el.panelDiag.classList.toggle("hidden", tab !== "diag");
    if (tab === "diag" && engine) {
      engine.refreshDiagnostics().catch(() => {});
    }
  }

  function switchRoleMode(role) {
    const isOffer = role === "offer";
    el.roleOfferBtn.classList.toggle("active", isOffer);
    el.roleAnswerBtn.classList.toggle("active", !isOffer);
    el.offerFlowBox.classList.toggle("hidden", !isOffer);
    el.answerFlowBox.classList.toggle("hidden", isOffer);
    syncHandshakeControls();
  }

  function syncHandshakeControls() {
    const hasOfferOut = Boolean(el.offerOutText.value.trim());
    const hasAnswerIn = Boolean(el.answerInText.value.trim());
    const hasOfferIn = Boolean(el.offerInText.value.trim());
    const hasAnswerOut = Boolean(el.answerOutText.value.trim());
    const st = engine ? engine.getStatus() : null;
    const isWaitingAnswer = Boolean(st && st.state === "waiting_answer");
    const isHandshakeBusy = activeOpKind === "offer" || activeOpKind === "answer" || activeOpKind === "apply";

    el.btnCreateOffer.disabled = activeOpKind === "offer";
    el.btnCopyOffer.disabled = !hasOfferOut;
    el.btnApplyAnswer.disabled = isHandshakeBusy || !hasAnswerIn;
    el.btnAcceptOffer.disabled = isHandshakeBusy || !hasOfferIn;
    el.btnCopyAnswer.disabled = !hasAnswerOut;
    el.btnRoomCreate.disabled = activeOpKind === "room_create";
    el.btnRoomJoin.disabled = activeOpKind === "room_join";

    if (el.offerStep2) {
      el.offerStep2.classList.toggle("hidden", !(hasOfferOut || hasAnswerIn || isWaitingAnswer));
    }
    if (el.answerStep2) {
      el.answerStep2.classList.toggle("hidden", !hasAnswerOut);
    }
  }

  // ------------------------------------------------------------------
  // UI Rendering: Connection Status, Fingerprint Gate, Trusted Peers
  // ------------------------------------------------------------------

  function getIceOptions() {
    const stunUrl = el.stunSelect.value || "";
    try {
      localStorage.setItem(STORAGE_STUN_KEY, stunUrl);
    } catch {}
    return {
      stunUrl,
      turnUrl: el.turnUrlInput.value.trim(),
      turnUsername: el.turnUserInput.value.trim(),
      turnCredential: el.turnPassInput.value.trim(),
    };
  }

  function renderStatus(st) {
    const stateMap = {
      idle: { label: "未连接", cls: "info", dot: "" },
      gathering: { label: "收集 ICE 候选中...", cls: "warn", dot: "connecting" },
      waiting_answer: { label: "等待对方应答", cls: "warn", dot: "connecting" },
      connecting: { label: "正在跨网打洞握手...", cls: "warn", dot: "connecting" },
      connected: st.peerVerified
        ? { label: "已核验并连接", cls: "success", dot: "online" }
        : { label: "待核验指纹", cls: "warn", dot: "connecting" },
      failed: { label: "连接异常", cls: "danger", dot: "error" },
      closed: { label: "已关闭", cls: "info", dot: "" },
    };
    const meta = stateMap[st.state] || { label: st.state, cls: "info", dot: "" };

    el.connStateBadge.textContent = meta.label;
    el.connStateBadge.className = `rtc-badge ${meta.cls}`;
    el.headerStatusDot.className = `status-dot ${meta.dot}`;
    el.headerStatusText.textContent =
      st.state === "connected"
        ? `${st.remoteName || "远程设备"} · ${st.peerVerified ? st.pathSummary || "已连接" : "请核验公钥指纹"}`
        : `${meta.label}${st.remoteName ? " · " + st.remoteName : ""}`;

    // Path badge
    if (st.state === "connected" && st.pathSummary) {
      el.connPathBadge.classList.remove("hidden");
      el.connPathBadge.textContent = st.pathKind === "relay" ? "🟡 TURN 中转" : st.pathKind === "direct" ? "🟢 P2P 直连" : "DTLS/SCTP";
      el.connPathBadge.className = `rtc-badge ${st.pathKind === "relay" ? "warn" : st.pathKind === "direct" ? "success" : "info"}`;
    } else {
      el.connPathBadge.classList.add("hidden");
    }

    // Error banner
    if (st.errorMessage) {
      el.connErrorBanner.classList.remove("hidden");
      el.connErrorText.textContent = st.errorMessage;
    } else {
      el.connErrorBanner.classList.add("hidden");
    }

    // Summary text & verify box (ONLY show verification highlight when connected; clean when idle/connecting)
    const prevState = lastRtcState;
    lastRtcState = st.state;
    if (prevState !== "idle" && prevState !== "closed" && (st.state === "closed" || st.state === "failed")) {
      el.offerOutText.value = "";
      el.answerInText.value = "";
      el.offerInText.value = "";
      el.answerOutText.value = "";
    }

    const showVerifyBox = Boolean(st.remoteDeviceId && st.state === "connected");
    el.verifyBox.classList.toggle("hidden", !showVerifyBox);

    if (showVerifyBox) {
      el.connSummaryText.textContent = `已连接至 ${st.remoteName || st.remoteDeviceId}（${st.pathSummary || "DTLS/SCTP"}）`;
      const sas = st.safetyCode && st.safetyCode.length === 6 ? `${st.safetyCode.slice(0, 3)} ${st.safetyCode.slice(3)}` : "--- ---";
      el.sasCodeText.textContent = sas;
      el.localFpText.textContent = st.localFingerprint || (identity ? identity.fingerprint : "----");
      el.remoteFpLabel.textContent = `对端公钥指纹 · ${st.remoteName || st.remoteDeviceId}`;
      el.remoteFpText.textContent = st.remoteFingerprint || "----";

      el.verifyBox.classList.toggle("unverified", !st.peerVerified);
      el.verifyBox.classList.toggle("verified", st.peerVerified);

      if (st.peerVerified) {
        el.verifyBadge.textContent = st.isTrustedPeer ? "已永久信任" : "本次指纹已核验";
        el.verifyBadge.className = "rtc-badge success";
        el.verifyHintText.textContent =
          `端到端加密通道已就绪（${st.pathSummary || "DTLS/SCTP"}），现在可以双向收发文件。`;
      } else {
        el.verifyBadge.textContent = "待核验指纹";
        el.verifyBadge.className = "rtc-badge warn";
        el.verifyHintText.textContent =
          "⚠️ 首次连接该设备：请与对端通过微信/语音等独立渠道核对上方公钥指纹和 6 位安全码一致后点击确认，确认前禁止收发文件！";
      }

      el.btnVerifyOnce.classList.toggle("hidden", st.peerVerified);
      el.btnVerifyTrust.classList.toggle("hidden", st.isTrustedPeer);
      el.btnGoTransfer.classList.toggle("hidden", !st.peerVerified);
      el.btnDisconnect.classList.remove("hidden");
    } else {
      if (st.state === "connecting") {
        el.connSummaryText.textContent = `正在与 ${st.remoteName || st.remoteDeviceId || "远程设备"} 建立加密直连...`;
      } else if (st.state === "gathering") {
        el.connSummaryText.textContent = "正在探测网络地址（最多等待 12 秒）...";
      } else if (st.state === "waiting_answer") {
        el.connSummaryText.textContent = "已生成邀请口令，请复制发给对方并粘贴对方返回的应答口令。";
      } else {
        el.connSummaryText.textContent = "先在下方选择「发邀请」或「收到邀请」，按步骤交换口令即可直连。";
      }
    }
    syncHandshakeControls();

    // Transfer tab gate
    const readyToSend = st.state === "connected" && st.peerVerified;
    el.rtcDropzone.classList.toggle("disabled", !readyToSend);
    el.txGateBanner.classList.toggle("hidden", readyToSend);
    if (!readyToSend) {
      el.txGateText.textContent =
        st.state === "connected"
          ? "WebRTC 已连通，但尚未核验对端公钥指纹；请先在「连接配对」页核对指纹并确认。"
          : "尚未建立跨网连接，请先在「连接配对」页通过 LDW1 / LDW2 口令建立 WebRTC 连接。";
    }
  }

  async function renderTrustedPeers() {
    if (!engine) return;
    const list = await engine.trustStore.listActive();
    if (!list.length) {
      el.trustedPeersList.innerHTML = '<div class="muted" style="font-size: 12.5px;">暂无已永久信任的跨网设备</div>';
      return;
    }
    el.trustedPeersList.innerHTML = list
      .map(
        (p) => `
        <div class="trust-row">
          <div>
            <div style="font-size: 13.5px; font-weight: 700;">${escapeHtml(p.peer_name)} <span class="muted" style="font-weight: 400;">(${escapeHtml(p.platform)})</span></div>
            <div class="muted" style="font-size: 12px; font-family: ui-monospace, monospace;">${escapeHtml(p.fingerprint)}</div>
          </div>
          <button type="button" class="danger-btn" data-revoke-id="${escapeHtml(p.peer_device_id)}" style="min-height: 36px; padding: 6px 12px; font-size: 12.5px;">撤销信任</button>
        </div>`
      )
      .join("");

    el.trustedPeersList.querySelectorAll("[data-revoke-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pid = btn.getAttribute("data-revoke-id");
        if (!pid) return;
        await engine.trustStore.revoke(pid);
        if (engine.getStatus().remoteDeviceId === pid) {
          await engine.disconnect();
        }
        await renderTrustedPeers();
        showToast("已撤销该设备的永久信任");
      });
    });
  }

  // ------------------------------------------------------------------
  // UI Rendering: Incoming Consent Queue & Transfer Cards
  // ------------------------------------------------------------------

  function renderConsentQueue() {
    const items = Array.from(pendingConsents.values());
    if (!items.length) {
      el.consentQueueBox.innerHTML = "";
      return;
    }
    const canFsaa = Boolean(receiveStorage && receiveStorage.capabilities.fsaa);
    el.consentQueueBox.innerHTML = items
      .map((s) => {
        const singleFile = s.files.filter((f) => f.entry_type === "file").length === 1;
        const fsaaBtn =
          canFsaa && singleFile
            ? `<button type="button" class="primary-btn" data-consent-fsaa="${escapeHtml(s.transfer_id)}">💾 选择位置直写磁盘 (大文件)</button>`
            : "";
        return `
          <div class="consent-card">
            <div class="consent-title">📥 收到来自 ${escapeHtml(s.peer_name)} 的文件传输请求</div>
            <div class="consent-meta">${escapeHtml(s.title)} · 共 ${s.total_files} 个文件 · ${formatBytes(s.total_bytes)}</div>
            <div class="btn-row">
              ${fsaaBtn}
              <button type="button" class="success-btn" data-consent-yes="${escapeHtml(s.transfer_id)}">✅ 同意接收</button>
              <button type="button" class="danger-btn" data-consent-no="${escapeHtml(s.transfer_id)}">拒绝</button>
            </div>
          </div>`;
      })
      .join("");

    el.consentQueueBox.querySelectorAll("[data-consent-fsaa]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tid = btn.getAttribute("data-consent-fsaa");
        const sess = pendingConsents.get(tid);
        if (!sess) return;
        const targetFile = sess.files.find((f) => f.entry_type === "file");
        if (!targetFile) return;
        try {
          const handle = await window.showSaveFilePicker({ suggestedName: targetFile.file_name });
          const map = new Map([[targetFile.file_id, handle]]);
          pendingConsents.delete(tid);
          renderConsentQueue();
          await engine.respondReceiveConsent(tid, true, { fsaaHandlesByFileId: map });
          showToast("已开始流式直写到本地磁盘");
        } catch (err) {
          if (err && err.name === "AbortError") {
            showToast("已取消选择保存位置");
          } else {
            showToast(`打开保存选择器失败: ${err && err.message ? err.message : err}`);
          }
        }
      });
    });

    el.consentQueueBox.querySelectorAll("[data-consent-yes]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tid = btn.getAttribute("data-consent-yes");
        pendingConsents.delete(tid);
        renderConsentQueue();
        await engine.respondReceiveConsent(tid, true);
      });
    });

    el.consentQueueBox.querySelectorAll("[data-consent-no]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tid = btn.getAttribute("data-consent-no");
        pendingConsents.delete(tid);
        renderConsentQueue();
        await engine.respondReceiveConsent(tid, false);
        showToast("已拒绝接收该文件");
      });
    });
  }

  function renderTransfers() {
    const list = Array.from(transfersMap.values()).reverse();
    const activeCount = list.filter(
      (t) => !["completed", "cancelled", "failed", "rejected"].includes(t.status)
    ).length;
    el.txCountBadge.textContent = String(activeCount);
    el.txCountBadge.classList.toggle("hidden", activeCount === 0);

    const hasDone = list.some((t) => ["completed", "cancelled", "failed", "rejected"].includes(t.status));
    el.btnClearFinished.classList.toggle("hidden", !hasDone);

    if (!list.length) {
      el.txList.innerHTML =
        '<div class="empty-state">暂无传输任务。完成连接核验后，本端发送与对端发来的文件都会在这里实时展示进度、速度与校验状态。</div>';
      return;
    }

    const statusMeta = {
      preparing: { text: "SHA-256 校验准备中", cls: "warn", bar: "" },
      awaiting_consent: { text: "等待确认接收", cls: "warn", bar: "paused" },
      transferring: { text: "传输中", cls: "info", bar: "" },
      paused: { text: "已暂停（断点保留）", cls: "warn", bar: "paused" },
      verifying: { text: "全文件 SHA-256 校验中...", cls: "info", bar: "" },
      completed: { text: "已完成", cls: "success", bar: "done" },
      cancelled: { text: "已取消", cls: "info", bar: "paused" },
      rejected: { text: "已拒绝", cls: "danger", bar: "error" },
      failed: { text: "失败", cls: "danger", bar: "error" },
    };

    el.txList.innerHTML = list
      .map((tx) => {
        const sm = statusMeta[tx.status] || { text: tx.status, cls: "info", bar: "" };
        const dirTag = tx.direction === "send" ? "↑ 发送" : "↓ 接收";
        const pct =
          tx.status === "preparing"
            ? tx.prepProgress || 0
            : tx.total_bytes > 0
              ? Math.min(100, Math.round((tx.transferred_bytes / tx.total_bytes) * 1000) / 10)
              : tx.status === "completed"
                ? 100
                : 0;
        const badgeText =
          tx.status === "completed" && tx.verified_all
            ? "✅ 已完成 · SHA-256 已校验"
            : tx.status === "preparing"
              ? `SHA-256 预检 ${tx.prepProgress || 0}%`
              : sm.text;
        const tierLabel =
          tx.direction === "receive" && tx.storageTier
            ? ` · ${tx.storageTier === "fsaa" ? "磁盘直写" : tx.storageTier.startsWith("opfs") ? "OPFS 磁盘缓冲" : "内存模式"}`
            : "";

        let actionsHtml = "";
        if (tx.direction === "send" && (tx.status === "transferring" || tx.status === "paused" || tx.status === "preparing" || tx.status === "awaiting_consent")) {
          const pauseBtn =
            tx.status === "paused"
              ? `<button type="button" class="primary-btn" data-tx-resume="${escapeHtml(tx.transfer_id)}" style="min-height: 36px; padding: 6px 12px;">继续</button>`
              : tx.status === "transferring"
                ? `<button type="button" class="secondary-btn" data-tx-pause="${escapeHtml(tx.transfer_id)}" style="min-height: 36px; padding: 6px 12px;">暂停</button>`
                : "";
          actionsHtml = `
            <div class="card-actions">
              ${pauseBtn}
              <button type="button" class="danger-btn" data-tx-cancel="${escapeHtml(tx.transfer_id)}" style="min-height: 36px; padding: 6px 12px;">取消发送</button>
            </div>`;
        }

        // Received completed files download links
        let rxFilesHtml = "";
        if (tx.direction === "receive" && tx.status === "completed") {
          const fileRows = tx.files
            .filter((f) => f.entry_type === "file")
            .map((f) => {
              const savedDirect = f.result && f.result.savedDirectly;
              const dlUrl = f.result && f.result.downloadUrl;
              const actionPart = savedDirect
                ? '<span class="rtc-badge success">已直写到磁盘</span>'
                : dlUrl
                  ? `<a class="download-link-btn" href="${escapeHtml(dlUrl)}" download="${escapeHtml(f.file_name)}">💾 保存到本地</a>`
                  : '<span class="muted">已清理</span>';
              return `
                <div class="rx-file-row">
                  <span class="rx-file-name">${escapeHtml(f.rel_path)} <span class="muted">(${formatBytes(f.size)})</span></span>
                  ${actionPart}
                </div>`;
            })
            .join("");
          if (fileRows) rxFilesHtml = `<div class="rx-files-box">${fileRows}</div>`;
        }

        const errHtml = tx.error
          ? `<div class="error-text" style="margin-top: 6px; font-size: 12.5px;">${escapeHtml(tx.error)}</div>`
          : "";

        return `
          <div class="tx-card">
            <div class="tx-head">
              <div style="min-width: 0;">
                <div class="tx-title">${dirTag} · ${escapeHtml(tx.title)}</div>
                <div class="tx-sub">${escapeHtml(tx.peer_name)} · ${tx.total_files} 个文件${tierLabel}</div>
              </div>
              <span class="rtc-badge ${sm.cls}">${badgeText}</span>
            </div>
            <div class="progress-track" style="margin: 8px 0;">
              <div class="progress-fill ${sm.bar}" style="width: ${pct}%;"></div>
            </div>
            <div class="card-foot">
              <span>${formatBytes(tx.transferred_bytes)} / ${formatBytes(tx.total_bytes)} (${pct}%)</span>
              <span>${tx.status === "transferring" ? `${formatSpeed(tx.speedBps)} · 剩余 ${formatEta(tx.etaSeconds)}` : ""}</span>
            </div>
            ${errHtml}
            ${actionsHtml}
            ${rxFilesHtml}
          </div>`;
      })
      .join("");

    el.txList.querySelectorAll("[data-tx-pause]").forEach((btn) => {
      btn.addEventListener("click", () => engine.pauseSend(btn.getAttribute("data-tx-pause")));
    });
    el.txList.querySelectorAll("[data-tx-resume]").forEach((btn) => {
      btn.addEventListener("click", () => engine.resumeSend(btn.getAttribute("data-tx-resume")));
    });
    el.txList.querySelectorAll("[data-tx-cancel]").forEach((btn) => {
      btn.addEventListener("click", () => engine.cancelSend(btn.getAttribute("data-tx-cancel")));
    });
  }

  // ------------------------------------------------------------------
  // UI Rendering: Diagnostics (P2P Direct vs TURN Relay)
  // ------------------------------------------------------------------

  function renderDiagnostics(d) {
    el.diagHero.className = `diag-hero ${d.pathKind === "direct" ? "direct" : d.pathKind === "relay" ? "relay" : ""}`;
    if (d.pathKind === "direct") {
      el.diagPathTitle.textContent = "🟢 P2P 端到端直连";
      el.diagPathSub.textContent = `${d.pathSummary} — 数据直接走对端公网/内网路径，不经过中转服务器。`;
      el.diagPathTypeBadge.textContent = "P2P 直连";
      el.diagPathTypeBadge.className = "rtc-badge success";
    } else if (d.pathKind === "relay") {
      el.diagPathTitle.textContent = "🟡 TURN 中继转发";
      el.diagPathSub.textContent = `${d.pathSummary} — 双方 NAT 无法直连，已自动通过 TURN 中继端到端加密转发。`;
      el.diagPathTypeBadge.textContent = "TURN 中转";
      el.diagPathTypeBadge.className = "rtc-badge warn";
    } else {
      el.diagPathTitle.textContent = d.connectionState === "connected" ? "WebRTC 已连接（候选对统计未就绪）" : "未连接";
      el.diagPathSub.textContent = "建立 WebRTC 连接后将实时识别当前是 P2P 直连还是 TURN 中转。";
      el.diagPathTypeBadge.textContent = d.connectionState || "空闲";
      el.diagPathTypeBadge.className = "rtc-badge info";
    }

    el.diagLocalCand.textContent = d.localCandidateType || "--";
    el.diagRemoteCand.textContent = d.remoteCandidateType || "--";
    el.diagProtoRtt.textContent = `${d.protocol || "--"} / ${d.rttMs !== null ? d.rttMs + " ms" : "--"}`;
    el.diagMaxMsg.textContent = `${Math.round((d.maxMessageSize || 65536) / 1024)} KiB`;
    el.diagIceState.textContent = `${d.iceGatheringState || "--"} / ${d.iceConnectionState || "--"}`;
    el.diagDtlsDc.textContent = `${d.dtlsState || "--"} / ${d.dcReadyState || "--"}`;
    el.diagTraffic.textContent = `${formatBytes(d.bytesSent)} / ${formatBytes(d.bytesReceived)}`;
    const g = d.gatheredTypes || { host: 0, srflx: 0, relay: 0 };
    el.diagGathered.textContent = `host:${g.host} srflx:${g.srflx} relay:${g.relay}`;

    // Tailored troubleshooting advice
    const st = engine ? engine.getStatus() : { state: "idle" };
    if (d.pathKind === "direct") {
      el.diagAdviceText.textContent =
        "当前已成功建立 P2P 直连，传输速度仅受双方宽带上下行带宽限制，无任何第三方中转开销。";
    } else if (d.pathKind === "relay") {
      el.diagAdviceText.textContent =
        "当前通过 TURN 中转连通（依然端到端 DTLS 加密），适合 4G/5G 对称型 NAT 或严格企业网络；速度取决于 TURN 服务器带宽。";
    } else if (st.state === "failed" && st.errorStage === "ice_failed") {
      el.diagAdviceText.textContent =
        g.srflx === 0
          ? "未收集到 srflx 公网映射地址：请尝试切换其他 STUN 预设（如小米/B站/Cloudflare），或检查 UDP 端口是否被拦截。"
          : "已收集到公网候选但直连打洞失败：大概率双方存在对称型 NAT（如移动蜂窝网），请在「连接配对 → 网络穿透设置」中配置 TURN 服务器。";
    } else {
      el.diagAdviceText.textContent =
        "提示：优先使用国内 STUN 预设；如跨运营商/蜂窝网络直连失败，可配置 TURN 中继以保障穿透成功率。";
    }
  }

  function renderEnvCapabilities() {
    if (!identity || !receiveStorage) return;
    const caps = receiveStorage.capabilities;
    const secureTxt = window.isSecureContext ? "HTTPS / 安全上下文" : "非安全上下文 (HTTP)";
    const cryptoTxt =
      identity.backend === "webcrypto"
        ? "原生 WebCrypto Ed25519（非导出私钥）"
        : "RFC 8032 JS 兼容模式（建议改用 HTTPS）";
    const storageTxt = [
      caps.fsaa ? "FSAA 磁盘直写(可用)" : "FSAA(不可用)",
      caps.opfsMode === "writable"
        ? "OPFS 主线程流式磁盘(可用)"
        : caps.opfsMode === "sync-worker"
          ? "OPFS Safari Worker 同步磁盘(可用)"
          : "OPFS(不可用，回退受控内存 ≤200 MiB)",
    ].join(" · ");

    el.diagEnvInfo.textContent = `上下文：${secureTxt}\n身份后端：${cryptoTxt}\n接收存储：${storageTxt}\n设备 ID：${identity.deviceId}  |  公钥指纹：${identity.fingerprint}`;

    if (caps.fsaa && caps.opfsMode !== "none") {
      el.storageTierText.textContent = "接收模式：支持 FSAA 磁盘直写（大文件）与 OPFS 私有磁盘流式缓冲，低内存安全接收。";
    } else if (caps.opfsMode !== "none") {
      el.storageTierText.textContent = `接收模式：已启用 OPFS 磁盘流式缓冲（${caps.opfsMode === "sync-worker" ? "Safari 同步加速" : "标准流式"}），接收大文件不爆标签页内存。`;
    } else if (caps.fsaa) {
      el.storageTierText.textContent = "接收模式：支持选择位置直写磁盘（单文件不限大小）；默认内存模式限单文件 ≤128 MiB / 总计 ≤200 MiB。";
    } else {
      el.storageTierText.textContent = "接收模式：当前浏览器处于受控内存模式（单文件上限 128 MiB / 总上限 200 MiB），建议在 HTTPS 现代浏览器下接收超大文件。";
    }
  }

  // ------------------------------------------------------------------
  // Drag & Drop / File Picker Helpers (including recursive folder drop)
  // ------------------------------------------------------------------

  async function collectDroppedFiles(dataTransfer) {
    const results = [];
    const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
    const traverseEntry = async (entry, prefix = "") => {
      if (entry.isFile) {
        await new Promise((resolve) => {
          entry.file(
            (file) => {
              results.push({ file, relPath: prefix ? `${prefix}/${file.name}` : file.name });
              resolve();
            },
            () => resolve()
          );
        });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const dirPath = prefix ? `${prefix}/${entry.name}` : entry.name;
        const readAll = async () => {
          const batch = await new Promise((resolve) => reader.readEntries(resolve, () => resolve([])));
          if (!batch.length) return;
          for (const child of batch) await traverseEntry(child, dirPath);
          await readAll();
        };
        await readAll();
      }
    };

    let usedEntries = false;
    for (const item of items) {
      if (typeof item.webkitGetAsEntry === "function") {
        const entry = item.webkitGetAsEntry();
        if (entry) {
          usedEntries = true;
          await traverseEntry(entry, "");
        }
      }
    }
    if (!usedEntries && dataTransfer.files) {
      for (const f of Array.from(dataTransfer.files)) {
        results.push({ file: f, relPath: f.webkitRelativePath || f.name });
      }
    }
    return results;
  }

  function captureVerifiedTarget() {
    if (!engine) return null;
    const st = engine.getStatus();
    if (st.state !== "connected" || !st.peerVerified || !st.sessionId || !st.remoteFingerprint) {
      return null;
    }
    return { sessionId: st.sessionId, remoteFingerprint: st.remoteFingerprint };
  }

  async function handleSendSelectedFiles(fileItems, lockedTarget = null) {
    if (!engine || !fileItems.length) return;
    if (!lockedTarget || !lockedTarget.sessionId || !lockedTarget.remoteFingerprint) {
      showToast("跨网连接目标未锁定，请重新选择文件");
      return;
    }
    const st = engine.getStatus();
    if (st.state !== "connected" || !st.peerVerified) {
      showToast("请先完成跨网连接并核对对方指纹");
      return;
    }
    if (st.sessionId !== lockedTarget.sessionId || st.remoteFingerprint !== lockedTarget.remoteFingerprint) {
      showToast("跨网连接目标已变更，已取消发送以防误发");
      return;
    }
    try {
      const { done } = await engine.sendFiles(fileItems, {
        expectedSessionId: lockedTarget.sessionId,
        expectedFingerprint: lockedTarget.remoteFingerprint,
      });
      showToast(`已加入发送队列（${fileItems.length} 个文件）`);
      done.catch((err) => {
        if (err && err.stage !== "cancelled") {
          showToast(`发送中断: ${err.message || err}`);
        }
      });
    } catch (err) {
      showToast(err && err.message ? err.message : String(err));
    }
  }

  // ------------------------------------------------------------------
  // Event Binding & Initialization
  // ------------------------------------------------------------------

  function bindEvents() {
    el.themeToggleBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    document.querySelectorAll(".tab-bar .tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    el.roleOfferBtn.addEventListener("click", () => switchRoleMode("offer"));
    el.roleAnswerBtn.addEventListener("click", () => switchRoleMode("answer"));
    el.btnGoTransfer.addEventListener("click", () => switchTab("transfer"));
    el.btnBackToConnect.addEventListener("click", () => switchTab("connect"));

    // Keep handshake buttons synced with live textarea contents
    el.answerInText.addEventListener("input", syncHandshakeControls);
    el.offerInText.addEventListener("input", syncHandshakeControls);

    // Offerer buttons
    el.btnCreateOffer.addEventListener("click", async () => {
      const op = ++handshakeOpSeq;
      if (roomAbortCtrl) {
        roomAbortCtrl.abort();
        roomAbortCtrl = null;
      }
      activeOpKind = "offer";
      el.offerOutText.value = "";
      el.answerInText.value = "";
      syncHandshakeControls();
      try {
        const { token } = await engine.createOffer(getIceOptions());
        if (op !== handshakeOpSeq) return;
        el.offerOutText.value = token;
        appendLog("info", `已生成邀请口令 LDW1 (${token.length} 字符)`);
        showToast("已生成加密邀请口令 (LDW1)");
      } catch (err) {
        if (op === handshakeOpSeq) showToast(err && err.message ? err.message : String(err));
      } finally {
        if (op === handshakeOpSeq) {
          activeOpKind = "";
          syncHandshakeControls();
        }
      }
    });

    el.btnCopyOffer.addEventListener("click", () => copyText(el.offerOutText.value.trim(), "已复制邀请口令 (LDW1)"));
    el.btnPasteAnswer.addEventListener("click", () => pasteToTextarea(el.answerInText));

    el.btnApplyAnswer.addEventListener("click", async () => {
      const tok = el.answerInText.value.trim();
      if (!tok) {
        showToast("请先粘贴对方返回的应答口令 (LDW2:...)");
        return;
      }
      const op = ++handshakeOpSeq;
      if (roomAbortCtrl) {
        roomAbortCtrl.abort();
        roomAbortCtrl = null;
      }
      activeOpKind = "apply";
      syncHandshakeControls();
      try {
        await engine.applyAnswer(tok);
        if (op !== handshakeOpSeq) return;
        appendLog("info", "已应用对端应答口令 LDW2，等待 P2P 通道打洞建立...");
        showToast("已验证应答口令，正在建立加密通道...");
      } catch (err) {
        if (op === handshakeOpSeq) showToast(err && err.message ? err.message : String(err));
      } finally {
        if (op === handshakeOpSeq) {
          activeOpKind = "";
          syncHandshakeControls();
        }
      }
    });

    // Answerer buttons
    el.btnPasteOffer.addEventListener("click", () => pasteToTextarea(el.offerInText));

    el.btnAcceptOffer.addEventListener("click", async () => {
      const tok = el.offerInText.value.trim();
      if (!tok) {
        showToast("请先粘贴对方发来的邀请口令 (LDW1:...)");
        return;
      }
      const op = ++handshakeOpSeq;
      if (roomAbortCtrl) {
        roomAbortCtrl.abort();
        roomAbortCtrl = null;
      }
      activeOpKind = "answer";
      el.answerOutText.value = "";
      syncHandshakeControls();
      try {
        const { token } = await engine.acceptOffer(tok, getIceOptions());
        if (op !== handshakeOpSeq) return;
        el.answerOutText.value = token;
        appendLog("info", `已验证 LDW1 并生成应答口令 LDW2 (${token.length} 字符)`);
        showToast("已生成应答口令 (LDW2)，请复制发回给发起方");
      } catch (err) {
        if (op === handshakeOpSeq) showToast(err && err.message ? err.message : String(err));
      } finally {
        if (op === handshakeOpSeq) {
          activeOpKind = "";
          syncHandshakeControls();
        }
      }
    });

    el.btnCopyAnswer.addEventListener("click", () => copyText(el.answerOutText.value.trim(), "已复制应答口令 (LDW2)"));

    // Fingerprint verification & disconnect
    el.btnVerifyOnce.addEventListener("click", async () => {
      const st = engine.getStatus();
      const ok = await engine.confirmRemoteFingerprint({
        expectedSessionId: st.sessionId,
        expectedFingerprint: st.remoteFingerprint,
        saveTrusted: false,
      });
      showToast(ok ? "已确认对端公钥指纹，可以开始传输" : "连接状态已变更，请重新核对");
    });

    el.btnVerifyTrust.addEventListener("click", async () => {
      const st = engine.getStatus();
      const ok = await engine.confirmRemoteFingerprint({
        expectedSessionId: st.sessionId,
        expectedFingerprint: st.remoteFingerprint,
        saveTrusted: true,
      });
      if (ok) {
        await renderTrustedPeers();
        showToast("已永久信任该设备公钥");
      } else {
        showToast("连接状态已变更，请重新核对");
      }
    });

    el.btnDisconnect.addEventListener("click", async () => {
      handshakeOpSeq++;
      activeOpKind = "";
      if (roomAbortCtrl) {
        roomAbortCtrl.abort();
        roomAbortCtrl = null;
      }
      pendingConsents.clear();
      renderConsentQueue();
      el.offerOutText.value = "";
      el.answerInText.value = "";
      el.offerInText.value = "";
      el.answerOutText.value = "";
      syncHandshakeControls();
      await engine.disconnect();
      syncHandshakeControls();
      showToast("已断开跨网连接");
    });

    // Optional Room Signaling
    el.btnRoomCreate.addEventListener("click", async () => {
      const url = el.roomUrlInput.value.trim();
      const code = el.roomCodeInput.value.trim();
      if (!url || !code) {
        showToast("请填写 HTTPS 房间信令地址和房间码");
        return;
      }
      try {
        localStorage.setItem(STORAGE_ROOM_URL_KEY, url);
      } catch {}
      const op = ++handshakeOpSeq;
      if (roomAbortCtrl) roomAbortCtrl.abort();
      roomAbortCtrl = new AbortController();
      activeOpKind = "room_create";
      syncHandshakeControls();
      try {
        const { token } = await engine.createOffer(getIceOptions());
        if (op !== handshakeOpSeq) return;
        el.offerOutText.value = token;
        syncHandshakeControls();
        await W.publishRoomSignal(url, code, "offer", token);
        if (op !== handshakeOpSeq) return;
        showToast(`房间 ${code} 已创建，等待对方加入...`);
        const ansToken = await W.fetchRoomSignal(url, code, "answer", 45000, roomAbortCtrl.signal);
        if (op !== handshakeOpSeq) return;
        el.answerInText.value = ansToken;
        syncHandshakeControls();
        await engine.applyAnswer(ansToken);
        if (op === handshakeOpSeq) showToast("已收到房间应答，正在连接...");
      } catch (err) {
        if (op === handshakeOpSeq) showToast(err && err.message ? err.message : String(err));
      } finally {
        if (op === handshakeOpSeq) {
          activeOpKind = "";
          syncHandshakeControls();
        }
      }
    });

    el.btnRoomJoin.addEventListener("click", async () => {
      const url = el.roomUrlInput.value.trim();
      const code = el.roomCodeInput.value.trim();
      if (!url || !code) {
        showToast("请填写 HTTPS 房间信令地址和房间码");
        return;
      }
      try {
        localStorage.setItem(STORAGE_ROOM_URL_KEY, url);
      } catch {}
      const op = ++handshakeOpSeq;
      if (roomAbortCtrl) roomAbortCtrl.abort();
      roomAbortCtrl = new AbortController();
      activeOpKind = "room_join";
      syncHandshakeControls();
      try {
        showToast(`正在获取房间 ${code} 的邀请...`);
        const offerToken = await W.fetchRoomSignal(url, code, "offer", 45000, roomAbortCtrl.signal);
        if (op !== handshakeOpSeq) return;
        el.offerInText.value = offerToken;
        syncHandshakeControls();
        const { token } = await engine.acceptOffer(offerToken, getIceOptions());
        if (op !== handshakeOpSeq) return;
        el.answerOutText.value = token;
        syncHandshakeControls();
        await W.publishRoomSignal(url, code, "answer", token);
        if (op === handshakeOpSeq) showToast("已上传应答口令，正在建立跨网连接...");
      } catch (err) {
        if (op === handshakeOpSeq) showToast(err && err.message ? err.message : String(err));
      } finally {
        if (op === handshakeOpSeq) {
          activeOpKind = "";
          syncHandshakeControls();
        }
      }
    });

    // Device name & identity reset
    el.btnSaveDeviceName.addEventListener("click", () => {
      const name = el.deviceNameInput.value.trim();
      if (!name) return;
      engine.setDeviceName(name);
      try {
        localStorage.setItem(STORAGE_NAME_KEY, name);
      } catch {}
      showToast(`设备名称已更新为：${name}`);
    });

    el.btnResetIdentity.addEventListener("click", async () => {
      if (!window.confirm("确定要重置本机 Ed25519 设备密钥吗？重置后需要与已信任的电脑端重新核验指纹。")) {
        return;
      }
      handshakeOpSeq++;
      activeOpKind = "";
      if (roomAbortCtrl) {
        roomAbortCtrl.abort();
        roomAbortCtrl = null;
      }
      syncHandshakeControls();
      await engine.disconnect();
      identity = await C.BrowserDeviceIdentity.loadOrCreate({ forceReset: true });
      engine.identity = identity;
      engine.status.localFingerprint = identity.fingerprint;
      el.idleLocalFpText.textContent = `${identity.fingerprint}  (${identity.deviceId})`;
      renderStatus(engine.getStatus());
      renderEnvCapabilities();
      showToast("已重新生成本机 Ed25519 设备身份");
    });

    // File pickers & drag-drop (lock verified target sessionId + remoteFingerprint BEFORE picker/traversal!)
    el.btnPickFiles.addEventListener("click", (e) => {
      e.stopPropagation();
      const locked = captureVerifiedTarget();
      if (!locked) return;
      pendingPickerTarget = locked;
      el.rtcFileInput.click();
    });
    el.btnPickFolder.addEventListener("click", (e) => {
      e.stopPropagation();
      const locked = captureVerifiedTarget();
      if (!locked) return;
      pendingPickerTarget = locked;
      el.rtcFolderInput.click();
    });
    el.rtcDropzone.addEventListener("click", () => {
      if (el.rtcDropzone.classList.contains("disabled")) return;
      const locked = captureVerifiedTarget();
      if (!locked) return;
      pendingPickerTarget = locked;
      el.rtcFileInput.click();
    });
    el.rtcFileInput.addEventListener("change", () => {
      const locked = pendingPickerTarget;
      pendingPickerTarget = null;
      const items = Array.from(el.rtcFileInput.files || []).map((f) => ({ file: f, relPath: f.name }));
      el.rtcFileInput.value = "";
      handleSendSelectedFiles(items, locked);
    });
    el.rtcFolderInput.addEventListener("change", () => {
      const locked = pendingPickerTarget;
      pendingPickerTarget = null;
      const items = Array.from(el.rtcFolderInput.files || []).map((f) => ({
        file: f,
        relPath: f.webkitRelativePath || f.name,
      }));
      el.rtcFolderInput.value = "";
      handleSendSelectedFiles(items, locked);
    });

    el.rtcDropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      if (!el.rtcDropzone.classList.contains("disabled")) el.rtcDropzone.classList.add("dragover");
    });
    el.rtcDropzone.addEventListener("dragleave", () => el.rtcDropzone.classList.remove("dragover"));
    el.rtcDropzone.addEventListener("drop", async (e) => {
      e.preventDefault();
      el.rtcDropzone.classList.remove("dragover");
      if (el.rtcDropzone.classList.contains("disabled")) return;
      const locked = captureVerifiedTarget();
      if (!locked) return;
      const items = await collectDroppedFiles(e.dataTransfer);
      handleSendSelectedFiles(items, locked);
    });

    el.btnClearFinished.addEventListener("click", async () => {
      const toRemove = Array.from(transfersMap.values()).filter((t) =>
        ["completed", "cancelled", "failed", "rejected"].includes(t.status)
      );
      for (const tx of toRemove) {
        await engine.cleanupCompletedTransfer(tx.transfer_id);
        transfersMap.delete(tx.transfer_id);
      }
      renderTransfers();
      showToast("已清理完成任务与临时缓存");
    });

    el.btnRefreshDiag.addEventListener("click", async () => {
      const d = await engine.refreshDiagnostics();
      renderDiagnostics(d);
      showToast("连接诊断统计已刷新");
    });
  }

  async function init() {
    // Theme
    let savedTheme = "dark";
    try {
      savedTheme = localStorage.getItem(STORAGE_THEME_KEY) || "dark";
    } catch {}
    applyTheme(savedTheme);

    // Non-HTTPS warning
    if (!window.isSecureContext) {
      el.insecureBanner.classList.remove("hidden");
    }

    // STUN presets
    let savedStun = W.STUN_PRESETS[0].url;
    try {
      const v = localStorage.getItem(STORAGE_STUN_KEY);
      if (v !== null) savedStun = v;
    } catch {}
    el.stunSelect.innerHTML = W.STUN_PRESETS.map(
      (p) => `<option value="${escapeHtml(p.url)}">${escapeHtml(p.label)}</option>`
    ).join("");
    if (W.STUN_PRESETS.some((p) => p.url === savedStun)) {
      el.stunSelect.value = savedStun;
    }

    try {
      const savedRoomUrl = localStorage.getItem(STORAGE_ROOM_URL_KEY);
      if (savedRoomUrl) el.roomUrlInput.value = savedRoomUrl;
    } catch {}

    // Device name
    const defaultName = `${C.detectBrowserPlatform().replace("Web-", "") || "浏览器"} Web端`;
    let savedName = defaultName;
    try {
      savedName = localStorage.getItem(STORAGE_NAME_KEY) || defaultName;
    } catch {}
    el.deviceNameInput.value = savedName;

    // Identity + storage capabilities
    shaClient = new RelativeSha256Client();
    const opfsWorkerUrl = new URL("./opfs-worker.js", window.location.href).href;
    receiveStorage = new W.AdaptiveReceiveStorage({ opfsWorkerUrl });
    await receiveStorage.probe();
    await receiveStorage.cleanupStaleOpfs();

    identity = await C.BrowserDeviceIdentity.loadOrCreate();
    el.idleLocalFpText.textContent = `${identity.fingerprint}  (${identity.deviceId})`;

    engine = new W.WebRTCTransferEngine({
      identity,
      deviceName: savedName,
      receiveStorage,
      hashFileFn: (file, onProgress) => shaClient.hashFile(file, onProgress),
      createFileHasherFn: () => shaClient.createFileHasher(),
      onStatusChanged: (st) => renderStatus(st),
      onDiagnosticsChanged: (d) => renderDiagnostics(d),
      onTransferChanged: (tx) => {
        transfersMap.set(tx.transfer_id, tx);
        if (tx.status !== "awaiting_consent") {
          pendingConsents.delete(tx.transfer_id);
          renderConsentQueue();
        }
        renderTransfers();
      },
      onConsentRequired: (sess) => {
        pendingConsents.set(sess.transfer_id, sess);
        renderConsentQueue();
        switchTab("transfer");
        showToast(`收到来自 ${sess.peer_name} 的文件接收请求，请确认`);
      },
      onLog: (lvl, msg) => appendLog(lvl, msg),
    });

    bindEvents();
    renderStatus(engine.getStatus());
    renderDiagnostics(engine.diagnostics);
    renderEnvCapabilities();
    await renderTrustedPeers();
    appendLog("info", `初始化完成: backend=${identity.backend} storage=${receiveStorage.capabilities.defaultTier}`);

    // Clean read-only/automation handle for E2E protocol interop verification
    const apiHandle = {
      engine,
      crypto: C,
      protocol: W,
      getStatus: () => engine.getStatus(),
      getDiagnostics: () => engine.refreshDiagnostics(),
      getTransfers: () => Array.from(transfersMap.values()),
    };
    window.__PEERSKIFF_WEBRTC__ = apiHandle;
    window.__LANDROP_WEBRTC__ = apiHandle; // Backward-compatible alias
  }

  init().catch((err) => {
    appendLog("error", `初始化失败: ${err && err.message ? err.message : err}`);
    showToast(`初始化失败: ${err && err.message ? err.message : err}`);
  });
})();
