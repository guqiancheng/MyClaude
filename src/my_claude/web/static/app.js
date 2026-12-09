(() => {
  "use strict";

  let ws = null;
  let reqSeq = 0;
  let currentToken = "";
  let currentFilesDir = "";
  let currentSessionId = null;
  let currentAssistantEl = null;
  let currentAssistantRaw = "";
  let pendingToolUseId = null;
  const pendingRpc = new Map();
  const toolCards = new Map();

  const loginOverlay = document.getElementById("login-overlay");
  const loginBox = document.getElementById("login-box");
  const tokenInput = document.getElementById("token-input");
  const loginError = document.getElementById("login-error");
  const userBadge = document.getElementById("user-badge");
  const sessionListEl = document.getElementById("session-list");
  const sessionTitleEl = document.getElementById("session-title");
  const statusPill = document.getElementById("status-pill");
  const messagesEl = document.getElementById("messages");
  const permBar = document.getElementById("perm-bar");
  const permDesc = document.getElementById("perm-desc");
  const promptInput = document.getElementById("prompt-input");
  const composer = document.getElementById("composer");
  const newSessionBtn = document.getElementById("new-session-btn");
  const compactBtn = document.getElementById("compact-btn");
  const filesRefreshBtn = document.getElementById("files-refresh-btn");
  const filesUploadBtn = document.getElementById("files-upload-btn");
  const fileUploadInput = document.getElementById("file-upload-input");
  const filesBreadcrumbEl = document.getElementById("files-breadcrumb");
  const filesStatusEl = document.getElementById("files-status");
  const filesListEl = document.getElementById("files-list");

  function encodeRelPath(relPath) {
    return String(relPath || "")
      .split("/")
      .filter((s) => s.length > 0)
      .map((s) => encodeURIComponent(s))
      .join("/");
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }

  function renderBreadcrumb(dir) {
    filesBreadcrumbEl.replaceChildren();
    const rootBtn = document.createElement("button");
    rootBtn.type = "button";
    rootBtn.className = "crumb-btn";
    rootBtn.textContent = "/";
    rootBtn.addEventListener("click", () => {
      refreshFiles("").catch(() => {});
    });
    filesBreadcrumbEl.appendChild(rootBtn);
    if (!dir) return;
    const parts = dir.split("/").filter(Boolean);
    let acc = "";
    for (const part of parts) {
      const sep = document.createElement("span");
      sep.textContent = "/";
      filesBreadcrumbEl.appendChild(sep);
      acc = acc ? `${acc}/${part}` : part;
      const targetDir = acc;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "crumb-btn";
      btn.textContent = part;
      btn.addEventListener("click", () => {
        refreshFiles(targetDir).catch(() => {});
      });
      filesBreadcrumbEl.appendChild(btn);
    }
  }

  async function downloadWorkspaceFile(relPath, filename) {
    if (!currentToken) return;
    filesStatusEl.textContent = `正在下载 ${filename}...`;
    const res = await fetch(`/api/files/download/${encodeRelPath(relPath)}`, {
      headers: { Authorization: `Bearer ${currentToken}` },
    });
    if (!res.ok) {
      filesStatusEl.textContent = `下载失败 (${res.status})`;
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    filesStatusEl.textContent = "";
  }

  async function deleteWorkspaceFile(relPath, filename) {
    if (!currentToken) return;
    if (!window.confirm(`确认删除工作区文件 "${filename}"？`)) return;
    filesStatusEl.textContent = `正在删除 ${filename}...`;
    const res = await fetch(`/api/files/${encodeRelPath(relPath)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${currentToken}` },
    });
    if (!res.ok) {
      filesStatusEl.textContent = `删除失败 (${res.status})`;
      return;
    }
    await refreshFiles(currentFilesDir);
  }

  async function refreshFiles(dir) {
    if (!currentToken) return;
    const targetDir = typeof dir === "string" ? dir : currentFilesDir;
    filesStatusEl.textContent = "加载中...";
    const query = targetDir ? `?dir=${encodeURIComponent(targetDir)}` : "";
    const res = await fetch(`/api/files${query}`, {
      headers: { Authorization: `Bearer ${currentToken}` },
    });
    if (!res.ok) {
      filesStatusEl.textContent = `加载失败 (${res.status})`;
      return;
    }
    const data = await res.json();
    currentFilesDir = data.dir || "";
    renderBreadcrumb(currentFilesDir);
    filesListEl.replaceChildren();
    const entries = Array.isArray(data.entries) ? data.entries : [];
    if (entries.length === 0) {
      filesStatusEl.textContent = "目录为空";
      return;
    }
    filesStatusEl.textContent = data.truncated ? "仅显示前 500 项" : "";
    for (const item of entries) {
      const row = document.createElement("div");
      row.className = "file-row";
      const nameEl = document.createElement("span");
      nameEl.className = "file-name";
      nameEl.textContent = item.is_dir ? `[目录] ${item.name}` : item.name;
      const metaEl = document.createElement("span");
      metaEl.className = "file-size";
      metaEl.textContent = item.is_dir ? "" : formatBytes(Number(item.size || 0));
      row.appendChild(nameEl);
      row.appendChild(metaEl);
      if (!item.is_dir) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "file-del-btn";
        delBtn.title = "删除";
        delBtn.textContent = "×";
        delBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          deleteWorkspaceFile(item.path, item.name).catch(() => {});
        });
        row.appendChild(delBtn);
      }
      row.addEventListener("click", () => {
        if (item.is_dir) {
          refreshFiles(item.path).catch(() => {});
        } else {
          downloadWorkspaceFile(item.path, item.name).catch(() => {});
        }
      });
      filesListEl.appendChild(row);
    }
  }

  // 纯 DOM 节点安全渲染：仅通过 createElement + textContent 构建代码块与段落，杜绝存储型 XSS
  function renderSafeText(container, text) {
    container.replaceChildren();
    const parts = String(text || "").split(/(```[\s\S]*?```)/g);
    for (const part of parts) {
      if (!part) continue;
      if (part.startsWith("```") && part.endsWith("```")) {
        const inner = part.slice(3, -3).replace(/^[a-zA-Z0-9_-]*\n/, "");
        const pre = document.createElement("pre");
        const code = document.createElement("code");
        code.textContent = inner;
        pre.appendChild(code);
        container.appendChild(pre);
      } else {
        const span = document.createElement("span");
        span.textContent = part;
        container.appendChild(span);
      }
    }
  }

  function appendMessage(role, text) {
    const div = document.createElement("div");
    div.className = `msg ${role}`;
    renderSafeText(div, text);
    messagesEl.appendChild(div);
    messagesEl.scrollTop = messagesEl.scrollHeight;
    return div;
  }

  function breakAssistantStream() {
    currentAssistantEl = null;
    currentAssistantRaw = "";
  }

  function sendRpc(method, params) {
    return new Promise((resolve, reject) => {
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        reject(new Error("WebSocket not connected"));
        return;
      }
      const id = `web-${++reqSeq}`;
      pendingRpc.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params: params || {} }));
    });
  }

  function handleEvent(ev) {
    const t = ev.type || "";
    if (t === "llm.token") {
      if (!currentAssistantEl) {
        currentAssistantRaw = "";
        currentAssistantEl = appendMessage("assistant", "");
      }
      currentAssistantRaw += String(ev.token || "");
      renderSafeText(currentAssistantEl, currentAssistantRaw);
      messagesEl.scrollTop = messagesEl.scrollHeight;
      return;
    }

    breakAssistantStream();

    if (t === "tool.call_started") {
      const details = document.createElement("details");
      details.className = "tool-card";
      const summary = document.createElement("summary");
      summary.textContent = `工具调用: ${ev.tool_name || "unknown"}`;
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(ev.params || {}, null, 2);
      details.appendChild(summary);
      details.appendChild(pre);
      messagesEl.appendChild(details);
      toolCards.set(ev.tool_use_id, { details, pre, summary });
      messagesEl.scrollTop = messagesEl.scrollHeight;
    } else if (t === "tool.call_finished" || t === "tool.call_failed") {
      const card = toolCards.get(ev.tool_use_id);
      if (card) {
        const status = t === "tool.call_finished" ? "完成" : `失败(${ev.error_class || "error"})`;
        card.summary.textContent = `工具调用: ${ev.tool_name || ""} · ${status}`;
        const out = t === "tool.call_finished" ? ev.output || "" : ev.error_message || "";
        card.pre.textContent += `\n\n--- 输出 ---\n${out}`;
      }
    } else if (t === "permission.requested") {
      pendingToolUseId = ev.tool_use_id;
      permDesc.textContent = `权限审批请求：${ev.tool_name} — ${ev.param_preview || ""}`;
      permBar.classList.add("visible");
    } else if (t === "permission.granted" || t === "permission.denied") {
      if (pendingToolUseId === ev.tool_use_id) {
        pendingToolUseId = null;
        permBar.classList.remove("visible");
      }
    } else if (t === "session.waiting_for_input") {
      statusPill.textContent = "ready";
      refreshSessions().catch(() => {});
    }
  }

  async function refreshSessions() {
    const res = await sendRpc("session.list", { limit: 30, offset: 0 });
    sessionListEl.replaceChildren();
    for (const s of res.sessions || []) {
      const item = document.createElement("div");
      item.className = "sess-item" + (s.session_id === currentSessionId ? " active" : "");
      const title = document.createElement("div");
      title.textContent = s.title || s.session_id;
      const meta = document.createElement("div");
      meta.className = "sess-meta";
      meta.textContent = `${s.status} · ${s.session_id.slice(0, 12)}`;
      item.appendChild(title);
      item.appendChild(meta);
      item.addEventListener("click", () => selectSession(s.session_id, s.title || s.session_id));
      sessionListEl.appendChild(item);
    }
  }

  async function selectSession(sid, title) {
    currentSessionId = sid;
    sessionTitleEl.textContent = `${title} (${sid})`;
    messagesEl.replaceChildren();
    breakAssistantStream();
    await sendRpc("event.subscribe", {
      topics: ["session.*", "run.*", "step.*", "tool.*", "llm.token", "llm.usage", "permission.*", "context.*", "subagent.*"],
      scope: `session:${sid}`,
    });
    const hist = await sendRpc("session.get_history", { session_id: sid });
    for (const msg of hist.messages || []) {
      const text = typeof msg.content === "string"
        ? msg.content
        : (Array.isArray(msg.content)
            ? msg.content.map((b) => (b.type === "text" ? b.text : `[${b.type || "block"}]`)).join("\n")
            : String(msg.content || ""));
      appendMessage(msg.role === "user" ? "user" : "assistant", text);
    }
    await refreshSessions();
  }

  async function createNewSession() {
    const created = await sendRpc("session.create", { mode: "chat", title: "" });
    await selectSession(created.session_id, "新会话");
  }

  async function connectAndLogin(token) {
    loginError.textContent = "";
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${proto}//${location.host}/ws`);

    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = () => reject(new Error("无法连接到网关"));
    });

    ws.onmessage = (e) => {
      let msg;
      try { msg = JSON.parse(e.data); } catch { return; }
      if (msg.kind === "ping") {
        ws.send(JSON.stringify({ kind: "pong" }));
        return;
      }
      if (msg.kind === "event") {
        handleEvent(msg.event || {});
        return;
      }
      const waiter = pendingRpc.get(msg.id);
      if (waiter) {
        pendingRpc.delete(msg.id);
        if (msg.kind === "error") {
          waiter.reject(new Error(`[${msg.code}] ${msg.message}`));
        } else {
          waiter.resolve(msg.result || {});
        }
      }
    };

    ws.onclose = () => {
      currentToken = "";
      statusPill.textContent = "disconnected";
      for (const [, w] of pendingRpc) w.reject(new Error("disconnected"));
      pendingRpc.clear();
    };

    const loginRes = await sendRpc("auth.login", { token });
    currentToken = token;
    userBadge.textContent = `用户: ${loginRes.user_id} (${loginRes.role})`;
    statusPill.textContent = "ready";
    loginOverlay.classList.add("hidden");
    tokenInput.value = "";
    refreshFiles("").catch(() => {});

    const listed = await sendRpc("session.list", { limit: 20, offset: 0 });
    if (listed.sessions && listed.sessions.length > 0) {
      const first = listed.sessions[0];
      await selectSession(first.session_id, first.title || first.session_id);
    } else {
      await createNewSession();
    }
  }

  loginBox.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await connectAndLogin(tokenInput.value.trim());
    } catch (err) {
      loginError.textContent = err instanceof Error ? err.message : String(err);
      if (ws) ws.close();
    }
  });

  newSessionBtn.addEventListener("click", () => {
    createNewSession().catch((err) => appendMessage("assistant", `错误: ${err.message}`));
  });

  filesRefreshBtn.addEventListener("click", () => {
    refreshFiles(currentFilesDir).catch(() => {});
  });

  filesUploadBtn.addEventListener("click", () => {
    if (!currentToken) return;
    fileUploadInput.click();
  });

  fileUploadInput.addEventListener("change", async () => {
    const file = fileUploadInput.files && fileUploadInput.files[0];
    fileUploadInput.value = "";
    if (!file || !currentToken) return;
    const relPath = currentFilesDir ? `${currentFilesDir}/${file.name}` : file.name;
    filesStatusEl.textContent = `正在上传 ${file.name}...`;
    try {
      const res = await fetch(`/api/files/${encodeRelPath(relPath)}`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${currentToken}` },
        body: file,
      });
      if (!res.ok) {
        filesStatusEl.textContent = `上传失败 (${res.status})`;
        return;
      }
      await refreshFiles(currentFilesDir);
    } catch {
      filesStatusEl.textContent = "上传失败";
    }
  });

  compactBtn.addEventListener("click", async () => {
    if (!currentSessionId) return;
    try {
      const res = await sendRpc("session.compact", { session_id: currentSessionId, focus: "" });
      appendMessage("assistant", `上下文已压缩：summary=${res.summary_tokens} tokens, saved=${res.saved_tokens} tokens`);
    } catch (err) {
      appendMessage("assistant", `压缩失败: ${err.message}`);
    }
  });

  permBar.querySelectorAll("button[data-decision]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!pendingToolUseId) return;
      const tid = pendingToolUseId;
      const decision = btn.getAttribute("data-decision");
      pendingToolUseId = null;
      permBar.classList.remove("visible");
      try {
        await sendRpc("permission.respond", { tool_use_id: tid, decision });
      } catch (err) {
        appendMessage("assistant", `审批提交失败: ${err.message}`);
      }
    });
  });

  promptInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      composer.requestSubmit();
    }
  });

  composer.addEventListener("submit", async (e) => {
    e.preventDefault();
    const content = promptInput.value.trim();
    if (!content || !currentSessionId) return;
    promptInput.value = "";
    appendMessage("user", content);
    statusPill.textContent = "running";
    try {
      await sendRpc("session.send_message", { session_id: currentSessionId, content });
    } catch (err) {
      statusPill.textContent = "ready";
      appendMessage("assistant", `发送失败: ${err.message}`);
    }
  });
})();
