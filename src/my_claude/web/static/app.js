(() => {
  "use strict";

  let ws = null;
  let reqSeq = 0;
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
      statusPill.textContent = "disconnected";
      for (const [, w] of pendingRpc) w.reject(new Error("disconnected"));
      pendingRpc.clear();
    };

    const loginRes = await sendRpc("auth.login", { token });
    userBadge.textContent = `用户: ${loginRes.user_id} (${loginRes.role})`;
    statusPill.textContent = "ready";
    loginOverlay.classList.add("hidden");
    tokenInput.value = "";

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
