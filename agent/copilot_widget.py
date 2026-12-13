#!/usr/bin/env python3
"""
Enterprise-grade Offline Reverse-Proxy + Light-Theme AI SOC Copilot Widget for Wazuh.

Matches Wazuh/OpenSearch EUI light aesthetic (#FFFFFF, #F5F7FA, #D3DAE6, #006BB4),
adds animated thinking indicator with live elapsed timer, maximize/restore,
quick-prompt chips, multi-turn chat history, copy button, and collapsible tool traces.
"""

import asyncio
import http.cookiejar
import sys
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.copilot import ask_copilot

WAZUH_UPSTREAM = "https://localhost:443"

app = FastAPI(title="Wazuh + Embedded Offline AI SOC Copilot")

class _NoCookieJar(http.cookiejar.CookieJar):
    """Disable httpx's shared cookie jar so proxy never mixes/corrupts browser cookies."""
    def set_cookie(self, cookie):
        return
    def extract_cookies(self, response, request):
        return


client = httpx.AsyncClient(
    base_url=WAZUH_UPSTREAM,
    verify=False,
    follow_redirects=False,
    timeout=60.0,
    cookies=_NoCookieJar(),
)

WIDGET_JS = r"""
(function() {
  if (window.__socAiWidgetLoaded) return;
  window.__socAiWidgetLoaded = true;

  const history = [];

  function mdToHtml(text) {
    let s = String(text || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    s = s.replace(/`([^`]+)`/g, '<code class="soc-code">$1</code>');
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    const lines = s.split('\n');
    let out = '', inList = false;
    for (const raw of lines) {
      const line = raw.trim();
      if (line.startsWith('### ')) {
        if (inList) { out += '</ul>'; inList = false; }
        out += '<div class="soc-h3">' + line.slice(4) + '</div>';
      } else if (line.startsWith('- ') || line.startsWith('* ')) {
        if (!inList) { out += '<ul class="soc-ul">'; inList = true; }
        out += '<li>' + line.slice(2) + '</li>';
      } else {
        if (inList) { out += '</ul>'; inList = false; }
        if (line === '') out += '<div class="soc-gap"></div>';
        else out += '<p class="soc-p">' + line + '</p>';
      }
    }
    if (inList) out += '</ul>';
    return out;
  }

  function ensureWidget() {
    if (document.getElementById('soc-ai-fab')) return;

    const style = document.createElement('style');
    style.textContent = `
      #soc-ai-fab {
        position: fixed !important; right: 20px !important; bottom: 20px !important;
        z-index: 2147483647 !important; display: inline-flex !important;
        align-items: center !important; gap: 8px !important;
        background: #006BB4 !important; color: #FFFFFF !important;
        border: 1px solid #005A99 !important; border-radius: 999px !important;
        padding: 10px 18px !important;
        font: 600 13px/1 -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif !important;
        box-shadow: 0 6px 18px rgba(0,107,180,0.28), 0 1px 3px rgba(0,0,0,0.12) !important;
        cursor: pointer !important; transition: transform .15s ease, background .15s ease !important;
      }
      #soc-ai-fab:hover { background: #005A99 !important; transform: translateY(-1px) !important; }
      #soc-ai-fab svg { width: 16px; height: 16px; }

      #soc-ai-drawer {
        position: fixed !important; right: 20px !important; bottom: 72px !important;
        z-index: 2147483647 !important;
        width: 430px !important; max-width: calc(100vw - 32px) !important;
        height: 540px !important; max-height: calc(100vh - 104px) !important;
        background: #FFFFFF !important; color: #1A1C21 !important;
        border: 1px solid #D3DAE6 !important; border-radius: 12px !important;
        box-shadow: 0 16px 44px rgba(17,24,39,0.16), 0 2px 8px rgba(17,24,39,0.08) !important;
        display: none; flex-direction: column; overflow: hidden;
        font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif !important;
      }
      #soc-ai-drawer.open { display: flex !important; }
      #soc-ai-drawer.expanded {
        width: 720px !important; height: calc(100vh - 104px) !important;
      }

      #soc-ai-head {
        background: #FFFFFF; border-bottom: 1px solid #E6EBF2; padding: 12px 14px;
        display: flex; justify-content: space-between; align-items: center;
      }
      .soc-brand { display: flex; align-items: center; gap: 9px; }
      .soc-avatar {
        width: 28px; height: 28px; border-radius: 8px; background: #EBF4FB;
        color: #006BB4; display: flex; align-items: center; justify-content: center;
        border: 1px solid #CBE4F7;
      }
      .soc-title { font-size: 13.5px; font-weight: 700; color: #1A1C21; line-height: 1.2; }
      .soc-sub { font-size: 10.5px; color: #535966; display: flex; align-items: center; gap: 5px; margin-top: 1px; }
      .soc-dot { width: 6px; height: 6px; border-radius: 50%; background: #017D73; display: inline-block; }
      .soc-hbtns { display: flex; align-items: center; gap: 4px; }
      .soc-iconbtn {
        background: transparent; border: 1px solid transparent; color: #535966;
        width: 28px; height: 28px; border-radius: 6px; cursor: pointer;
        display: inline-flex; align-items: center; justify-content: center; font-size: 14px;
      }
      .soc-iconbtn:hover { background: #F5F7FA; color: #1A1C21; border-color: #D3DAE6; }

      #soc-ai-chips {
        padding: 8px 12px; background: #FAFBFD; border-bottom: 1px solid #E6EBF2;
        display: flex; gap: 6px; flex-wrap: wrap;
      }
      .soc-chip {
        background: #FFFFFF; color: #343741; border: 1px solid #D3DAE6; border-radius: 999px;
        padding: 4px 10px; font-size: 11px; font-weight: 500; cursor: pointer;
      }
      .soc-chip:hover { border-color: #006BB4; color: #006BB4; background: #F0F7FC; }

      #soc-ai-msgs {
        flex: 1; overflow-y: auto; padding: 14px; display: flex;
        flex-direction: column; gap: 12px; background: #F5F7FA;
      }
      .soc-msg-wrap { display: flex; flex-direction: column; max-width: 92%; }
      .soc-msg-wrap.user { align-self: flex-end; align-items: flex-end; }
      .soc-msg-wrap.bot { align-self: flex-start; align-items: flex-start; width: 92%; }

      .soc-msg {
        padding: 10px 13px; border-radius: 10px; font-size: 12.8px; line-height: 1.5;
        word-break: break-word;
      }
      .soc-msg.user { background: #006BB4; color: #FFFFFF; border-bottom-right-radius: 3px; }
      .soc-msg.bot {
        background: #FFFFFF; color: #1A1C21; border: 1px solid #DCE2EC;
        border-bottom-left-radius: 3px; box-shadow: 0 1px 2px rgba(17,24,39,0.04); width: 100%;
      }
      .soc-p { margin: 0; }
      .soc-h3 { font-size: 13px; font-weight: 700; color: #1A1C21; margin: 6px 0 3px; }
      .soc-gap { height: 6px; }
      .soc-ul { margin: 4px 0 2px 16px; padding: 0; }
      .soc-ul li { margin-bottom: 4px; }
      .soc-code {
        background: #F0F3F8; color: #0B4F7A; padding: 1px 5px; border-radius: 4px;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px;
      }

      .soc-foot {
        display: flex; justify-content: space-between; align-items: center;
        margin-top: 8px; padding-top: 6px; border-top: 1px solid #EEF1F6;
        font-size: 11px; color: #69707D;
      }
      .soc-tools-btn, .soc-copy-btn {
        background: none; border: none; color: #006BB4; cursor: pointer;
        font-size: 11px; font-weight: 600; padding: 0;
      }
      .soc-tools-btn:hover, .soc-copy-btn:hover { text-decoration: underline; }
      .soc-tools-list {
        display: none; margin-top: 6px; background: #F7F9FC; border: 1px solid #E2E7F0;
        border-radius: 6px; padding: 6px 8px; font-family: ui-monospace, SFMono-Regular, monospace;
        font-size: 10.5px; color: #343741;
      }
      .soc-tools-list.open { display: block; }

      .soc-thinking {
        display: flex; align-items: center; gap: 10px;
        color: #343741; font-size: 12.5px;
      }
      .soc-radar {
        position: relative; width: 20px; height: 20px; flex-shrink: 0;
      }
      .soc-radar::before, .soc-radar::after {
        content: ""; position: absolute; inset: 0; border-radius: 50%;
        border: 2px solid #006BB4; opacity: 0.7;
        animation: soc-pulse 1.4s ease-out infinite;
      }
      .soc-radar::after { animation-delay: 0.7s; }
      .soc-radar-core {
        position: absolute; width: 6px; height: 6px; border-radius: 50%;
        background: #006BB4; top: 7px; left: 7px;
      }
      @keyframes soc-pulse {
        0% { transform: scale(0.35); opacity: 0.9; }
        100% { transform: scale(1.15); opacity: 0; }
      }
      .soc-elapsed { color: #69707D; font-variant-numeric: tabular-nums; font-size: 11px; margin-left: auto; }

      #soc-ai-form {
        display: flex; gap: 8px; padding: 10px 12px; background: #FFFFFF;
        border-top: 1px solid #E6EBF2;
      }
      #soc-ai-input {
        flex: 1; background: #F5F7FA; color: #1A1C21; border: 1px solid #D3DAE6;
        border-radius: 8px; padding: 9px 11px; font-size: 12.8px; outline: none;
      }
      #soc-ai-input:focus { border-color: #006BB4; background: #FFFFFF; box-shadow: 0 0 0 2px rgba(0,107,180,0.12); }
      #soc-ai-send {
        background: #006BB4; color: #FFFFFF; border: none; border-radius: 8px;
        padding: 0 15px; font-weight: 600; cursor: pointer; font-size: 12.8px;
      }
      #soc-ai-send:hover { background: #005A99; }
      #soc-ai-send.stop { background: #BD271E; }
      #soc-ai-send.stop:hover { background: #9C1F17; }
    `;
    (document.head || document.documentElement).appendChild(style);

    const AI_ICON_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.3L19 10.2l-5.1 1.9L12 17.4l-1.9-5.3L5 10.2l5.1-1.9L12 3z"/><path d="M19 3v3M20.5 4.5h-3M5 17v2.5M6.25 18.25h-2.5"/></svg>`;

    const fab = document.createElement('button');
    fab.id = 'soc-ai-fab';
    fab.type = 'button';
    fab.innerHTML = `${AI_ICON_SVG}<span>Ask AI SOC</span>`;

    const drawer = document.createElement('div');
    drawer.id = 'soc-ai-drawer';
    drawer.innerHTML = `
      <div id="soc-ai-head">
        <div class="soc-brand">
          <div class="soc-avatar">${AI_ICON_SVG}</div>
          <div>
            <div class="soc-title">AI SOC Copilot</div>
            <div class="soc-sub"><i class="soc-dot"></i> Offline &bull; qwen2.5:3b &bull; Read-only</div>
          </div>
        </div>
        <div class="soc-hbtns">
          <button class="soc-iconbtn" id="soc-ai-clear" type="button" title="Clear chat">↺</button>
          <button class="soc-iconbtn" id="soc-ai-expand" type="button" title="Expand / Restore">⤢</button>
          <button class="soc-iconbtn" id="soc-ai-close" type="button" title="Close">&times;</button>
        </div>
      </div>
      <div id="soc-ai-msgs">
        <div class="soc-msg-wrap bot">
          <div class="soc-msg bot">${mdToHtml("Hello — I'm your **offline SOC Copilot**. Ask about any alert ID, IP, MITRE technique, change ticket, prompt injection, or agent status. All lookups are strictly **read-only**.")}</div>
        </div>
      </div>
      <form id="soc-ai-form">
        <input id="soc-ai-input" type="text" placeholder="Ask about alerts, IPs, MITRE, tickets..." autocomplete="off" />
        <button id="soc-ai-send" type="submit">Send</button>
      </form>
    `;

    document.documentElement.appendChild(fab);
    document.documentElement.appendChild(drawer);

    const closeBtn = drawer.querySelector('#soc-ai-close');
    const expandBtn = drawer.querySelector('#soc-ai-expand');
    const clearBtn = drawer.querySelector('#soc-ai-clear');
    const form = drawer.querySelector('#soc-ai-form');
    const input = drawer.querySelector('#soc-ai-input');
    const sendBtn = drawer.querySelector('#soc-ai-send');
    const msgs = drawer.querySelector('#soc-ai-msgs');

    let activeController = null;

    fab.onclick = () => { drawer.classList.toggle('open'); if (drawer.classList.contains('open')) input.focus(); };
    closeBtn.onclick = () => drawer.classList.remove('open');
    expandBtn.onclick = () => drawer.classList.toggle('expanded');
    clearBtn.onclick = () => {
      if (activeController) { activeController.abort(); activeController = null; }
      sendBtn.textContent = 'Send';
      sendBtn.classList.remove('stop');
      history.length = 0;
      msgs.innerHTML = `<div class="soc-msg-wrap bot"><div class="soc-msg bot">${mdToHtml("Chat cleared. Ask anything about your Wazuh telemetry — strictly **read-only**.")}</div></div>`;
    };

    function appendUser(text) {
      const w = document.createElement('div');
      w.className = 'soc-msg-wrap user';
      const b = document.createElement('div');
      b.className = 'soc-msg user';
      b.textContent = text;
      w.appendChild(b);
      msgs.appendChild(w);
      msgs.scrollTop = msgs.scrollHeight;
    }

    function appendThinking() {
      const w = document.createElement('div');
      w.className = 'soc-msg-wrap bot';
      w.innerHTML = `
        <div class="soc-msg bot">
          <div class="soc-thinking">
            <div class="soc-radar"><div class="soc-radar-core"></div></div>
            <span id="soc-stage">Scanning Wazuh telemetry…</span>
            <span class="soc-elapsed" id="soc-sec">0.0s</span>
          </div>
        </div>`;
      msgs.appendChild(w);
      msgs.scrollTop = msgs.scrollHeight;
      const t0 = performance.now();
      const stageEl = w.querySelector('#soc-stage');
      const secEl = w.querySelector('#soc-sec');
      const timer = setInterval(() => {
        const el = (performance.now() - t0) / 1000;
        secEl.textContent = el.toFixed(1) + 's';
        if (el > 1.2 && stageEl) stageEl.textContent = 'Analyzing evidence with qwen2.5:3b…';
      }, 100);
      return { el: w, stop: () => clearInterval(timer) };
    }

    function appendBot(answer, tools, latency) {
      const w = document.createElement('div');
      w.className = 'soc-msg-wrap bot';
      const box = document.createElement('div');
      box.className = 'soc-msg bot';
      const content = document.createElement('div');
      content.innerHTML = mdToHtml(answer);
      box.appendChild(content);

      const foot = document.createElement('div');
      foot.className = 'soc-foot';
      const tBtn = document.createElement('button');
      tBtn.className = 'soc-tools-btn';
      tBtn.type = 'button';
      tBtn.textContent = `${(tools || []).length} tool call(s) • ${latency || '?'}s`;
      const cBtn = document.createElement('button');
      cBtn.className = 'soc-copy-btn';
      cBtn.type = 'button';
      cBtn.textContent = 'Copy';
      cBtn.onclick = () => {
        navigator.clipboard?.writeText(answer);
        cBtn.textContent = 'Copied';
        setTimeout(() => cBtn.textContent = 'Copy', 1200);
      };
      foot.appendChild(tBtn);
      foot.appendChild(cBtn);
      box.appendChild(foot);

      const tList = document.createElement('div');
      tList.className = 'soc-tools-list';
      tList.textContent = (tools || []).join('\n');
      tBtn.onclick = () => tList.classList.toggle('open');
      box.appendChild(tList);

      w.appendChild(box);
      msgs.appendChild(w);
      msgs.scrollTop = msgs.scrollHeight;
    }

    form.onsubmit = async (e) => {
      e.preventDefault();
      if (activeController) {
        activeController.abort();
        return;
      }
      const q = input.value.trim();
      if (!q) return;
      input.value = '';
      appendUser(q);
      const think = appendThinking();
      activeController = new AbortController();
      sendBtn.textContent = 'Stop';
      sendBtn.classList.add('stop');
      try {
        const r = await fetch('/__soc_copilot/ask', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({question: q, history: history.slice(-6)}),
          signal: activeController.signal
        });
        const d = await r.json();
        think.stop();
        think.el.remove();
        const ans = d.answer || d.error || 'No response.';
        appendBot(ans, d.tools_used || [], d.latency_sec || '?');
        history.push({role: 'user', content: q});
        history.push({role: 'assistant', content: ans});
      } catch (err) {
        think.stop();
        think.el.remove();
        if (err.name === 'AbortError') {
          appendBot('_Query stopped by analyst._', [], 'stopped');
        } else {
          appendBot('Copilot error: ' + err, [], '?');
        }
      } finally {
        activeController = null;
        sendBtn.textContent = 'Send';
        sendBtn.classList.remove('stop');
        input.focus();
      }
    };
  }

  ensureWidget();
  setInterval(ensureWidget, 1500);
})();
"""

WIDGET_HTML = '<script src="/__soc_copilot/widget.js" defer></script>'


class AskRequest(BaseModel):
    question: str
    history: list[dict[str, str]] = Field(default_factory=list)


@app.get("/__soc_copilot/widget.js")
async def serve_widget_js():
    return Response(content=WIDGET_JS, media_type="application/javascript")


@app.post("/__soc_copilot/ask")
async def copilot_ask(req: AskRequest):
    try:
        res = await asyncio.to_thread(ask_copilot, req.question, req.history)
        return JSONResponse(res)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


HOP_HEADERS = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}
STRIP_RESP_HEADERS = {"date", "server", "content-length", "transfer-encoding", "content-encoding", "content-security-policy", "x-frame-options"}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def proxy(request: Request, path: str):
    url = f"/{path}"
    if request.url.query:
        url += f"?{request.url.query}"

    fwd_headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_HEADERS}
    fwd_headers["host"] = "localhost:443"
    if "origin" in fwd_headers:
        fwd_headers["origin"] = "https://localhost:443"

    body = await request.body()
    upstream = await client.request(request.method, url, headers=fwd_headers, content=body)

    content = upstream.content
    ctype = upstream.headers.get("content-type", "")
    if "text/html" in ctype.lower() and b"</body>" in content.lower():
        idx = content.lower().rfind(b"</body>")
        content = content[:idx] + WIDGET_HTML.encode("utf-8") + content[idx:]

    resp = Response(content=content, status_code=upstream.status_code, media_type=ctype.split(";")[0] if ctype else None)
    for k, v in upstream.headers.items():
        lk = k.lower()
        if lk in STRIP_RESP_HEADERS or lk == "set-cookie":
            continue
        resp.headers[k] = v

    is_https = request.headers.get("x-forwarded-proto", "").lower() == "https"
    for sc in upstream.headers.get_list("set-cookie"):
        sc_clean = sc.replace("; Secure", "").replace("; secure", "")
        if "samesite=" not in sc_clean.lower():
            sc_clean += "; SameSite=Lax"
        if is_https:
            sc_clean += "; Secure"
        resp.headers.append("set-cookie", sc_clean)

    return resp
