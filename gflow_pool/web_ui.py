"""Bento Grid 模块化分区 + Httpster 克制排版风格的纯多账号池实时调度控制台页面。"""

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>gflow-account-pool · Google Flow 多账号池与 Agent 自动化调度看板</title>
  <style>
    :root {
      --bg: #f4f4f1;
      --surface: #ffffff;
      --surface-dark: #111318;
      --ink: #121417;
      --muted: #626770;
      --line: #e2e2dc;
      --accent: #ea580c;
      --ok: #15803d;
      --ok-bg: #dcfce7;
      --warn: #b45309;
      --warn-bg: #fef3c7;
      --err: #b91c1c;
      --err-bg: #fee2e2;
      --mono: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
      --sans: "Segoe UI", "Microsoft YaHei UI", system-ui, -apple-system, sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      line-height: 1.5;
      padding: 28px 32px 48px;
      max-width: 1320px;
      margin: 0 auto;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      gap: 20px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--line);
      margin-bottom: 24px;
    }
    .kicker {
      font-family: var(--mono);
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--accent);
      font-weight: 700;
      margin-bottom: 6px;
    }
    h1 {
      font-size: 30px;
      letter-spacing: -0.025em;
      font-weight: 800;
      line-height: 1.15;
    }
    .sub {
      color: var(--muted);
      font-size: 14px;
      margin-top: 6px;
    }
    .actions {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
    }
    button {
      font-family: var(--sans);
      font-size: 13px;
      font-weight: 600;
      padding: 9px 15px;
      border-radius: 10px;
      border: 1px solid var(--line);
      background: var(--surface);
      color: var(--ink);
      cursor: pointer;
      transition: all 0.14s ease;
    }
    button:hover { border-color: #111318; transform: translateY(-1px); }
    button.primary {
      background: var(--surface-dark);
      color: #ffffff;
      border-color: var(--surface-dark);
    }
    button.accent {
      background: var(--accent);
      color: #ffffff;
      border-color: var(--accent);
    }
    /* Bento 12 列主网格：主从尺寸严格映射信息权重 */
    .bento {
      display: grid;
      grid-template-columns: repeat(12, 1fr);
      gap: 16px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 18px;
      padding: 20px 22px;
    }
    .card.dark {
      background: var(--surface-dark);
      color: #f8fafc;
      border-color: #1e232c;
    }
    .span-3 { grid-column: span 3; }
    .span-4 { grid-column: span 4; }
    .span-5 { grid-column: span 5; }
    .span-7 { grid-column: span 7; }
    .span-8 { grid-column: span 8; }
    .span-12 { grid-column: span 12; }
    .metric-label {
      font-size: 12px;
      color: var(--muted);
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .dark .metric-label { color: #94a3b8; }
    .metric-val {
      font-size: 38px;
      font-weight: 800;
      letter-spacing: -0.03em;
      margin-top: 8px;
      font-variant-numeric: tabular-nums;
    }
    .metric-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .dark .metric-sub { color: #94a3b8; }
    .section-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
    }
    .section-head h2 {
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .slots-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
    }
    .slot-box {
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 16px;
      background: #fafaf8;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .slot-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
    }
    .slot-name { font-weight: 700; font-size: 15px; }
    .badge {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      padding: 3px 8px;
      border-radius: 999px;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .badge.ready { background: var(--ok-bg); color: var(--ok); }
    .badge.busy { background: #dbeafe; color: #1d4ed8; }
    .badge.cooldown { background: var(--warn-bg); color: var(--warn); }
    .badge.needs_auth { background: var(--err-bg); color: var(--err); }
    .lanes-row { display: flex; gap: 6px; flex-wrap: wrap; }
    .lane-tag {
      font-family: var(--mono);
      font-size: 11px;
      background: #ecece6;
      color: #27272a;
      padding: 2px 7px;
      border-radius: 6px;
    }
    .mono-row {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
    }
    .err-box {
      font-size: 12px;
      color: var(--err);
      background: var(--err-bg);
      padding: 7px 9px;
      border-radius: 8px;
      word-break: break-word;
    }
    pre {
      font-family: var(--mono);
      font-size: 12px;
      background: #0b0d12;
      color: #e2e8f0;
      padding: 14px;
      border-radius: 12px;
      overflow-x: auto;
      line-height: 1.55;
      border: 1px solid #262c38;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--line);
      vertical-align: top;
    }
    th {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      font-weight: 700;
    }
    .toast {
      position: fixed;
      right: 24px;
      bottom: 24px;
      background: #111318;
      color: #ffffff;
      padding: 11px 16px;
      border-radius: 12px;
      font-size: 13px;
      display: none;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.18);
    }
    @media (max-width: 980px) {
      .span-3, .span-4, .span-5, .span-7, .span-8 { grid-column: span 12; }
      .slots-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header>
    <div>
      <div class="kicker">Google Flow · Agent MCP Multi-Account Pool</div>
      <h1>Google Flow 多账号池调度与自动剪辑控制台</h1>
      <div class="sub">1 槽位 = 1 Chrome Profile = 1 独立代理 · 供 Antigravity / Claude Code / Cursor 直接调用</div>
    </div>
    <div class="actions">
      <button onclick="refreshState()">刷新状态</button>
      <button class="accent" onclick="simulateFailover()">演示：模拟 1 号熔断并自动切换接力</button>
      <button class="primary" onclick="copyMcpConfig()">复制 Agent MCP 配置 JSON</button>
    </div>
  </header>

  <main class="bento">
    <section class="card span-3">
      <div class="metric-label">可用健康账号</div>
      <div class="metric-val" id="m-ready">-</div>
      <div class="metric-sub" id="m-total">总配置槽位：-</div>
    </section>
    <section class="card span-3">
      <div class="metric-label">池内总可用积分</div>
      <div class="metric-val" id="m-credits">-</div>
      <div class="metric-sub">跨账号实时加权余额汇总</div>
    </section>
    <section class="card span-3">
      <div class="metric-label">累计成功出片</div>
      <div class="metric-val" id="m-ok">-</div>
      <div class="metric-sub">零抢锁并发隔离调度</div>
    </section>
    <section class="card dark span-3">
      <div class="metric-label">MCP 服务端口</div>
      <div class="metric-val" style="font-size:24px;margin-top:16px;font-family:var(--mono)">/mcp · stdio</div>
      <div class="metric-sub" style="margin-top:8px">支持 Agent 自动生图、换鞋视频与 FFmpeg 剪辑</div>
    </section>

    <section class="card span-8">
      <div class="section-head">
        <h2>Google Flow 账号隔离槽位池（三链路分级路由）</h2>
        <span class="metric-label">Profile &amp; Proxy 隔离防封</span>
      </div>
      <div class="slots-grid" id="slots-grid"></div>
    </section>

    <section class="card dark span-4">
      <div class="section-head">
        <h2 style="color:#fff">Agent 一键挂载配置（mcp_config.json）</h2>
        <span class="badge ready">Standard MCP</span>
      </div>
      <pre id="mcp-json">正在加载...</pre>
      <div class="metric-sub" style="margin-top:10px">
        挂载后可直接吩咐 Agent：“帮我用 Google Flow 生成白牌参考图、替换视频鞋款，并自动分屏剪辑配音输出”。
      </div>
    </section>

    <section class="card span-12">
      <div class="section-head">
        <h2>近期 Agent 调度与熔断转移追踪流水</h2>
        <span class="metric-label">自动容灾记录</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>任务 ID</th>
            <th>路由链路</th>
            <th>执行动作</th>
            <th>落盘槽位</th>
            <th>重试次数</th>
            <th>状态</th>
            <th>追踪详情</th>
          </tr>
        </thead>
        <tbody id="tasks-body"></tbody>
      </table>
    </section>
  </main>

  <div class="toast" id="toast"></div>

  <script>
    const SAFE_STATUS = new Set(['ready', 'busy', 'cooldown', 'needs_auth']);

    function maskProxyDisplay(proxy) {
      const raw = String(proxy || '').trim();
      if (!raw) return '直连';
      const schemeIdx = raw.indexOf('://');
      if (schemeIdx !== -1) {
        const schemePrefix = raw.slice(0, schemeIdx + 3);
        const rest = raw.slice(schemeIdx + 3);
        const atIdx = rest.lastIndexOf('@');
        if (atIdx !== -1 && atIdx < rest.length - 1) {
          return `${schemePrefix}***:***@${rest.slice(atIdx + 1)}`;
        }
        return raw;
      }
      return raw.replace(
        /^([A-Za-z0-9._%+\-]+):([^\s@;\"'<>]+)@([A-Za-z0-9.\-\[\]:]+(?::\d{1,5})?)$/,
        '***:***@$3'
      );
    }

    function safeStatusClass(status) {
      const norm = String(status || '').toLowerCase();
      return SAFE_STATUS.has(norm) ? norm : 'needs_auth';
    }

    function el(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    function buildMonoRow(label, value) {
      const row = el('div', 'mono-row');
      row.append(el('span', '', label), el('span', '', value));
      return row;
    }

    function showToast(msg) {
      const node = document.getElementById('toast');
      node.textContent = String(msg ?? '');
      node.style.display = 'block';
      setTimeout(() => { node.style.display = 'none'; }, 2800);
    }

    async function refreshState() {
      const [stRes, cfgRes] = await Promise.all([
        fetch('/api/pool/status'),
        fetch('/api/mcp-config')
      ]);
      const data = await stRes.json();
      const cfg = await cfgRes.json();

      document.getElementById('m-ready').textContent = `${data.ready_slots} / ${data.total_slots}`;
      document.getElementById('m-total').textContent = `熔断或验证中：${data.total_slots - data.ready_slots} 个`;
      const sumCredits = data.slots.reduce((a, s) => a + (s.credits_remaining || 0), 0);
      const sumOk = data.slots.reduce((a, s) => a + (s.total_succeeded || 0), 0);
      document.getElementById('m-credits').textContent = sumCredits.toLocaleString();
      document.getElementById('m-ok').textContent = sumOk;

      document.getElementById('mcp-json').textContent = JSON.stringify(cfg, null, 2);

      const grid = document.getElementById('slots-grid');
      const slotNodes = (data.slots || []).map(s => {
        const box = el('div', 'slot-box');

        const top = el('div', 'slot-top');
        top.append(
          el('span', 'slot-name', s.name),
          el('span', `badge ${safeStatusClass(s.status)}`, String(s.status || '').toUpperCase())
        );
        box.append(top);

        const lanesRow = el('div', 'lanes-row');
        (s.lanes || []).forEach(l => lanesRow.append(el('span', 'lane-tag', l)));
        box.append(lanesRow);

        box.append(
          buildMonoRow('Profile', s.profile),
          buildMonoRow('剩余积分', (s.credits_remaining || 0).toLocaleString()),
          buildMonoRow('成功 / 失败', `${s.total_succeeded} / ${s.total_failed}`),
          buildMonoRow('代理', maskProxyDisplay(s.proxy))
        );

        if (s.last_error) {
          box.append(el('div', 'err-box', s.last_error));
        }

        if (s.status !== 'ready') {
          const btn = el('button', '', '人工确认后恢复接单');
          btn.type = 'button';
          btn.addEventListener('click', () => resetSlot(s.name));
          box.append(btn);
        }
        return box;
      });
      grid.replaceChildren(...slotNodes);

      const tbody = document.getElementById('tasks-body');
      const tasks = data.recent_tasks || [];
      if (!tasks.length) {
        const tr = document.createElement('tr');
        const td = el('td', '', '暂无调度记录，点击右上角模拟熔断转移或用 AI Agent 发起 MCP 调用。');
        td.colSpan = 7;
        td.style.color = '#64748b';
        tr.append(td);
        tbody.replaceChildren(tr);
        return;
      }

      const taskRows = tasks.map(t => {
        const hist = (t.meta && t.meta.attempt_history)
          ? t.meta.attempt_history.map(h => `${h.slot}${h.result ? ' (' + h.result + ')' : ''}`).join(' → ')
          : '-';

        const tr = document.createElement('tr');

        const tdId = el('td', '', t.task_id);
        tdId.style.fontFamily = 'var(--mono)';

        const tdLane = document.createElement('td');
        tdLane.append(el('span', 'lane-tag', t.lane));

        const tdAction = el('td', '', t.action);

        const tdSlot = el('td', '', t.slot_name || '-');
        tdSlot.style.fontFamily = 'var(--mono)';

        const tdAttempts = el('td', '', String(t.attempts ?? 0));

        const tdStatus = document.createElement('td');
        tdStatus.append(el('span', `badge ${t.status === 'succeeded' ? 'ready' : 'needs_auth'}`, t.status));

        const tdHist = el('td', '', hist);
        tdHist.style.fontSize = '12px';
        tdHist.style.color = '#475569';

        tr.append(tdId, tdLane, tdAction, tdSlot, tdAttempts, tdStatus, tdHist);
        return tr;
      });
      tbody.replaceChildren(...taskRows);
    }

    async function resetSlot(name) {
      const res = await fetch(`/api/slots/${encodeURIComponent(name)}/reset`, { method: 'POST' });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        showToast(`恢复失败 (${res.status}): ${err.detail || '请检查权限或同源策略'}`);
        return;
      }
      showToast(`已恢复槽位 [${name}] 至健康接单队列`);
      refreshState();
    }

    async function simulateFailover() {
      const res = await fetch('/api/pool/simulate-failover', { method: 'POST' });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        showToast(`演示失败 (${res.status}): ${err.detail || '请检查权限或同源策略'}`);
        return;
      }
      const data = await res.json();
      showToast(data.message || '模拟熔断并自动切换接力完成');
      refreshState();
    }

    async function copyMcpConfig() {
      const txt = document.getElementById('mcp-json').textContent;
      await navigator.clipboard.writeText(txt);
      showToast('已复制 MCP 配置 JSON，可直接粘贴至 Antigravity / Claude Code / Cursor');
    }

    refreshState();
    setInterval(refreshState, 4000);
  </script>
</body>
</html>
"""
