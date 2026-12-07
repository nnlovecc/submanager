'use strict';

const $ = (s, el) => (el || document).querySelector(s);
const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));

const state = {
  view: 'dashboard',
  panels: [], groups: [], nodes: [], subs: [],
  siteTitle: '订阅管理器',
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch (e) { /* ignore */ }
  if (res.status === 401) { showAuth(false); throw new Error('未登录'); }
  if (!res.ok || data.ok === false) throw new Error(data.error || ('请求失败 HTTP ' + res.status));
  return data;
}

function toast(msg, isErr) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (isErr ? ' err' : '');
  setTimeout(() => t.classList.add('hidden'), 2600);
}

function fmtBytes(n) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 2 : 0) + ' ' + u[i];
}

function shParts(unix) {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const o = {};
  for (const p of f.formatToParts(new Date(unix * 1000))) o[p.type] = p.value;
  return o;
}

function fmtTime(unix) {
  if (!unix) return '—';
  const o = shParts(unix);
  return `${o.year}-${o.month}-${o.day} ${o.hour}:${o.minute}`;
}

function shWallToUnix(s) {
  const m = s.match(/(\d+)-(\d+)-(\d+)T(\d+):(\d+)/);
  if (!m) return 0;
  return Math.floor(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) / 1000) - 8 * 3600;
}

function daysLeft(unix) {
  if (!unix) return '永久';
  const diff = unix - Math.floor(Date.now() / 1000);
  if (diff <= 0) return '已到期';
  const d = Math.floor(diff / 86400);
  if (d >= 1) return `还剩 ${d} 天`;
  return `还剩 ${Math.floor(diff / 3600)} 小时`;
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制');
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); ta.remove();
    toast('已复制');
  }
}

// ---------- modal ----------
let modalSave = null;
function openModal(title, bodyHTML, saveLabel, onSave) {
  $('#modalTitle').textContent = title;
  $('#modalBody').innerHTML = bodyHTML;
  const foot = $('#modalFoot');
  foot.innerHTML = '';
  const cancel = document.createElement('button');
  cancel.className = 'btn'; cancel.textContent = '取消';
  cancel.onclick = closeModal;
  foot.appendChild(cancel);
  modalSave = onSave || null;
  if (saveLabel) {
    const save = document.createElement('button');
    save.className = 'btn primary'; save.textContent = saveLabel;
    save.onclick = async () => {
      save.disabled = true;
      try { await modalSave(); } catch (e) { toast(e.message, true); save.disabled = false; }
    };
    foot.appendChild(save);
  }
  $('#modal').classList.remove('hidden');
}
function closeModal() { $('#modal').classList.add('hidden'); modalSave = null; }
$('#modalClose').onclick = closeModal;
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });

function confirmModal(text, onOk) {
  openModal('确认', `<p style="line-height:1.7">${esc(text)}</p>`, '确定', async () => { await onOk(); closeModal(); });
}

// ---------- auth ----------
function showAuth(isSetup) {
  $('#app').classList.add('hidden');
  $('#authOverlay').classList.remove('hidden');
  $('#authHint').textContent = isSetup ? '首次使用，请设置管理员密码（至少 8 位）' : '请输入管理员密码';
  $('#authSubmit').textContent = isSetup ? '设置并进入' : '登录';
  $('#authSubmit').onclick = async () => {
    const pw = $('#authPassword').value;
    $('#authError').textContent = '';
    try {
      await api('POST', isSetup ? '/api/setup' : '/api/login', { password: pw });
      await enterApp();
    } catch (e) { $('#authError').textContent = e.message; }
  };
  $('#authPassword').onkeydown = e => { if (e.key === 'Enter') $('#authSubmit').click(); };
}

async function enterApp() {
  $('#authOverlay').classList.add('hidden');
  $('#app').classList.remove('hidden');
  await loadAll();
  switchView('dashboard');
}

$('#logoutBtn').onclick = async () => { await api('POST', '/api/logout'); showAuth(false); };

// ---------- data ----------
async function loadAll() {
  const [p, g, n, s] = await Promise.all([
    api('GET', '/api/panels'), api('GET', '/api/groups'),
    api('GET', '/api/nodes'), api('GET', '/api/subs'),
  ]);
  state.panels = p.panels; state.groups = g.groups; state.nodes = n.nodes; state.subs = s.subs;
}

function panelName(id) {
  const p = state.panels.find(x => x.id === id);
  return p ? p.name : ('面板#' + id);
}
function groupName(id) {
  const g = state.groups.find(x => x.id === id);
  return g ? g.name : ('分组#' + id);
}

// ---------- view switching ----------
const viewTitles = { dashboard: '仪表盘', nodes: '节点管理', subs: '订阅管理', panels: '面板对接', logs: '拉取日志', settings: '设置' };
function switchView(v) {
  state.view = v;
  $$('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.view === v));
  $$('.view').forEach(el => el.classList.add('hidden'));
  $('#view-' + v).classList.remove('hidden');
  $('#viewTitle').textContent = viewTitles[v];
  const actions = $('#topbarActions');
  actions.innerHTML = '';
  if (v === 'nodes') {
    actions.innerHTML = '<button class="btn" id="addGroupBtn">新建分组</button><button class="btn primary" id="addNodeBtn">添加节点</button>';
    $('#addNodeBtn').onclick = () => nodeModal(null);
    $('#addGroupBtn').onclick = () => groupModal(null);
    renderNodes();
  } else if (v === 'subs') {
    actions.innerHTML = '<button class="btn primary" id="addSubBtn">新建订阅</button>';
    $('#addSubBtn').onclick = () => subModal(null);
    renderSubs();
  } else if (v === 'panels') {
    actions.innerHTML = '<button class="btn primary" id="addPanelBtn">添加面板</button>';
    $('#addPanelBtn').onclick = () => panelModal(null);
    renderPanels();
  } else if (v === 'dashboard') {
    renderDashboard();
  } else if (v === 'logs') {
    renderLogs();
  } else if (v === 'settings') {
    renderSettings();
  }
}
$$('.nav-item').forEach(el => el.onclick = () => switchView(el.dataset.view));

// ---------- dashboard ----------
async function renderDashboard() {
  const el = $('#view-dashboard');
  el.innerHTML = '<div class="empty">加载中…</div>';
  try {
    const d = await api('GET', '/api/dashboard');
    const s = d.stats;
    el.innerHTML = `
      <div class="stat-grid">
        <div class="stat-card"><div class="num">${s.nodesEnabled}/${s.nodes}</div><div class="lbl">启用节点 / 总节点</div></div>
        <div class="stat-card"><div class="num">${s.subsActive}</div><div class="lbl">有效订阅</div></div>
        <div class="stat-card warn"><div class="num">${s.subsExpiring7d}</div><div class="lbl">7 天内到期</div></div>
        <div class="stat-card"><div class="num">${s.subsExpired + s.subsDisabled}</div><div class="lbl">已失效订阅</div></div>
        <div class="stat-card"><div class="num">${fmtBytes(s.trafficUp + s.trafficDown)}</div><div class="lbl">累计流量</div></div>
        <div class="stat-card"><div class="num">${s.fetches24h}</div><div class="lbl">24h 拉取次数</div></div>
      </div>
      <div class="card"><h3>订阅概览</h3>${d.subs.length ? d.subs.map(subRow).join('') : '<div class="empty">暂无订阅</div>'}</div>
      <div class="card"><h3>最近拉取</h3>${d.recentLogs.length ? d.recentLogs.map(logRow).join('') : '<div class="empty">暂无记录</div>'}</div>`;
    bindSubActions(el);
  } catch (e) { el.innerHTML = `<div class="empty">${esc(e.message)}</div>`; }
}

function subStateBadge(sub) {
  if (sub.state === 'active') {
    const soon = sub.expiryAt && sub.expiryAt - Date.now() / 1000 < 7 * 86400;
    return `<span class="badge ${soon ? 'warn' : 'ok'}">${daysLeft(sub.expiryAt)}</span>`;
  }
  if (sub.state === 'expired') return '<span class="badge bad">已到期 · 节点已禁用</span>';
  return '<span class="badge">已停用</span>';
}

function subRow(sub) {
  const total = sub.trafficLimitBytes;
  const used = sub.trafficUp + sub.trafficDown;
  const pct = total > 0 ? Math.min(100, used / total * 100) : 0;
  const counted = sub.hasPanelNodes || sub.hasRelayNodes;
  const trafficTxt = counted
    ? `流量 ${fmtBytes(used)}${total > 0 ? ' / ' + fmtBytes(total) : ''}`
    : '流量不统计（无面板/中转节点）';
  const remoteTxt = (sub.remoteInfos || []).map(u => ` · 上游「${esc(u.name)}」已用 ${fmtBytes(u.used)}${u.total > 0 ? ' / ' + fmtBytes(u.total) : ''}`).join('');
  return `<div class="item">
    <div class="item-head"><span class="item-title">${esc(sub.name)}</span>${subStateBadge(sub)}</div>
    <div class="item-sub">
      ${sub.nodeCount} 个节点 · 到期 ${sub.expiryAt ? fmtTime(sub.expiryAt) : '永久'} · ${trafficTxt}${remoteTxt}
      ${sub.ipLimit ? ` · IP 上限 ${sub.ipLimit}` : ''} · 最近拉取 ${fmtTime(sub.lastFetchAt)}
    </div>
    ${total > 0 && counted ? `<div class="progress"><div class="${pct >= 100 ? 'over' : ''}" style="width:${pct}%"></div></div>` : ''}
    <div class="copy-row"><input readonly value="${esc(sub.subUrl)}"><button class="btn small" data-act="copy" data-id="${sub.id}">复制</button><button class="btn small" data-act="qr" data-id="${sub.id}">二维码</button></div>
    <div class="item-actions">
      <button class="btn small" data-act="renew" data-id="${sub.id}">续期</button>
      <button class="btn small" data-act="preview" data-id="${sub.id}">预览内容</button>
      <button class="btn small" data-act="edit" data-id="${sub.id}">编辑</button>
      <button class="btn small" data-act="sync" data-id="${sub.id}">同步面板</button>
      ${sub.enabled ? `<button class="btn small" data-act="disable" data-id="${sub.id}">停用</button>` : `<button class="btn small" data-act="enable" data-id="${sub.id}">启用</button>`}
      <button class="btn small" data-act="reset-token" data-id="${sub.id}">重置令牌</button>
      <button class="btn small" data-act="reset-traffic" data-id="${sub.id}">重置流量</button>
      <button class="btn small danger" data-act="del" data-id="${sub.id}">删除</button>
    </div>
  </div>`;
}

function bindSubActions(root) {
  $$('[data-act]', root).forEach(btn => {
    btn.onclick = async () => {
      const id = Number(btn.dataset.id);
      const sub = state.subs.find(s => s.id === id);
      const act = btn.dataset.act;
      try {
        if (act === 'copy') { await copyText(sub.subUrl); }
        else if (act === 'qr') {
          openModal('订阅二维码', `<div class="qr-wrap"><img src="/api/subs/${id}/qr.png" alt="QR"><div class="mono" style="margin-top:10px">${esc(sub.subUrl)}</div></div>`, null, null);
        } else if (act === 'edit') { subModal(sub); }
        else if (act === 'renew') {
          openModal('续期订阅', `<label>续期天数（从到期日或今天起算，取较晚者）</label><input id="renewDays" type="number" value="30" min="1">`, '续期', async () => {
            const days = Number($('#renewDays').value);
            await api('POST', `/api/subs/${id}/renew`, { days });
            closeModal(); toast('已续期'); await loadAll(); switchView(state.view);
          });
        } else if (act === 'preview') {
          const d = await api('GET', `/api/subs/${id}/preview`);
          openModal('订阅内容预览', `
            <label>节点链接（${d.links.length} 条）</label><pre class="preview">${esc(d.links.join('\n')) || '（无）'}</pre>
            <label>Clash 格式</label><pre class="preview">${esc(d.clash)}</pre>
            <label>sing-box 格式</label><pre class="preview">${esc(d.singbox)}</pre>`, null, null);
        } else if (act === 'sync') {
          btn.disabled = true; btn.textContent = '同步中…';
          await api('POST', `/api/subs/${id}/sync`);
          toast('同步完成'); await loadAll(); switchView(state.view);
        } else if (act === 'disable') {
          confirmModal(`停用订阅「${sub.name}」？面板节点将立即禁用，链接返回失效。`, async () => {
            await api('POST', `/api/subs/${id}/disable`); toast('已停用'); await loadAll(); switchView(state.view);
          });
        } else if (act === 'enable') {
          await api('POST', `/api/subs/${id}/enable`); toast('已启用'); await loadAll(); switchView(state.view);
        } else if (act === 'reset-token') {
          confirmModal('重置令牌后，旧订阅链接立即失效，需要重新分发新链接。确定？', async () => {
            await api('POST', `/api/subs/${id}/reset-token`); toast('令牌已重置'); await loadAll(); switchView(state.view);
          });
        } else if (act === 'reset-traffic') {
          confirmModal('重置该订阅在面板上的流量计数？', async () => {
            await api('POST', `/api/subs/${id}/reset-traffic`); toast('流量已重置'); await loadAll(); switchView(state.view);
          });
        } else if (act === 'del') {
          confirmModal(`删除订阅「${sub.name}」？面板上对应的客户端账号也会被删除，此操作不可恢复。`, async () => {
            await api('DELETE', `/api/subs/${id}`); toast('已删除'); await loadAll(); switchView(state.view);
          });
        }
      } catch (e) { toast(e.message, true); }
    };
  });
}

function renderSubs() {
  const el = $('#view-subs');
  el.innerHTML = state.subs.length ? state.subs.map(subRow).join('') : '<div class="empty">暂无订阅，点击右上角新建</div>';
  bindSubActions(el);
}

// ---------- subscription modal ----------
function pickList(items, selected, idAttr) {
  return `<div class="pick-list" id="${idAttr}">` + items.map(it =>
    `<span class="pick ${selected.includes(it.id) ? 'on' : ''}" data-id="${it.id}">${esc(it.name)}</span>`).join('') + '</div>';
}
function bindPicks(idAttr) {
  $$('#' + idAttr + ' .pick').forEach(el => el.onclick = () => el.classList.toggle('on'));
}
function pickValues(idAttr) {
  return $$('#' + idAttr + ' .pick.on').map(el => Number(el.dataset.id));
}

// ---------- name template editor ----------
const TEMPLATE_VARS = [
  ['国旗', '{flag}'], ['国家', '{country}'], ['地区', '{region}'], ['城市', '{city}'],
  ['IP', '{ip}'], ['主机', '{host}'], ['原名', '{name}'], ['来源名', '{node}'],
  ['订阅名', '{sub}'], ['序号', '{index}'], ['端口', '{port}'],
];
const TEMPLATE_SAMPLE = { flag: '🇯🇵', country: '日本', region: '东京都', city: '东京', ip: '203.0.113.10', host: 'jp1.example.com', name: 'Tokyo-01', node: '机场A', sub: '我的订阅', index: '01', port: '443' };
const BUILTIN_TEMPLATE = '{flag} {country} · {name}';

// mirrors the backend cleanup: orphan separators from empty vars are dropped
function renderTemplatePreview(tmpl, vars) {
  let out = tmpl;
  for (const [k, v] of Object.entries(vars)) out = out.split('{' + k + '}').join(v);
  const isSep = t => t.replace(/[·\-|—•\/]/g, '') === '';
  const kept = [];
  for (const f of out.split(/\s+/).filter(Boolean)) {
    if (isSep(f)) {
      if (!kept.length) continue;
      if (isSep(kept[kept.length - 1])) continue;
    }
    kept.push(f);
  }
  while (kept.length && isSep(kept[kept.length - 1])) kept.pop();
  return kept.join(' ').replace(/^[ ·\-|—•]+|[ ·\-|—•]+$/g, '');
}

function templateFieldHTML(id, value) {
  const chips = TEMPLATE_VARS.map(([label, v]) =>
    `<button type="button" class="chip-btn" data-tpl-var="${v}" data-tpl-target="${id}">${label} ${v}</button>`).join('');
  return `<input id="${id}" value="${esc(value)}" placeholder="留空使用下一级模板">
    <div class="tpl-chips">${chips}</div>
    <div class="tpl-preview muted" id="${id}_preview"></div>`;
}

function bindTemplateField(id, emptyHint) {
  const input = $('#' + id);
  if (!input) return;
  const update = () => {
    const v = input.value.trim();
    const pv = $('#' + id + '_preview');
    if (!pv) return;
    pv.textContent = v
      ? '预览：' + renderTemplatePreview(v, TEMPLATE_SAMPLE)
      : (emptyHint || ('留空使用默认模板，预览：' + renderTemplatePreview(BUILTIN_TEMPLATE, TEMPLATE_SAMPLE)));
  };
  input.oninput = update;
  $$(`[data-tpl-target="${id}"]`).forEach(btn => btn.onclick = () => {
    const s = input.selectionStart ?? input.value.length;
    const e = input.selectionEnd ?? s;
    input.setRangeText(btn.dataset.tplVar, s, e, 'end');
    input.focus();
    update();
  });
  update();
}

function subModal(sub) {
  const isNew = !sub;
  sub = sub || { name: '', expiryAt: Math.floor(Date.now() / 1000) + 30 * 86400, trafficLimitBytes: 0, ipLimit: 0, enabled: true, remark: '', nameTemplate: '', nodeIds: [], groupIds: [] };
  const expVal = sub.expiryAt ? (() => { const o = shParts(sub.expiryAt); return `${o.year}-${o.month}-${o.day}T${o.hour}:${o.minute}`; })() : '';
  openModal(isNew ? '新建订阅' : '编辑订阅', `
    <label>订阅名称</label><input id="f_name" value="${esc(sub.name)}">
    <div class="field-row">
      <div><label>到期时间（东八区，留空 = 永久）</label><input id="f_expiry" type="datetime-local" value="${expVal}"></div>
      <div><label>流量上限 GB（0 = 不限）</label><input id="f_traffic" type="number" min="0" step="0.1" value="${sub.trafficLimitBytes ? (sub.trafficLimitBytes / 1073741824) : 0}"></div>
    </div>
    <div class="field-row">
      <div><label>IP 上限（24h 内不同 IP 数，0 = 不限）</label><input id="f_iplimit" type="number" min="0" value="${sub.ipLimit}"></div>
      <div><label>备注</label><input id="f_remark" value="${esc(sub.remark)}"></div>
    </div>
    <label>包含节点组</label>${pickList(state.groups, sub.groupIds || [], 'f_groups')}
    <label>包含单个节点</label>${pickList(state.nodes, sub.nodeIds || [], 'f_nodes')}
    <label>名称模板（可选，优先级最高；留空用节点/全局模板）</label>${templateFieldHTML('f_template', sub.nameTemplate || '')}
    <div class="check-row"><input id="f_enabled" type="checkbox" ${sub.enabled ? 'checked' : ''}><span>启用</span></div>
  `, '保存', async () => {
    const expiryStr = $('#f_expiry').value;
    const body = {
      name: $('#f_name').value.trim(),
      expiryAt: expiryStr ? shWallToUnix(expiryStr) : 0,
      trafficLimitGB: Number($('#f_traffic').value) || 0,
      ipLimit: Number($('#f_iplimit').value) || 0,
      enabled: $('#f_enabled').checked,
      remark: $('#f_remark').value,
      nameTemplate: $('#f_template').value.trim(),
      nodeIds: pickValues('f_nodes'),
      groupIds: pickValues('f_groups'),
    };
    if (isNew) await api('POST', '/api/subs', body);
    else await api('PUT', `/api/subs/${sub.id}`, body);
    closeModal(); toast('已保存'); await loadAll(); switchView('subs');
  });
  bindPicks('f_groups'); bindPicks('f_nodes');
  bindTemplateField('f_template', '留空：用节点或全局模板（默认 ' + renderTemplatePreview(BUILTIN_TEMPLATE, TEMPLATE_SAMPLE) + '）');
}

function kindBadge(n) {
  if (n.kind === 'panel') return '<span class="badge info">面板节点</span>';
  if (n.kind === 'remote') return '<span class="badge info">远程订阅</span>';
  return '<span class="badge">静态链接</span>';
}

function remoteStatusHTML(n) {
  let html = `<span class="mono">${esc(n.remoteUrlMask || '')}</span>`;
  html += `<br>${n.remoteNodeCount || 0} 个 VLESS 节点${n.remoteSkipped ? ` · 跳过 ${n.remoteSkipped} 个非 VLESS` : ''} · 更新于 ${n.remoteUpdatedAt ? fmtTime(n.remoteUpdatedAt) : '尚未拉取'}`;
  const u = n.remoteUserinfo;
  if (u) {
    const used = (u.upload || 0) + (u.download || 0);
    html += `<br>上游流量：已用 ${fmtBytes(used)}${u.total > 0 ? ' / ' + fmtBytes(u.total) : ''}${u.expire > 0 ? ' · 到期 ' + fmtTime(u.expire) : ''}`;
  }
  if (n.remoteError) html += `<br><span style="color:var(--bad)">拉取失败：${esc(n.remoteError)}</span>`;
  return html;
}

function nodeExpandedCount(n) {
  if (n.kind === 'remote') return n.remoteNodeCount || 0;
  if (n.kind === 'static') return (String(n.staticLink || '').match(/vless:\/\//g) || []).length;
  return 1;
}

function nodeSummaryHTML(n) {
  if (n.kind === 'panel') return `面板：${esc(panelName(n.panelId))} · 入站 #${n.inboundId}${n.hostOverride ? ' · 地址覆盖 ' + esc(n.hostOverride) : ''}`;
  if (n.kind === 'remote') return remoteStatusHTML(n);
  const count = nodeExpandedCount(n);
  return `${count} 条静态链接 <button class="btn small" data-nlinks="${n.id}">展开链接</button><div class="linkbox hidden" id="links-${n.id}">${esc(n.staticLink)}</div>`;
}

function nodeRowHTML(n) {
  const relayBadge = n.relayEnabled ? `<span class="badge ${n.relayError ? 'bad' : 'ok'}">中转${n.relayClients ? ' · ' + n.relayClients + ' 客户端' : ''}</span>` : '';
  return `
    <div class="item">
      <div class="item-head"><span class="item-title">${esc(n.name)}</span>
        ${kindBadge(n)}${relayBadge}
        <span class="badge ${n.enabled ? 'ok' : 'bad'}">${n.enabled ? '启用' : '停用'}</span></div>
      <div class="item-sub">${nodeSummaryHTML(n)}${n.relayEnabled && n.relayError ? `<br><span style="color:var(--bad)">${esc(n.relayError)}（当前回退直连）</span>` : ''}</div>
      <div class="item-actions">
        <button class="btn small" data-nedit="${n.id}">编辑</button>
        ${n.kind === 'panel' ? `<button class="btn small" data-nrefresh="${n.id}">刷新入站</button>` : ''}
        ${n.kind === 'remote' ? `<button class="btn small" data-nrefresh="${n.id}">立即刷新</button>` : ''}
        <button class="btn small danger" data-ndel="${n.id}">删除</button>
      </div>
    </div>`;
}

function renderNodes() {
  const el = $('#view-nodes');
  if (!state.expandedGroups) state.expandedGroups = new Set();
  let html = '';
  const grouped = new Set();
  for (const g of state.groups) {
    const members = state.nodes.filter(n => (n.groupIds || []).includes(g.id));
    members.forEach(n => grouped.add(n.id));
    const total = members.reduce((s, n) => s + nodeExpandedCount(n), 0);
    const open = state.expandedGroups.has(g.id);
    html += `<div class="card group-card">
      <div class="item-head group-head" data-gtoggle="${g.id}">
        <span class="item-title"><span class="chev">${open ? '▾' : '▸'}</span> ${esc(g.name)}</span>
        <span class="badge">${members.length} 个来源 · ${total} 个节点</span>
        <button class="btn small" data-gedit="${g.id}">编辑</button><button class="btn small danger" data-gdel="${g.id}">删除</button>
      </div>
      <div class="group-body ${open ? '' : 'hidden'}">${members.length ? members.map(nodeRowHTML).join('') : '<div class="empty">该分组暂无节点</div>'}</div>
    </div>`;
  }
  const ungrouped = state.nodes.filter(n => !grouped.has(n.id));
  if (ungrouped.length || !state.groups.length) {
    html += `<div class="card group-card">
      <div class="item-head group-head"><span class="item-title">未分组</span><span class="badge">${ungrouped.length} 个来源</span></div>
      <div class="group-body">${ungrouped.length ? ungrouped.map(nodeRowHTML).join('') : '<div class="empty">暂无节点，点击右上角添加</div>'}</div>
    </div>`;
  }
  el.innerHTML = html;
  $$('[data-gtoggle]', el).forEach(h => h.onclick = (e) => {
    if (e.target.closest('button')) return;
    const id = Number(h.dataset.gtoggle);
    if (state.expandedGroups.has(id)) state.expandedGroups.delete(id); else state.expandedGroups.add(id);
    renderNodes();
  });
  $$('[data-nlinks]', el).forEach(b => b.onclick = () => {
    const box = $('#links-' + b.dataset.nlinks);
    const hidden = box.classList.toggle('hidden');
    b.textContent = hidden ? '展开链接' : '收起链接';
  });
  $$('[data-nedit]', el).forEach(b => b.onclick = () => nodeModal(state.nodes.find(n => n.id === Number(b.dataset.nedit))));
  $$('[data-ndel]', el).forEach(b => b.onclick = () => {
    const n = state.nodes.find(x => x.id === Number(b.dataset.ndel));
    confirmModal(`删除节点「${n.name}」？面板上由本系统创建的对应客户端也会被删除。`, async () => {
      await api('DELETE', `/api/nodes/${n.id}`); toast('已删除'); await loadAll(); renderNodes();
    });
  });
  $$('[data-nrefresh]', el).forEach(b => b.onclick = async () => {
    const n = state.nodes.find(x => x.id === Number(b.dataset.nrefresh));
    b.disabled = true; b.textContent = '刷新中…';
    try {
      const d = await api('POST', `/api/nodes/${b.dataset.nrefresh}/refresh`);
      toast(n && n.kind === 'remote' ? `已刷新，共 ${d.node ? d.node.remoteNodeCount : 0} 个节点` : '入站信息已刷新');
    } catch (e) { toast(e.message, true); }
    await loadAll(); renderNodes();
  });
  $$('[data-gedit]', el).forEach(b => b.onclick = () => groupModal(state.groups.find(g => g.id === Number(b.dataset.gedit))));
  $$('[data-gdel]', el).forEach(b => b.onclick = () => {
    const g = state.groups.find(x => x.id === Number(b.dataset.gdel));
    confirmModal(`删除分组「${g.name}」？节点本身不会被删除。`, async () => {
      await api('DELETE', `/api/groups/${g.id}`); toast('已删除'); await loadAll(); renderNodes();
    });
  });
}

function groupModal(g) {
  openModal(g ? '编辑分组' : '新建分组', `<label>分组名</label><input id="g_name" value="${esc(g ? g.name : '')}">`, '保存', async () => {
    const name = $('#g_name').value.trim();
    if (g) await api('PUT', `/api/groups/${g.id}`, { name });
    else await api('POST', '/api/groups', { name });
    closeModal(); toast('已保存'); await loadAll(); renderNodes();
  });
}

function nodeModal(node) {
  const isNew = !node;
  node = node || { kind: 'panel', name: '', enabled: true, panelId: state.panels[0]?.id || 0, inboundId: 0, hostOverride: '', nameTemplate: '', staticLink: '', remoteUrlMask: '', groupIds: [] };
  openModal(isNew ? '添加节点' : '编辑节点', `
    <label id="n_name_label">节点名称</label><input id="n_name" value="${esc(node.name)}">
    <label>节点类型</label>
    <select id="n_kind">
      <option value="panel" ${node.kind === 'panel' ? 'selected' : ''}>面板节点（3x-ui 入站，支持到期真失效）</option>
      <option value="static" ${node.kind === 'static' ? 'selected' : ''}>静态链接（粘贴 vless://，仅链接层失效）</option>
      <option value="remote" ${node.kind === 'remote' ? 'selected' : ''}>远程订阅（粘贴机场订阅链接，定时拉取其中 VLESS 节点）</option>
    </select>
    <div id="n_panel_fields">
      <label>面板</label><select id="n_panel">${state.panels.map(p => `<option value="${p.id}" ${p.id === node.panelId ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select>
      <label>入站（仅 vless）</label><select id="n_inbound"><option value="">加载中…</option></select>
      <label>地址覆盖（可选，留空用面板域名/外部代理地址）</label><input id="n_host" value="${esc(node.hostOverride)}" placeholder="例如 cdn.example.com">
    </div>
    <div id="n_static_fields" class="hidden">
      <label>vless:// 链接（可粘贴多条，一行一条）</label><textarea id="n_link" rows="4">${esc(node.staticLink)}</textarea>
      <div id="n_parse_result" class="muted" style="margin-top:6px"></div>
    </div>
    <div id="n_remote_fields" class="hidden">
      <label>机场订阅链接</label><input id="n_remote_url" placeholder="https://…">
      <div class="muted" style="margin-top:6px">粘贴机场订阅链接，管理器会定时拉取其中 VLESS 节点（每 6 小时自动更新，保存后立即拉取一次）。${node.kind === 'remote' && node.remoteUrlMask ? `当前链接：${esc(node.remoteUrlMask)}（留空表示不修改）` : ''}</div>
    </div>
    <div id="n_relay_row">
      <div class="check-row"><input id="n_relay" type="checkbox" ${node.relayEnabled ? 'checked' : ''}><span>经本机中转（到期真失效 + 流量统计；代价：多一跳延迟、仅 TCP）</span></div>
      <div class="muted" style="margin-top:4px">开启后订阅下发的是本机中转地址（443/WSS），到期或超限时中转账号被移除，节点立即失效；流量按订阅统计。需先在设置页完成中转配置（nginx 反代片段）。</div>
    </div>
    <label>名称模板（可选；优先级：订阅模板 &gt; 节点模板 &gt; 全局模板）</label>${templateFieldHTML('n_template', node.nameTemplate)}
    <label>所属分组</label>${pickList(state.groups, node.groupIds || [], 'n_groups')}
    <div class="check-row"><input id="n_enabled" type="checkbox" ${node.enabled ? 'checked' : ''}><span>启用</span></div>
  `, '保存', async () => {
    const kind = $('#n_kind').value;
    const body = {
      kind, name: $('#n_name').value.trim(), enabled: $('#n_enabled').checked,
      panelId: Number($('#n_panel')?.value || 0), inboundId: Number($('#n_inbound')?.value || 0),
      hostOverride: $('#n_host')?.value.trim() || '', nameTemplate: $('#n_template').value,
      staticLink: $('#n_link')?.value.trim() || '', remoteUrl: $('#n_remote_url')?.value.trim() || '',
      relayEnabled: $('#n_relay')?.checked || false,
      groupIds: pickValues('n_groups'),
    };
    if (isNew) await api('POST', '/api/nodes', body);
    else await api('PUT', `/api/nodes/${node.id}`, body);
    closeModal(); toast(kind === 'remote' ? '已保存，正在拉取机场节点…' : '已保存'); await loadAll(); renderNodes();
  });
  bindPicks('n_groups');
  bindTemplateField('n_template', '留空：用订阅或全局模板（默认 ' + renderTemplatePreview(BUILTIN_TEMPLATE, TEMPLATE_SAMPLE) + '）');
  const toggleKind = () => {
    const kind = $('#n_kind').value;
    $('#n_panel_fields').classList.toggle('hidden', kind !== 'panel');
    $('#n_static_fields').classList.toggle('hidden', kind !== 'static');
    $('#n_remote_fields').classList.toggle('hidden', kind !== 'remote');
    $('#n_relay_row').classList.toggle('hidden', kind === 'panel');
    $('#n_name_label').textContent = kind === 'remote' ? '机场名（模板变量 {node}）' : '节点名称';
  };
  $('#n_kind').onchange = toggleKind;
  toggleKind();
  const loadInbounds = async () => {
    const sel = $('#n_inbound');
    const pid = Number($('#n_panel').value);
    if (!pid) { sel.innerHTML = '<option value="">请先添加面板</option>'; return; }
    sel.innerHTML = '<option value="">加载中…</option>';
    try {
      const d = await api('GET', `/api/panels/${pid}/inbounds`);
      const vless = d.inbounds.filter(i => i.protocol === 'vless');
      sel.innerHTML = vless.length ? vless.map(i =>
        `<option value="${i.id}" ${i.id === node.inboundId ? 'selected' : ''}>#${i.id} ${esc(i.remark)} · ${i.port} · ${esc(i.network)}/${esc(i.security)} · ${i.clientCount} 客户端</option>`).join('')
        : '<option value="">该面板没有 vless 入站</option>';
    } catch (e) { sel.innerHTML = `<option value="">加载失败：${esc(e.message)}</option>`; }
  };
  if (state.panels.length) { $('#n_panel').onchange = loadInbounds; loadInbounds(); }
  const linkEl = $('#n_link');
  if (linkEl) linkEl.oninput = async () => {
    const v = linkEl.value.trim();
    if (!v) { $('#n_parse_result').textContent = ''; return; }
    try {
      const d = await api('POST', '/api/nodes/parse', { link: v });
      const s = d.spec;
      $('#n_parse_result').textContent = `解析成功：${s.Host}:${s.Port} · ${s.Network}/${s.Security}${s.Flow ? ' · ' + s.Flow : ''}`;
      if (!$('#n_name').value.trim() && s.Name) $('#n_name').value = s.Name;
    } catch (e) { $('#n_parse_result').textContent = '解析失败：' + e.message; }
  };
}

// ---------- panels ----------
function renderPanels() {
  const el = $('#view-panels');
  el.innerHTML = state.panels.length ? state.panels.map(p => `
    <div class="item">
      <div class="item-head"><span class="item-title">${esc(p.name)}</span>
        <span class="badge ${p.lastError ? 'bad' : 'ok'}">${p.lastError ? '连接异常' : '正常'}</span>
        <span class="badge">${p.authMode === 'token' ? 'API 令牌' : '账号密码'}</span></div>
      <div class="item-sub">${esc(p.baseUrl)}<br>
        最近成功：${fmtTime(p.lastOkAt)}${p.lastError ? `<br><span style="color:var(--bad)">${esc(p.lastError)}</span>` : ''}</div>
      <div class="item-actions">
        <button class="btn small" data-ptest="${p.id}">测试连接</button>
        <button class="btn small" data-pedit="${p.id}">编辑</button>
        <button class="btn small danger" data-pdel="${p.id}">删除</button>
      </div>
    </div>`).join('') : '<div class="empty">暂无面板，点击右上角添加</div>';
  $$('[data-ptest]', el).forEach(b => b.onclick = async () => {
    b.disabled = true; b.textContent = '测试中…';
    try {
      const d = await api('POST', `/api/panels/${b.dataset.ptest}/test`);
      toast(`连接正常，共 ${d.inboundCount} 个入站`);
    } catch (e) { toast(e.message, true); }
    await loadAll(); renderPanels();
  });
  $$('[data-pedit]', el).forEach(b => b.onclick = () => panelModal(state.panels.find(p => p.id === Number(b.dataset.pedit))));
  $$('[data-pdel]', el).forEach(b => b.onclick = () => {
    const p = state.panels.find(x => x.id === Number(b.dataset.pdel));
    confirmModal(`删除面板「${p.name}」？`, async () => {
      await api('DELETE', `/api/panels/${p.id}`); toast('已删除'); await loadAll(); renderPanels();
    });
  });
}

function panelModal(p) {
  const isNew = !p;
  p = p || { name: '', baseUrl: '', authMode: 'token', username: '', insecure: false };
  openModal(isNew ? '添加面板' : '编辑面板', `
    <label>面板名称</label><input id="p_name" value="${esc(p.name)}">
    <label>面板地址（含 Web 基础路径，如 https://example.com:522/knight/）</label><input id="p_url" value="${esc(p.baseUrl)}">
    <label>认证方式</label>
    <select id="p_auth">
      <option value="token" ${p.authMode === 'token' ? 'selected' : ''}>API 令牌（面板设置里创建，推荐）</option>
      <option value="password" ${p.authMode === 'password' ? 'selected' : ''}>用户名 + 密码</option>
    </select>
    <div id="p_token_field"><label>API 令牌${p.hasToken ? '（留空保持不变）' : ''}</label><input id="p_token" type="password" autocomplete="off"></div>
    <div id="p_pass_fields" class="hidden">
      <label>用户名</label><input id="p_user" value="${esc(p.username)}">
      <label>密码${p.hasPassword ? '（留空保持不变）' : ''}</label><input id="p_pass" type="password" autocomplete="new-password">
    </div>
    <div class="check-row"><input id="p_insecure" type="checkbox" ${p.insecure ? 'checked' : ''}><span>跳过 TLS 证书验证（自签证书时勾选）</span></div>
  `, '保存', async () => {
    const body = {
      name: $('#p_name').value.trim(), baseUrl: $('#p_url').value.trim(),
      authMode: $('#p_auth').value, token: $('#p_token').value,
      username: $('#p_user').value.trim(), password: $('#p_pass').value,
      insecure: $('#p_insecure').checked,
    };
    if (isNew) await api('POST', '/api/panels', body);
    else await api('PUT', `/api/panels/${p.id}`, body);
    closeModal(); toast('已保存'); await loadAll(); renderPanels();
  });
  const toggle = () => {
    const m = $('#p_auth').value;
    $('#p_token_field').classList.toggle('hidden', m !== 'token');
    $('#p_pass_fields').classList.toggle('hidden', m !== 'password');
  };
  $('#p_auth').onchange = toggle; toggle();
}

// ---------- logs ----------
function logRow(l) {
  const sub = state.subs.find(s => s.id === l.subId);
  const resultBadge = l.result === 'ok' ? '<span class="badge ok">成功</span>'
    : l.result === 'expired' ? '<span class="badge bad">已到期</span>'
    : l.result === 'disabled' ? '<span class="badge">已停用</span>'
    : l.result === 'ip_limit' ? '<span class="badge warn">IP 超限</span>'
    : `<span class="badge">${esc(l.result)}</span>`;
  return `<div class="log-row"><span class="t">${fmtTime(l.ts)}</span><span>${esc(sub ? sub.name : '未知订阅')}</span>${resultBadge}<span>${esc(l.ip)}</span><span class="badge">${esc(l.format)}</span><span class="ua">${esc(l.ua)}</span></div>`;
}

async function renderLogs() {
  const el = $('#view-logs');
  el.innerHTML = `<div class="card"><div class="field-row"><div><label>按订阅筛选</label><select id="logSub"><option value="0">全部订阅</option>${state.subs.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div></div><div id="logList" style="margin-top:10px">加载中…</div></div>`;
  const load = async () => {
    const d = await api('GET', `/api/logs?subId=${$('#logSub').value}&limit=200`);
    $('#logList').innerHTML = d.logs.length ? d.logs.map(logRow).join('') : '<div class="empty">暂无记录</div>';
  };
  $('#logSub').onchange = load;
  await load();
}

// ---------- settings ----------
async function renderSettings() {
  const el = $('#view-settings');
  const d = await api('GET', '/api/settings');
  el.innerHTML = `
    <div class="card"><h3>站点设置</h3>
      <label>站点标题</label><input id="s_title" value="${esc(d.siteTitle)}">
      <label>公开访问地址（生成订阅链接用，留空自动识别；当前生效：${esc(d.effectiveBaseUrl)}）</label><input id="s_base" value="${esc(d.publicBaseUrl)}" placeholder="https://sub.example.com">
      <label>默认名称模板（订阅与节点都未设置时使用）</label>${templateFieldHTML('s_template', d.globalNameTemplate || '')}
      <div class="check-row"><input id="s_info_filter" type="checkbox" ${d.infoFilterEnabled ? 'checked' : ''}><span>过滤机场信息条目（远程订阅里的剩余流量、套餐到期等非节点条目不下发）</span></div>
      <label>信息条目关键词（逗号或换行分隔，留空使用内置默认；名称含任一关键词即过滤）</label><textarea id="s_info_keywords" rows="3" placeholder="${esc(d.defaultInfoKeywords || '')}">${esc(d.infoKeywords || '')}</textarea>
      <div style="margin-top:14px"><button class="btn primary" id="s_save">保存设置</button></div>
    </div>
    <div class="card"><h3>中转托管（本机 Xray 中转）</h3>
      <div class="item-sub" style="margin-bottom:8px">
        状态：${d.relay && d.relay.running ? '<span class="badge ok">xray 运行中</span>' : '<span class="badge bad">xray 未运行</span>'}
        ${d.relay && d.relay.available ? '' : ' <span class="badge warn">中转不可用</span>'}<br>
        二进制：<span class="mono">${esc(d.relay ? d.relay.binaryPath || '未找到' : '')}</span> · 监听 127.0.0.1:${d.relay ? d.relay.port : ''}（API ${d.relay ? d.relay.apiPort : ''}）· 启用中客户端 ${d.relay ? d.relay.clientCount : 0} 个
        ${d.relay && d.relay.lastError ? `<br><span style="color:var(--bad)">${esc(d.relay.lastError)}</span>` : ''}
      </div>
      <label>中转域名（客户端连接地址，留空自动用公开访问地址的域名）</label><input id="s_relay_host" value="${esc(d.relay ? d.relay.host : '')}" placeholder="sub.example.com">
      <label>中转路径（WebSocket path）</label><input id="s_relay_path" value="${esc(d.relay ? d.relay.path : '/relay-ws')}">
      <label>nginx 反代片段（加到本站点的 nginx 配置中，保存后重载 nginx 生效）</label>
      <pre class="preview" id="s_relay_snippet">${esc(d.relay ? d.relay.nginxSnippet : '')}</pre>
      <div style="margin-top:10px"><button class="btn small" id="s_relay_copy">复制片段</button></div>
      <div class="muted" style="margin-top:8px">静态/远程节点开启「经本机中转」后，订阅下发中转地址：到期或流量超限时中转账号被移除、节点真失效，流量按订阅统计。代价：多一跳延迟，且仅 TCP。</div>
    </div>
    <div class="card"><h3>修改管理员密码</h3>
      <label>原密码</label><input id="s_old" type="password" autocomplete="current-password">
      <label>新密码（至少 8 位）</label><input id="s_new" type="password" autocomplete="new-password">
      <div style="margin-top:14px"><button class="btn primary" id="s_pw">修改密码</button></div>
    </div>`;
  bindTemplateField('s_template', '留空使用内置默认模板，预览：' + renderTemplatePreview(BUILTIN_TEMPLATE, TEMPLATE_SAMPLE));
  $('#s_save').onclick = async () => {
    await api('PUT', '/api/settings', { siteTitle: $('#s_title').value, publicBaseUrl: $('#s_base').value, globalNameTemplate: $('#s_template').value.trim(), infoFilterEnabled: $('#s_info_filter').checked, infoKeywords: $('#s_info_keywords').value.trim(), relayHost: $('#s_relay_host').value.trim(), relayPath: $('#s_relay_path').value.trim() });
    toast('设置已保存');
    const st = await api('GET', '/api/state');
    $('#brandTitle').textContent = st.siteTitle;
    document.title = st.siteTitle;
  };
  const relayCopy = $('#s_relay_copy');
  if (relayCopy) relayCopy.onclick = () => copyText($('#s_relay_snippet').textContent);
  $('#s_pw').onclick = async () => {
    try {
      await api('POST', '/api/password', { oldPassword: $('#s_old').value, newPassword: $('#s_new').value });
      toast('密码已修改');
      $('#s_old').value = ''; $('#s_new').value = '';
    } catch (e) { toast(e.message, true); }
  };
}

// ---------- init ----------
(async function init() {
  try {
    const st = await api('GET', '/api/state');
    $('#brandTitle').textContent = st.siteTitle;
    document.title = st.siteTitle;
    if (st.setup) showAuth(true);
    else if (st.authed) await enterApp();
    else showAuth(false);
  } catch (e) {
    showAuth(false);
  }
})();
