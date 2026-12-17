'use strict';

const find = (id) => document.getElementById(id);
const labels = { monitoring: '仅监测', open: '公网已放行', blocked: '公网已限制', override: '临时放行', firewall_error: '防火墙异常' };
const time = (seconds) => seconds ? new Date(seconds * 1000).toLocaleString('zh-CN', { hour12: false }) : '—';
const tablist = document.querySelector('[role="tablist"]');
const tabs = [...tablist.querySelectorAll('[role="tab"]')];
const histories = {};
const editedFields = new Set();
const overrideButton = find('open');
const autofillButton = find('fill-current-ip');
const autofillMessage = find('fill-ip-message');
let autofillIp = null;
let activeTab = tabs[0];
let latestCheck;
let formLoaded = false;
let overrideAvailable = false;
let busy = false;
let refreshing = false;
let mutationCount = 0;

async function api(path, payload) {
  const options = payload === undefined ? { cache: 'no-store' } : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
  };
  const response = await fetch(path, options);
  if (response.ok) return response.json();
  const body = await response.json().catch(() => ({}));
  throw new Error(body.error || `请求失败（HTTP ${response.status}）`);
}

function setAutofillIp(ip) {
  autofillButton.disabled = !ip;
  if (ip === autofillIp) return;
  autofillIp = ip;
  showMessage(autofillMessage, ip ? '' : '当前公网 IP 暂不可用。');
}

function renderStatus(status, updateHistory = false) {
  const { mode, state, firewall_error, server_time } = status;
  find('mode').textContent = labels[mode];
  find('mode').dataset.mode = mode;
  find('current-ip').textContent = state.last_ip || '—';
  setAutofillIp(state.probe_error ? null : state.last_ip || null);
  find('expected-ip').textContent = state.expected_ip || '未设置';
  find('checked-at').textContent = time(state.checked_at);
  overrideAvailable = Boolean(state.expected_ip);
  overrideButton.disabled = !overrideAvailable;
  if (!formLoaded) {
    const values = { expected: state.expected_ip || '', interval: state.interval_seconds, duration: status.default_override_minutes };
    for (const [id, value] of Object.entries(values)) {
      if (!editedFields.has(id)) find(id).value = value;
    }
    formLoaded = true;
  }
  const notes = [];
  if (mode === 'override') {
    const remaining = Math.max(0, state.override_until - server_time);
    notes.push(`放行剩余 ${Math.floor(remaining / 60)} 分 ${remaining % 60} 秒。`);
  }
  if (mode === 'blocked') notes.push('更换公网出口后，可临时放行并重新检测。');
  if (state.probe_error) notes.push(`最近一次检测失败。${state.probe_error}。`);
  if (firewall_error) notes.push(firewall_error);
  showMessage(find('connection-message'), notes.join(' '));
  const level = activeTab.dataset.level;
  const history = histories[level];
  if ((updateHistory || latestCheck !== state.checked_at) && history?.followLatest && !history.loading) {
    loadHistory(level);
  }
  latestCheck = state.checked_at;
}

function showMessage(element, message, failed = false) {
  element.hidden = !message;
  element.textContent = message;
  element.dataset.error = failed;
}

async function loadHistory(level, page = 1, anchor = null) {
  const history = histories[level];
  const request = ++history.request;
  const query = new URLSearchParams({ level, page });
  if (anchor != null) query.set('anchor', anchor);
  history.loading = true;
  history.previous.disabled = true;
  history.next.disabled = true;
  showMessage(history.message, '读取中…');
  try {
    const result = await api(`/api/events?${query}`);
    if (request !== history.request) return;
    history.rows.replaceChildren();
    for (const event of result.events) {
      if (event.level !== level) continue;
      const row = history.rows.insertRow();
      for (const value of [time(event.time), level === 'alert' ? '告警' : '信息', event.message]) {
        row.insertCell().textContent = value;
      }
    }
    history.page = result.page;
    history.totalPages = result.total_pages;
    history.anchor = result.anchor;
    history.followLatest = anchor === null;
    history.pagination.textContent = `第 ${result.page} / ${result.total_pages} 页，共 ${result.total} 条`;
    showMessage(history.message, history.rows.rows.length ? '' : '没有记录');
  } catch (error) {
    if (request === history.request) showMessage(history.message, error.message, true);
  } finally {
    if (request === history.request) {
      history.loading = false;
      history.previous.disabled = history.page <= 1;
      history.next.disabled = history.page >= history.totalPages;
    }
  }
}

function selectTab(tab) {
  for (const candidate of tabs) {
    const selected = candidate === tab;
    candidate.setAttribute('aria-selected', String(selected));
    candidate.tabIndex = selected ? 0 : -1;
    find(candidate.getAttribute('aria-controls')).hidden = !selected;
  }
  activeTab = tab;
  const level = tab.dataset.level;
  const history = histories[level];
  if (history && (!history.page || history.followLatest) && !history.loading) loadHistory(level);
}

async function refresh() {
  if (busy || refreshing) return;
  refreshing = true;
  const startedAfter = mutationCount;
  try {
    const status = await api('/api/status');
    if (startedAfter === mutationCount) renderStatus(status);
  } catch (error) {
    if (startedAfter === mutationCount) {
      setAutofillIp(null);
      showMessage(find('feedback'), error.message, true);
    }
  } finally {
    refreshing = false;
  }
}

async function submit(button, path, payload, message) {
  if (busy) return;
  busy = true;
  mutationCount++;
  setAutofillIp(null);
  button.disabled = true;
  const feedback = find('feedback');
  showMessage(feedback, '正在处理…');
  try {
    const status = await api(path, payload);
    renderStatus(status, true);
    showMessage(feedback, status.firewall_error ? '设置已保存。防火墙更新失败，服务将重试。' : message, Boolean(status.firewall_error));
  } catch (error) {
    showMessage(feedback, error.message, true);
  } finally {
    busy = false;
    button.disabled = button === overrideButton && !overrideAvailable;
  }
}

for (const tab of tabs) {
  tab.addEventListener('click', () => selectTab(tab));
  const level = tab.dataset.level;
  if (!level) continue;
  const history = {
    rows: find(`${level}-events`),
    message: find(`${level}-message`),
    pagination: find(`${level}-pagination`),
    previous: find(`${level}-previous`),
    next: find(`${level}-next`),
    page: 0,
    totalPages: 0,
    anchor: null,
    followLatest: true,
    request: 0,
    loading: false,
  };
  histories[level] = history;
  history.previous.addEventListener('click', () => loadHistory(level, history.page - 1, history.anchor));
  history.next.addEventListener('click', () => loadHistory(level, history.page + 1, history.anchor));
  find(`${level}-refresh`).addEventListener('click', () => loadHistory(level));
}

tablist.addEventListener('keydown', (event) => {
  const index = tabs.indexOf(event.target);
  if (index === -1 || event.altKey || event.ctrlKey || event.metaKey) return;
  let nextIndex;
  switch (event.key) {
    case 'ArrowLeft': nextIndex = (index + tabs.length - 1) % tabs.length; break;
    case 'ArrowRight': nextIndex = (index + 1) % tabs.length; break;
    case 'Home': nextIndex = 0; break;
    case 'End': nextIndex = tabs.length - 1; break;
    default: return;
  }
  event.preventDefault();
  selectTab(tabs[nextIndex]);
  tabs[nextIndex].focus();
});

for (const id of ['expected', 'interval', 'duration']) {
  find(id).addEventListener('input', () => editedFields.add(id));
}
autofillButton.addEventListener('click', () => {
  if (!autofillIp) return;
  find('expected').value = autofillIp;
  editedFields.add('expected');
  showMessage(autofillMessage, '已填入当前公网 IP。保存设置后生效。');
});
find('expected').addEventListener('input', () => {
  if (autofillIp) showMessage(autofillMessage, '');
});
find('settings').addEventListener('submit', (event) => {
  event.preventDefault();
  submit(find('save-settings'), '/api/settings', {
    expected_ip: find('expected').value.trim() || null,
    interval_seconds: Number(find('interval').value),
  }, '设置已保存。');
});
find('override').addEventListener('submit', (event) => {
  event.preventDefault();
  submit(overrideButton, '/api/override', { minutes: Number(find('duration').value) }, '已请求临时放行。');
});
find('check-now').addEventListener('click', (event) => submit(event.currentTarget, '/api/check', {}, '检测完成。'));
refresh();
setInterval(refresh, 5000);
