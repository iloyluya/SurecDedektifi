// Sunucu iletişimi ve küçük DOM/SVG yardımcıları.

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export const fmt = (n, d = 1) => Number(n).toLocaleString('tr-TR', { minimumFractionDigits: d, maximumFractionDigits: d });

export async function api(method, path, body) {
  const res = await fetch(`/api${path}`, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || `İstek başarısız (${res.status})`);
  return data;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
export function svg(tag, attrs = {}, parent) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'text') node.textContent = v;
    else node.setAttribute(k, v);
  }
  if (parent) parent.appendChild(node);
  return node;
}

let noticeTimer;
export function notice(message, kind = 'err') {
  const n = document.getElementById('notice');
  n.textContent = message;
  n.className = `notice ${kind === 'ok' ? 'ok' : ''}`;
  n.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { n.hidden = true; }, 3800);
}

export function showTip(evt, html) {
  const t = document.getElementById('tip');
  t.innerHTML = html;
  t.hidden = false;
  const r = t.getBoundingClientRect();
  let x = evt.clientX + 14;
  let y = evt.clientY + 14;
  if (x + r.width > window.innerWidth - 8) x = evt.clientX - r.width - 14;
  if (y + r.height > window.innerHeight - 8) y = evt.clientY - r.height - 14;
  t.style.left = `${x}px`;
  t.style.top = `${y}px`;
}

export const hideTip = () => { document.getElementById('tip').hidden = true; };

export const METRIC_LABEL = {
  cpu: 'CPU', rss: 'Bellek', children: 'Çocuk', zombies: 'Zombi', descendants: 'Soy',
  memfree: 'Boş bellek', load: 'Yük', proccount: 'Süreç sayısı',
};

export const METRIC_UNIT = { cpu: '%', rss: 'MB', memfree: 'MB' };

export function valueText(v, metric) {
  if (v === null || v === undefined) return '–';
  const u = METRIC_UNIT[metric];
  if (u === '%') return `%${fmt(v, 1)}`;
  if (u) return `${fmt(v, 0)} ${u}`;
  return fmt(v, metric === 'load' ? 2 : 0);
}

/** Süreç t anında hangi durumda? (sunucudaki ProcessRecord.StateAt ile aynı kural) */
export function stateAt(node, t) {
  if (t < node.start) return 'pending';
  if (node.exitAt === null || node.exitAt === undefined || t < node.exitAt) return 'alive';
  if (node.reapedAt === null || node.reapedAt === undefined || t < node.reapedAt) return 'zombie';
  return 'gone';
}

export const store = {
  get(key) { try { return localStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch { /* yoksay */ } },
};
