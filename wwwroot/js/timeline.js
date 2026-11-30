// Zaman çizelgesi: sistem göstergesi, kaynağına göre sıralanmış günlük/denetim kayıtları ve
// seçili sürecin CPU izi. İmleç panonun zamanını belirler; olay bildirimi anı kırmızı kesikli çizgidir.

import { svg, esc, showTip, hideTip, valueText, METRIC_LABEL } from './util.js';

// Sunucunun SystemView alan adları (camelCase) ile arayüzdeki metrik anahtarları.
const SYS_FIELD = { memfree: 'memFree', load: 'load', proccount: 'procCount' };

const ROWS = [
  { key: 'kernel', label: 'çekirdek · denetim', match: (s) => ['kernel', 'audit', 'netfilter'].includes(s) },
  { key: 'sched', label: 'zamanlayıcı · servis', match: (s) => ['cron', 'systemd', 'git', 'jenkins'].includes(s) },
  { key: 'app', label: 'uygulama günlüğü', match: () => true },
  { key: 'human', label: 'izleme · ekip notu', match: (s) => ['izleme', 'video-ekibi', 'dedektif'].includes(s) },
];

function rowOf(source) {
  if (ROWS[0].match(source)) return 0;
  if (ROWS[3].match(source)) return 3;
  if (ROWS[1].match(source)) return 1;
  return 2;
}

export class Timeline {
  constructor(svgEl, popEl, handlers) {
    this.svg = svgEl;
    this.pop = popEl;
    this.handlers = handlers;
    this.sysMetric = 'memfree';
    this.bindScrub();
  }

  render(inv, ctx) {
    this.inv = inv;
    this.ctx = ctx;
    const W = Math.max(400, this.svg.clientWidth);
    const H = Math.max(150, this.svg.clientHeight);
    const L = 132;
    const R = 16;
    const n = inv.case.samples;
    const x = (i) => L + (i / Math.max(1, n - 1)) * (W - L - R);
    this.geom = { L, R, W, n, x };

    const root = this.svg;
    root.setAttribute('viewBox', `0 0 ${W} ${H}`);
    root.replaceChildren();

    const axisH = 18;
    const sysH = Math.max(36, (H - axisH - 16) * 0.32);
    const evRowH = 15;
    const evTop = axisH + sysH + 8;
    const procTop = evTop + evRowH * 4 + 8;
    const procH = Math.max(18, H - procTop - 6);

    // Zaman ekseni
    const clocks = inv.case.clocks;
    const step = Math.max(1, Math.round(n / 12));
    for (let i = 0; i < n; i += step) {
      svg('line', { class: 'tl-tick', x1: x(i), x2: x(i), y1: axisH - 4, y2: H }, root);
      svg('text', { class: 'tl-axis', x: x(i), y: 12, 'text-anchor': 'middle', text: clocks[i] }, root);
    }

    // Sistem göstergesi
    const sys = inv.system[SYS_FIELD[this.sysMetric]];
    const vals = sys.filter((v) => v !== null);
    const lo = Math.min(0, ...vals);
    const hi = Math.max(...vals, 1) * 1.05;
    const y = (v) => axisH + sysH - ((v - lo) / (hi - lo)) * (sysH - 4);
    svg('rect', { class: 'tl-lane-bg', x: L, y: axisH, width: W - L - R, height: sysH }, root);
    svg('text', { class: 'tl-lane-label', x: 8, y: axisH + 14, text: 'sistem' }, root);
    svg('text', { class: 'tl-src', x: 8, y: axisH + 28, text: METRIC_LABEL[this.sysMetric].toLocaleLowerCase('tr-TR') }, root);
    let d = '';
    sys.forEach((v, i) => { if (v !== null) d += `${d ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`; });
    if (d) {
      svg('path', { class: 'tl-area', d: `${d}L${x(n - 1)},${axisH + sysH}L${x(0)},${axisH + sysH}Z` }, root);
      svg('path', { class: 'tl-line', d }, root);
    }

    // Kayıtlar
    ROWS.forEach((r, k) => {
      svg('text', { class: 'tl-src', x: 8, y: evTop + k * evRowH + 11, text: r.label }, root);
      svg('line', { class: 'tl-tick', x1: L, x2: W - R, y1: evTop + k * evRowH + evRowH / 2, y2: evTop + k * evRowH + evRowH / 2, 'stroke-dasharray': '1 4' }, root);
    });
    const used = new Map();
    for (const e of inv.events) {
      const row = rowOf(e.source);
      const slot = `${row}:${e.minute}`;
      const offset = used.get(slot) ?? 0;
      used.set(slot, offset + 1);
      const ex = x(e.minute) + offset * 6;
      const tagged = ctx.taggedEvents.has(e.id);
      const related = ctx.selected !== null && e.pid === ctx.selected;
      const g = svg('g', { class: `tl-ev${tagged ? ' tagged' : ''}${related ? ' related' : ''}`, tabindex: 0, role: 'button', 'aria-label': `${e.clock} ${e.source}: ${e.message}` }, root);
      svg('rect', { x: ex - 3.5, y: evTop + row * evRowH + 1.5, width: 7, height: evRowH - 3 }, g);
      g.addEventListener('pointerdown', (ev) => ev.stopPropagation());
      g.addEventListener('click', (ev) => { ev.stopPropagation(); this.openEvent(e, ex); });
      g.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') this.openEvent(e, ex); });
      g.addEventListener('mousemove', (ev) => showTip(ev, `<code>${e.clock}</code> · ${esc(e.source)}<br>${esc(e.message.length > 140 ? `${e.message.slice(0, 139)}…` : e.message)}`));
      g.addEventListener('mouseleave', hideTip);
    }

    // Seçili süreç
    svg('text', { class: 'tl-lane-label', x: 8, y: procTop + 12, text: 'seçili süreç' }, root);
    const sel = ctx.selectedNode;
    if (sel && !sel.aggregate) {
      svg('text', { class: 'tl-src', x: 8, y: procTop + 25, text: `${sel.name} [${sel.pid}]`.slice(0, 20) }, root);
      const end = sel.exitAt ?? n - 1;
      svg('rect', { class: 'tl-life', x: x(sel.start), y: procTop, width: Math.max(2, x(end) - x(sel.start)), height: procH }, root);
      const cpuVals = sel.cpu.filter((v) => v !== null);
      const cmax = Math.max(...cpuVals, 10);
      let pd = '';
      sel.cpu.forEach((v, i) => {
        if (v === null) return;
        pd += `${pd && sel.cpu[i - 1] !== null ? 'L' : 'M'}${x(i).toFixed(1)},${(procTop + procH - (v / cmax) * (procH - 3)).toFixed(1)}`;
      });
      if (pd) svg('path', { class: 'tl-proc', d: pd }, root);
    } else {
      svg('text', { class: 'tl-src', x: L + 6, y: procTop + 14, text: 'Panoda bir süreç seçildiğinde CPU izi burada görünür.' }, root);
    }

    // Olay bildirimi anı
    const inc = inv.case.incidentAt;
    if (inc > 0) {
      svg('line', { class: 'tl-incident', x1: x(inc), x2: x(inc), y1: axisH, y2: H }, root);
      svg('text', { class: 'tl-incident-label', x: x(inc) + 4, y: axisH + 11, text: 'olay bildirimi' }, root);
    }

    // İmleç
    const cx = x(ctx.t);
    svg('line', { class: 'tl-cursor', x1: cx, x2: cx, y1: 0, y2: H }, root);
    svg('rect', { class: 'tl-cursor-handle', x: cx - 24, y: 0, width: 48, height: 16, rx: 2 }, root);
    svg('text', { class: 'tl-cursor-label', x: cx, y: 12, 'text-anchor': 'middle', text: clocks[ctx.t] }, root);

    const sysVal = sys[ctx.t];
    root.setAttribute('aria-label', `Zaman çizelgesi, imleç ${clocks[ctx.t]}, ${METRIC_LABEL[this.sysMetric]} ${valueText(sysVal, this.sysMetric)}`);
  }

  openEvent(e, ex) {
    const tagged = this.ctx.taggedEvents.has(e.id);
    const pop = this.pop;
    pop.innerHTML = `
      <header><code>${esc(e.clock)}</code><span class="src">${esc(e.source)}</span><button class="x" aria-label="Kapat">×</button></header>
      <p>${esc(e.message)}</p>
      <footer>
        <button class="btn-ink" data-tag ${tagged || this.ctx.closed ? 'disabled' : ''}>${tagged ? 'Defterde kayıtlı' : 'Delil olarak etiketle'}</button>
        ${e.pid ? `<button class="btn-line" data-pid="${e.pid}">Süreci incele (${e.pid})</button>` : ''}
        <button class="btn-text" data-goto>İmleci buraya al</button>
      </footer>`;
    pop.hidden = false;
    const W = this.svg.clientWidth;
    const scale = W / this.geom.W;
    const left = Math.min(Math.max(8, ex * scale - 180), this.svg.parentElement.clientWidth - 370);
    pop.style.left = `${left}px`;
    pop.style.bottom = `${this.svg.clientHeight + 6}px`;
    pop.querySelector('.x').onclick = () => { pop.hidden = true; };
    pop.querySelector('[data-tag]').onclick = () => { this.handlers.onTagEvent(e); pop.hidden = true; };
    pop.querySelector('[data-pid]')?.addEventListener('click', () => { this.handlers.onInspect(e.pid); pop.hidden = true; });
    pop.querySelector('[data-goto]').onclick = () => { this.handlers.onTime(e.minute); };
  }

  bindScrub() {
    let dragging = false;
    const toIndex = (evt) => {
      const r = this.svg.getBoundingClientRect();
      const px = ((evt.clientX - r.left) / r.width) * this.geom.W;
      const { L, R, W, n } = this.geom;
      return Math.max(0, Math.min(n - 1, Math.round(((px - L) / (W - L - R)) * (n - 1))));
    };
    this.svg.addEventListener('pointerdown', (e) => {
      if (!this.geom) return;
      dragging = true;
      this.svg.setPointerCapture(e.pointerId);
      this.handlers.onTime(toIndex(e));
    });
    this.svg.addEventListener('pointermove', (e) => { if (dragging) this.handlers.onTime(toIndex(e)); });
    const stop = () => { dragging = false; };
    this.svg.addEventListener('pointerup', stop);
    this.svg.addEventListener('pointercancel', stop);
  }
}
