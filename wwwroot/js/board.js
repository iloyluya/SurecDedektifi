// Soruşturma panosu: süreç ağacı soldan sağa, her süreç bir kart. Kartlar seçili zamandaki
// durumu (başlamadı / çalışıyor / zombi / sonlandı) ve o andaki CPU-bellek değerini gösterir.
// Delil bağlantıları kırmızı iğne, tarama ipuçları sarı işaretleyici şeridi olarak görünür.

import { svg, esc, stateAt, showTip, hideTip, fmt } from './util.js';

const CARD_W = 178;
const CARD_H = 46;
const COL = 220;
const ROW = 58;

export class Board {
  constructor(svgEl, handlers) {
    this.svg = svgEl;
    this.handlers = handlers;
    this.collapsed = new Set();
    this.view = { x: 0, y: 0, w: 1000, h: 600 };
    this.nodesByKey = new Map();
    this.layout = [];
    this.bindPanZoom();
  }

  setData(inv) {
    this.inv = inv;
    this.collapsed.clear();
    const walk = (n) => {
      this.nodesByKey.set(n.key, n);
      // Canlı kayıtta yüzlerce süreç olur: ikinci düzeyden sonrası kapalı başlar.
      if (inv.case.isLive && n.depth >= 1 && n.children.length > 0) this.collapsed.add(n.key);
      n.children.forEach(walk);
    };
    this.nodesByKey.clear();
    inv.tree.forEach(walk);
    this.needsFit = true;
  }

  /** Görünür düğümleri yerleştirir: yapraklar sırayla dizilir, ebeveyn çocuklarının ortasına oturur. */
  computeLayout(filterKeys) {
    const placed = [];
    let row = 0;
    const place = (n, depth, parent) => {
      if (filterKeys && !filterKeys.has(n.key)) return null;
      const kids = this.collapsed.has(n.key) ? [] : n.children.map((c) => place(c, depth + 1, n)).filter(Boolean);
      const y = kids.length ? (kids[0].y + kids[kids.length - 1].y) / 2 : row++ * ROW;
      const item = { node: n, x: depth * COL, y, kids, parent };
      placed.push(item);
      return item;
    };
    this.inv.tree.forEach((r) => { place(r, 0, null); row += 0.5; });
    return placed;
  }

  flaggedKeys(ctx) {
    const keep = new Set();
    const visit = (n, ancestors) => {
      const flagged = ctx.marks[n.pid] || ctx.pins.has(n.pid) || ctx.hints.has(n.pid) || ctx.selected === n.pid;
      if (flagged) { keep.add(n.key); ancestors.forEach((a) => keep.add(a)); }
      n.children.forEach((c) => visit(c, [...ancestors, n.key]));
    };
    this.inv.tree.forEach((r) => visit(r, []));
    return keep;
  }

  render(ctx) {
    if (!this.inv) return;
    const filter = ctx.onlyFlagged ? this.flaggedKeys(ctx) : null;
    this.layout = this.computeLayout(filter);
    const byPid = new Map();
    for (const it of this.layout) if (!it.node.aggregate) byPid.set(it.node.pid, it);

    if (this.needsFit) { this.fit(); this.needsFit = false; }
    this.applyView();

    const root = this.svg;
    root.replaceChildren();
    const gEdges = svg('g', {}, root);
    const gOrig = svg('g', {}, root);
    const gNodes = svg('g', {}, root);

    for (const it of this.layout) {
      for (const k of it.kids) {
        const sx = it.x + CARD_W;
        const sy = it.y + CARD_H / 2;
        const ex = k.x;
        const ey = k.y + CARD_H / 2;
        const mx = sx + (ex - sx) / 2;
        const st = k.node.aggregate ? 'alive' : stateAt(k.node, ctx.t);
        svg('path', { class: `edge${st === 'pending' || st === 'gone' ? ' dim' : ''}`, d: `M${sx},${sy} H${mx} V${ey} H${ex}` }, gEdges);
      }
    }

    // Yetim süreçlerde asıl ebeveyn bağlantısı (denetim kaydından)
    for (const it of this.layout) {
      const op = it.node.originalPpid;
      if (!op || !byPid.has(op)) continue;
      const from = byPid.get(op);
      const sx = from.x + CARD_W;
      const sy = from.y + CARD_H / 2;
      const ex = it.x + CARD_W / 2;
      const ey = it.y;
      svg('path', { class: 'orig-edge', d: `M${sx},${sy} C${sx + 80},${sy} ${ex},${ey - 60} ${ex},${ey}` }, gOrig);
      svg('text', { class: 'orig-label', x: sx + 10, y: sy - 6, text: 'asıl ebeveyn (denetim kaydı)' }, gOrig);
    }

    for (const it of this.layout) this.drawCard(gNodes, it, ctx);
  }

  drawCard(parent, it, ctx) {
    const n = it.node;
    const t = ctx.t;
    const st = n.aggregate ? (n.present[t] > 0 ? (n.zombie[t] === n.present[t] ? 'zombie' : 'alive') : 'pending') : stateAt(n, t);
    const mark = n.aggregate ? null : ctx.marks[n.pid];
    const cls = ['pnode', st, n.kernel ? 'kernel' : '', ctx.selected === n.pid ? 'selected' : '', mark === 'suspect' ? 'suspect' : '', mark === 'cleared' ? 'cleared' : ''].join(' ');
    const g = svg('g', { class: cls, transform: `translate(${it.x} ${it.y})`, tabindex: 0, role: 'button', 'aria-label': `${n.name} ${n.aggregate ? `grup, ${n.count} süreç` : `pid ${n.pid}`}` }, parent);

    if (n.aggregate) {
      svg('rect', { class: 'stack', x: 6, y: 6, width: CARD_W, height: CARD_H }, g);
      svg('rect', { class: 'stack', x: 3, y: 3, width: CARD_W, height: CARD_H }, g);
    }
    svg('rect', { class: 'card', width: CARD_W, height: CARD_H }, g);
    svg('text', { class: 'name', x: 9, y: 17, text: trim(n.name, 17) }, g);

    if (n.aggregate) {
      svg('text', { class: 'count', x: CARD_W - 8, y: 17, 'text-anchor': 'end', text: `×${n.count.toLocaleString('tr-TR')}` }, g);
      const z = n.zombie[t];
      const p = n.present[t];
      svg('text', { class: 'meta', x: 9, y: 35, text: p === 0 ? 'bu anda yok' : `${p.toLocaleString('tr-TR')} var${z ? ` · ${z.toLocaleString('tr-TR')} zombi` : ''}${n.generations ? ` · ${n.generations} kuşak` : ''}` }, g);
    } else {
      svg('text', { class: 'pid', x: CARD_W - 8, y: 17, 'text-anchor': 'end', text: n.pid }, g);
      const cpu = n.cpu[t];
      const rss = n.rss[t];
      let meta;
      if (st === 'pending') meta = `başlamadı · ${ctx.clocks[n.start]}`;
      else if (st === 'zombie') meta = 'zombi · toplanmadı';
      else if (st === 'gone') meta = `sonlandı · ${ctx.clocks[n.exitAt] ?? ''}`;
      else if (n.kernel) meta = `${n.user} · çekirdek`;
      else meta = `${n.user} · ${cpu === null || cpu === undefined ? '–' : `%${fmt(cpu, 0)}`} · ${rss === null || rss === undefined ? '–' : `${fmt(rss, 0)} MB`}`;
      svg('text', { class: 'meta', x: 9, y: 33, text: trim(meta, 30) }, g);
      if (st === 'alive' && cpu !== null && cpu !== undefined) {
        svg('rect', { class: 'bar-bg', x: 9, y: 38, width: CARD_W - 18, height: 3 }, g);
        svg('rect', { class: 'bar', x: 9, y: 38, width: Math.min(1, cpu / 400) * (CARD_W - 18), height: 3 }, g);
      }
      if (st === 'zombie') svg('text', { class: 'tag-z', x: CARD_W - 8, y: 36, 'text-anchor': 'end', text: 'Z' }, g);
    }

    if (mark === 'suspect') svg('text', { class: 'tag tag-suspect', x: 0, y: -5, text: 'ŞÜPHELİ' }, g);
    if (mark === 'cleared') svg('text', { class: 'tag tag-cleared', x: 0, y: -5, text: 'TEMİZE ÇIKTI' }, g);
    if (!n.aggregate && ctx.hints.has(n.pid)) svg('rect', { class: 'hint', x: -7, y: 2, width: 4, height: CARD_H - 4 }, g);
    const pins = n.aggregate ? 0 : ctx.pins.get(n.pid) ?? 0;
    if (pins) {
      svg('circle', { class: 'pin', cx: CARD_W, cy: 0, r: 8 }, g);
      svg('text', { class: 'pin-n', x: CARD_W, y: 3, 'text-anchor': 'middle', text: pins }, g);
    }

    // Alt ağacı aç/kapat
    if (n.children.length > 0) {
      const collapsed = this.collapsed.has(n.key);
      const cg = svg('g', { transform: `translate(${CARD_W + 4} ${CARD_H / 2 - 8})` }, g);
      const label = collapsed ? `+${countBelow(n)}` : '−';
      const w = collapsed ? 12 + label.length * 7 : 16;
      svg('rect', { class: 'caret-bg', width: w, height: 16, rx: 2 }, cg);
      svg('text', { class: 'caret', x: w / 2, y: 12, 'text-anchor': 'middle', text: label }, cg);
      cg.addEventListener('click', (e) => {
        e.stopPropagation();
        if (collapsed) this.collapsed.delete(n.key); else this.collapsed.add(n.key);
        this.handlers.onToggle();
      });
    }

    g.addEventListener('click', (e) => { e.stopPropagation(); this.handlers.onSelect(n); });
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter') this.handlers.onSelect(n); });
    g.addEventListener('mousemove', (e) => showTip(e, n.aggregate
      ? `<b>${esc(n.aggregateNote)}</b><br>Grubun ilk üyesini incelemek için tıklayın.`
      : `<code>${n.pid}</code> <b>${esc(n.name)}</b><br>${esc(trim(n.cmd, 90))}<br>ebeveyn ${n.ppid > 0 ? n.ppid : '–'} · ${n.descendants} alt süreç`));
    g.addEventListener('mouseleave', hideTip);
  }

  // ---------------------------------------------------------------- görünüm

  fit() {
    if (!this.layout.length) return;
    const xs = this.layout.map((i) => i.x);
    const ys = this.layout.map((i) => i.y);
    const minX = Math.min(...xs) - 30;
    const minY = Math.min(...ys) - 30;
    const maxX = Math.max(...xs) + CARD_W + 70;
    const maxY = Math.max(...ys) + CARD_H + 60;
    const rect = this.svg.getBoundingClientRect();
    const aspect = rect.width / Math.max(1, rect.height);
    let w = maxX - minX;
    let h = maxY - minY;
    // Çok büyük ağaçlarda okunabilirlik için en fazla 1,25 kat küçült; gerisi kaydırmayla.
    const minScale = this.layout.length <= 45 ? 0.6 : 0.8;
    if (rect.width / w < minScale) w = rect.width / minScale;
    if (w / aspect > h) h = w / aspect; else w = h * aspect;
    if (rect.height / h < minScale) { h = rect.height / minScale; w = h * aspect; }
    this.view = { x: minX, y: minY, w, h };
    this.applyView();
  }

  zoom(factor, cx, cy) {
    const v = this.view;
    const px = cx ?? v.x + v.w / 2;
    const py = cy ?? v.y + v.h / 2;
    const w = Math.min(12000, Math.max(300, v.w * factor));
    const h = w * (v.h / v.w);
    this.view = { x: px - ((px - v.x) * w) / v.w, y: py - ((py - v.y) * h) / v.h, w, h };
    this.applyView();
  }

  applyView() {
    const v = this.view;
    this.svg.setAttribute('viewBox', `${v.x} ${v.y} ${v.w} ${v.h}`);
  }

  centerOn(pid) {
    const it = this.layout.find((i) => !i.node.aggregate && i.node.pid === pid);
    if (!it) return;
    this.view.x = it.x + CARD_W / 2 - this.view.w / 2;
    this.view.y = it.y + CARD_H / 2 - this.view.h / 2;
    this.applyView();
  }

  bindPanZoom() {
    const s = this.svg;
    let drag = null;
    s.addEventListener('pointerdown', (e) => {
      if (e.target.closest('.pnode')) return;
      drag = { x: e.clientX, y: e.clientY, vx: this.view.x, vy: this.view.y, moved: false };
      s.setPointerCapture(e.pointerId);
      s.classList.add('panning');
    });
    s.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const r = s.getBoundingClientRect();
      const k = this.view.w / r.width;
      const dx = e.clientX - drag.x;
      const dy = e.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      this.view.x = drag.vx - dx * k;
      this.view.y = drag.vy - dy * k;
      this.applyView();
    });
    const end = () => { drag = null; s.classList.remove('panning'); };
    s.addEventListener('pointerup', end);
    s.addEventListener('pointercancel', end);
    s.addEventListener('wheel', (e) => {
      e.preventDefault();
      const r = s.getBoundingClientRect();
      const cx = this.view.x + ((e.clientX - r.left) / r.width) * this.view.w;
      const cy = this.view.y + ((e.clientY - r.top) / r.height) * this.view.h;
      this.zoom(e.deltaY > 0 ? 1.12 : 1 / 1.12, cx, cy);
    }, { passive: false });
  }
}

function trim(s, n) {
  s = String(s ?? '');
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function countBelow(n) {
  return n.children.reduce((acc, c) => acc + (c.aggregate ? c.count : 1) + countBelow(c), 0);
}
