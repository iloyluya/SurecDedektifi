// Tek eksenli çizgi grafiği. Analiz katmanları (regresyon doğrusu, sapma noktaları,
// değişim anı, süreklilik bandı) aynı eksene çizilir. Korelasyonda ikinci seri ayrı bir
// grafik olarak altına eklenir; çift eksen kullanılmaz.

import { svg, showTip, hideTip, valueText, METRIC_LABEL } from './util.js';

export function lineChart(host, opts) {
  const {
    series, metric, clocks, fit = null, marks = [], change = null, band = null,
    height = 170, now = null, title = null, compare = false,
  } = opts;
  const W = Math.max(320, host.clientWidth || 600);
  const H = height;
  const pad = { l: 52, r: 14, t: title ? 22 : 10, b: 22 };
  const n = series.length;
  const vals = series.filter((v) => v !== null);
  const fitVals = (fit ?? []).filter((v) => v !== null);
  const all = vals.concat(fitVals);
  let lo = Math.min(0, ...all);
  let hi = Math.max(...all, 1);
  if (hi === lo) hi = lo + 1;
  hi += (hi - lo) * 0.08;

  const x = (i) => pad.l + (n <= 1 ? 0 : (i / (n - 1)) * (W - pad.l - pad.r));
  const y = (v) => pad.t + (1 - (v - lo) / (hi - lo)) * (H - pad.t - pad.b);

  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': `${METRIC_LABEL[metric] ?? metric} grafiği` });
  if (title) svg('text', { class: 'ch-title', x: pad.l, y: 14, text: title }, root);

  // Kılavuz çizgileri: 4 yatay
  for (let k = 0; k <= 4; k++) {
    const v = lo + ((hi - lo) * k) / 4;
    const yy = y(v);
    svg('line', { class: k === 0 ? 'ch-base' : 'ch-grid', x1: pad.l, x2: W - pad.r, y1: yy, y2: yy }, root);
    svg('text', { class: 'ch-axis', x: pad.l - 6, y: yy + 3, 'text-anchor': 'end', text: shortVal(v, metric) }, root);
  }
  const step = Math.max(1, Math.round(n / 6));
  for (let i = 0; i < n; i += step) {
    svg('text', { class: 'ch-axis', x: x(i), y: H - 6, 'text-anchor': 'middle', text: clocks[i] ?? i }, root);
  }

  if (band) svg('rect', { class: 'ch-band', x: x(band[0]), y: pad.t, width: Math.max(2, x(band[1]) - x(band[0])), height: H - pad.t - pad.b }, root);

  svg('path', { class: `ch-line${compare ? ' cmp' : ''}`, d: pathOf(series, x, y) }, root);
  if (fit) svg('path', { class: 'ch-fit', d: pathOf(fit, x, y) }, root);
  if (change !== null && change !== undefined) {
    svg('line', { class: 'ch-change', x1: x(change), x2: x(change), y1: pad.t, y2: H - pad.b }, root);
    svg('text', { class: 'ch-change-label', x: x(change) + 4, y: pad.t + 10, text: `kırılma ${clocks[change] ?? ''}` }, root);
  }
  for (const m of marks) if (series[m] !== null) svg('circle', { class: 'ch-mark', cx: x(m), cy: y(series[m]), r: 4.5 }, root);
  if (now !== null && now !== undefined) svg('line', { class: 'ch-now', x1: x(now), x2: x(now), y1: pad.t, y2: H - pad.b }, root);

  // Üzerine gelme: dikey imleç + değer
  const hover = svg('g', { visibility: 'hidden' }, root);
  const hl = svg('line', { class: 'ch-hover', y1: pad.t, y2: H - pad.b }, hover);
  const hd = svg('circle', { class: 'ch-dot', r: 4 }, hover);
  const hit = svg('rect', { x: pad.l, y: 0, width: W - pad.l - pad.r, height: H, fill: 'transparent' }, root);
  hit.addEventListener('mousemove', (e) => {
    const r = root.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * W;
    const i = Math.max(0, Math.min(n - 1, Math.round(((px - pad.l) / (W - pad.l - pad.r)) * (n - 1))));
    const v = series[i];
    hover.setAttribute('visibility', 'visible');
    hl.setAttribute('x1', x(i));
    hl.setAttribute('x2', x(i));
    if (v !== null) { hd.setAttribute('cx', x(i)); hd.setAttribute('cy', y(v)); hd.setAttribute('visibility', 'visible'); } else hd.setAttribute('visibility', 'hidden');
    const fv = fit?.[i];
    showTip(e, `<code>${clocks[i] ?? i}</code> · ${METRIC_LABEL[metric] ?? metric}: <b>${valueText(v, metric)}</b>` +
      (fv !== null && fv !== undefined ? `<br>model: ${valueText(fv, metric)}` : '') +
      (marks.includes(i) ? '<br>sapma noktası' : ''));
  });
  hit.addEventListener('mouseleave', () => { hover.setAttribute('visibility', 'hidden'); hideTip(); });

  host.replaceChildren(root);
}

function pathOf(series, x, y) {
  let d = '';
  let pen = false;
  series.forEach((v, i) => {
    if (v === null || v === undefined) { pen = false; return; }
    d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
    pen = true;
  });
  return d;
}

function shortVal(v, metric) {
  if (metric === 'load') return v.toFixed(1);
  if (Math.abs(v) >= 1000) return `${(v / 1000).toFixed(1)}k`;
  return Math.round(v).toString();
}
