// İnceleme masası: seçili sürecin kimlik kartı, telemetrisi ve adli analiz araçları.
// Her araç sonucu bir "bulgu" kartıdır; anlamlı ya da değil, delil defterine kaydedilebilir.

import { esc, fmt, METRIC_LABEL, valueText } from './util.js';
import { lineChart } from './charts.js';

const TOOLS = [
  { key: 'trend', name: 'Eğilim', desc: 'Doğrusal regresyon: eğim ve R²', metric: true },
  { key: 'zscore', name: 'Z-skor taraması', desc: 'Kayan pencere sapmaları, periyot', metric: true },
  { key: 'changepoint', name: 'Değişim noktası', desc: 'Seriyi iki rejime ayıran an', metric: true },
  { key: 'sustained', name: 'Süreklilik', desc: 'Eşik üstündeki en uzun dönem', metric: true },
  { key: 'corr', name: 'Korelasyon', desc: 'Sistem göstergesiyle Pearson r', metric: true },
  { key: 'lineage', name: 'Soy incelemesi', desc: 'Ebeveyn zinciri, ad-soy uyumu' },
  { key: 'fanout', name: 'Çoğalma analizi', desc: 'Kuşaklar, ikiye katlanma süresi' },
  { key: 'children', name: 'Çocuk durumu', desc: 'Zombiler, toplanma oranı' },
  { key: 'attrs', name: 'Öznitelikler', desc: 'Yol, kullanıcı, ağ, oom ayarı' },
];
const METRICS = ['cpu', 'rss', 'children', 'zombies', 'descendants'];

export class Desk {
  constructor(el, handlers) {
    this.el = el;
    this.handlers = handlers;
    this.metric = 'cpu';
    this.sysMetric = 'memfree';
    this.dossier = null;
    this.fresh = null;
    this.busy = false;
  }

  open(dossier, preset) {
    this.dossier = dossier;
    if (preset?.metric) this.metric = preset.metric;
    else if (!this.dossier.series[this.metric]?.some((v) => v !== null)) this.metric = 'cpu';
    this.el.hidden = false;
  }

  close() {
    this.el.hidden = true;
    this.dossier = null;
  }

  get isOpen() { return !this.el.hidden && this.dossier !== null; }

  render(inv, ctx) {
    if (!this.isOpen) return;
    const d = this.dossier;
    const mark = inv.marks[d.pid];
    const clocks = inv.case.clocks;
    const results = inv.analyses.filter((a) => a.pid === d.pid).slice().reverse();
    const evKeys = new Set(inv.evidence.map((e) => e.key));
    const closed = !!inv.verdict;
    const related = inv.events.filter((e) => d.events.includes(e.id));
    const flagNotes = [];
    if (d.originalPpid) flagNotes.push(`Yetim süreç: asıl ebeveyni ${d.originalPpid}, ${clocks[d.reparentedAt] ?? '?'}'de init'e devredildi.`);
    if (d.exitAt !== null && d.reapedAt === null) flagNotes.push('Süreç çıkmış ama ebeveyni tarafından toplanmamış: zombi.');

    this.el.innerHTML = `
      <header class="desk-head">
        <div>
          <div class="label">İnceleme masası</div>
          <h3>${esc(d.name)}<code>pid ${d.pid}</code></h3>
        </div>
        <span class="spacer"></span>
        <button class="btn-stamp" data-mark="suspect" aria-pressed="${mark === 'suspect'}" ${closed ? 'disabled' : ''}>Şüpheli</button>
        <button class="btn-clear" data-mark="cleared" aria-pressed="${mark === 'cleared'}" ${closed ? 'disabled' : ''}>Temize çıkar</button>
        <button class="desk-close" aria-label="Masayı kapat">×</button>
      </header>
      <div class="desk-body">
        <div class="idcard">
          <p class="nb-h">Soy</p>
          <div class="crumbs">${d.lineage.map((l, i) => (l.pid === d.pid
            ? `<b>${l.pid} ${esc(l.name)}</b>`
            : `<button data-goto="${l.pid}">${l.pid} ${esc(l.name)}</button>`) + (i < d.lineage.length - 1 ? '<span>›</span>' : '')).join('')}</div>
          ${flagNotes.map((f) => `<div class="flag-note">${esc(f)}</div>`).join('')}
          <p class="nb-h">Kimlik</p>
          <dl>
            <dt>Kullanıcı</dt><dd>${esc(d.user)} (uid ${d.uid})</dd>
            <dt>Komut</dt><dd class="mono">${esc(d.cmdline)}</dd>
            <dt>Program</dt><dd class="mono">${esc(d.kernel ? '(çekirdek iş parçacığı)' : d.exe || '–')}</dd>
            <dt>Dizin</dt><dd class="mono">${esc(d.cwd)}</dd>
            <dt>İş parçacığı</dt><dd>${d.threads}</dd>
            <dt>Başlangıç</dt><dd>${clocks[d.start]}</dd>
            <dt>Çıkış</dt><dd>${d.exitAt === null ? 'çalışıyor' : `${clocks[d.exitAt] ?? ''}${d.exitSignal ? ` (${esc(d.exitSignal)})` : ''}`}</dd>
            <dt>Çocuk / soy</dt><dd>${d.childCount} / ${d.descendantCount}</dd>
          </dl>
          <p class="nb-h">Bu sürece ait kayıtlar</p>
          ${related.length ? related.map((e) => `<button class="rel-event" data-ev="${e.id}"><code>${e.clock}</code>${esc(e.source)}: ${esc(e.message.slice(0, 80))}${e.message.length > 80 ? '…' : ''}</button>`).join('')
            : '<p class="nb-note">Bu pid ile ilişkili günlük kaydı yok.</p>'}
          <p class="nb-note">Ayrıntılı öznitelikler (açık dosyalar, ağ bağlantıları, oom ayarı) için Öznitelikler aracını çalıştırın.</p>
        </div>
        <div class="lab">
          <div class="metric-row" role="radiogroup" aria-label="Metrik">
            <span class="lbl">Metrik</span>
            ${METRICS.map((m) => {
              const has = d.series[m]?.some((v) => v !== null && v !== 0) || m === 'cpu' || m === 'rss';
              return `<button class="chip" data-metric="${m}" aria-pressed="${m === this.metric}" ${has ? '' : 'disabled'}>${METRIC_LABEL[m]}</button>`;
            }).join('')}
            <span class="lbl" style="margin-left:auto">Şu an ${clocks[ctx.t]}: ${valueText(d.series[this.metric]?.[ctx.t], this.metric)}</span>
          </div>
          <div class="chart-box" id="desk-chart"></div>
          <div class="tools">
            ${TOOLS.map((t) => `<button class="toolbtn" data-tool="${t.key}" ${this.busy ? 'disabled' : ''}>
              <b>${t.name}${t.metric ? ` · ${METRIC_LABEL[this.metric]}` : ''}</b><span>${t.desc}</span></button>`).join('')}
          </div>
          <div class="corr-pick">Korelasyon için sistem göstergesi:
            <select id="corr-sys">
              ${['memfree', 'load', 'proccount'].map((m) => `<option value="${m}" ${m === this.sysMetric ? 'selected' : ''}>${METRIC_LABEL[m]}</option>`).join('')}
            </select>
          </div>
          <p class="nb-h">Bulgular (${results.length})</p>
          <div id="findings">${results.length ? '' : '<p class="nb-note">Henüz analiz çalıştırılmadı. Yukarıdaki araçlardan birini seçin.</p>'}</div>
        </div>
      </div>`;

    lineChart(this.el.querySelector('#desk-chart'), {
      series: d.series[this.metric], metric: this.metric, clocks, now: ctx.t, height: 180,
      title: `${METRIC_LABEL[this.metric]} · tüm kayıt süresi`,
    });

    const host = this.el.querySelector('#findings');
    for (const a of results) host.appendChild(this.findingCard(a, inv, evKeys, closed));

    this.el.querySelector('.desk-close').onclick = () => this.handlers.onClose();
    this.el.querySelectorAll('[data-mark]').forEach((b) => {
      b.onclick = () => this.handlers.onMark(d.pid, mark === b.dataset.mark ? null : b.dataset.mark);
    });
    this.el.querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => this.handlers.onInspect(Number(b.dataset.goto)); });
    this.el.querySelectorAll('[data-ev]').forEach((b) => {
      b.onclick = () => this.handlers.onTime(inv.events.find((e) => e.id === Number(b.dataset.ev)).minute);
    });
    this.el.querySelectorAll('[data-metric]').forEach((b) => {
      b.onclick = () => { this.metric = b.dataset.metric; this.handlers.onRerender(); };
    });
    this.el.querySelector('#corr-sys').onchange = (e) => { this.sysMetric = e.target.value; };
    this.el.querySelectorAll('[data-tool]').forEach((b) => {
      b.onclick = async () => {
        const tool = TOOLS.find((t) => t.key === b.dataset.tool);
        this.busy = true;
        const res = await this.handlers.onAnalyze({
          tool: tool.key, pid: d.pid,
          metric: tool.metric ? this.metric : null,
          systemMetric: tool.key === 'corr' ? this.sysMetric : null,
        });
        this.busy = false;
        if (res) this.fresh = res.id;
        this.handlers.onRerender();
        this.el.querySelector('.finding.fresh')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      };
    });
  }

  findingCard(a, inv, evKeys, closed) {
    const saved = evKeys.has(a.evidenceKey);
    const card = document.createElement('article');
    card.className = `finding${a.id === this.fresh ? ' fresh' : ''}`;
    card.innerHTML = `
      <header><span class="fid">${a.id}</span><span class="tname">${esc(a.toolName)}</span>
        <span class="seal ${a.significant ? 'sig' : 'nosig'}">${a.significant ? 'Anlamlı bulgu' : 'Anlamlı değil'}</span></header>
      <h4>${esc(a.title)}</h4>
      <p>${esc(a.finding)}</p>
      ${a.figures.length ? `<dl class="figures">${a.figures.map((f) => `<div><dt>${esc(f.label)}</dt><dd title="${esc(f.value)}">${esc(f.value)}</dd></div>`).join('')}</dl>` : ''}
      ${a.lines.length ? `<pre>${esc(a.lines.join('\n'))}</pre>` : ''}
      <div class="fchart"></div>
      <div class="fchart cmp"></div>
      <footer>
        ${saved ? '<span class="saved">Delil defterinde</span>' : `<button class="btn-ink" data-save ${closed ? 'disabled' : ''}>Delil olarak kaydet</button>`}
        <code class="key">${esc(a.evidenceKey)}</code>
      </footer>`;
    card.querySelector('[data-save]')?.addEventListener('click', () => this.handlers.onSaveEvidence(a.id));

    if (a.chart) {
      const c = a.chart;
      requestAnimationFrame(() => {
        lineChart(card.querySelector('.fchart'), {
          series: c.series, metric: c.metric, clocks: inv.case.clocks, fit: c.fit, marks: c.marks,
          change: c.change, band: c.band, height: 150, title: c.label,
        });
        if (c.compare) {
          lineChart(card.querySelector('.fchart.cmp'), {
            series: c.compare, metric: c.compareMetric, clocks: inv.case.clocks, height: 120, title: c.compareLabel, compare: true,
          });
        }
      });
    }
    return card;
  }
}

export { fmt };
