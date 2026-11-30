// Müfettiş defteri: olay bildirimi ve ön tarama, delil defteri, işlem günlüğü.
// Eğitim dosyasında defterin başında kıdemli müfettiş notları durur.

import { esc } from './util.js';

const KIND = { dosya: 'Dosya', inceleme: 'İnceleme', analiz: 'Analiz', tarama: 'Tarama', delil: 'Delil', işaret: 'İşaret', hüküm: 'Hüküm', kayıt: 'Kayıt' };

export class Notebook {
  constructor(handlers) {
    this.handlers = handlers;
    this.tab = 'brief';
    this.mentorMin = false;
    this.page = document.getElementById('nb-page');
    this.mentor = document.getElementById('mentor');
    document.querySelectorAll('.nb-tabs [role=tab]').forEach((b) => {
      b.addEventListener('click', () => { this.tab = b.dataset.tab; this.handlers.onRerender(); });
    });
  }

  show(tab) { this.tab = tab; }

  render(inv) {
    document.querySelectorAll('.nb-tabs [role=tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === this.tab)));
    document.getElementById('ev-count').textContent = inv.evidence.length;
    this.renderMentor(inv);
    if (this.tab === 'brief') this.renderBrief(inv);
    else if (this.tab === 'evidence') this.renderEvidence(inv);
    else this.renderJournal(inv);
  }

  renderMentor(inv) {
    const g = inv.guide;
    if (!g) { this.mentor.hidden = true; return; }
    this.mentor.hidden = false;
    this.mentor.classList.toggle('min', this.mentorMin);
    const done = g.current >= g.steps.length;
    const step = done ? null : g.steps[g.current];
    this.mentor.innerHTML = `
      <div class="mentor-head"><span>Kıdemli müfettiş notu · ${done ? 'tamamlandı' : `${g.current + 1}/${g.steps.length}`}</span>
        <button class="mentor-toggle">${this.mentorMin ? 'aç' : 'küçült'}</button></div>
      <h3>${done ? 'Eğitim dosyası kapandı' : esc(step.title)}</h3>
      <p>${done ? 'Raporu inceleyin. Arşivden gerçek bir dosya açarak aynı yöntemi yardımsız uygulayın.' : esc(step.note)}</p>
      <div class="mentor-steps">${g.steps.map((s, i) => `<i class="${s.done ? 'done' : i === g.current ? 'now' : ''}" title="${esc(s.title)}"></i>`).join('')}</div>`;
    this.mentor.querySelector('.mentor-toggle').onclick = () => { this.mentorMin = !this.mentorMin; this.renderMentor(inv); };
  }

  renderBrief(inv) {
    const c = inv.case;
    const scan = inv.scan;
    this.page.innerHTML = `
      <p class="nb-h">Olay bildirimi</p>
      <p class="nb-brief">${esc(c.brief)}</p>
      <dl class="nb-meta">
        <dt>Ana makine</dt><dd><code>${esc(c.host)}</code></dd>
        <dt>Sistem</dt><dd>${esc(c.os)}</dd>
        <dt>Bildiren</dt><dd>${esc(c.reportedBy)}</dd>
        <dt>Kayıt aralığı</dt><dd>${c.clocks[0]}–${c.clocks[c.clocks.length - 1]} · ${c.samples} örnek</dd>
        <dt>Kayıtlı süreç</dt><dd>${c.processTotal.toLocaleString('tr-TR')}</dd>
      </dl>
      <p class="nb-h">Gözlenen belirtiler</p>
      <ul class="nb-symptoms">${c.symptoms.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>
      <p class="nb-h">Ön tarama</p>
      <p class="nb-note">Tarama tüm süreçlerde ucuz göstergeleri hesaplar ve dikkat çekenleri sıralar. Listedekilerin bir kısmı meşru ama gürültülü süreçlerdir; hükmü ipucuna değil, ayrıntılı analize dayandırın.</p>
      <div class="scan-box">
        ${scan ? scan.map((s, i) => `
          <button class="indicator" data-i="${i}">
            <b>${esc(s.name)} <code>[${s.pid}]</code></b><span class="go">incele</span>
            <span>${esc(s.signal)} · ${esc(s.detail)}</span>
          </button>`).join('') || '<p class="nb-note">Tarama dikkat çeken bir süreç bulmadı.</p>'
        : '<button class="btn-line" id="run-scan">Ön taramayı çalıştır</button>'}
      </div>`;
    this.page.querySelector('#run-scan')?.addEventListener('click', () => this.handlers.onScan());
    this.page.querySelectorAll('.indicator').forEach((b) => {
      const s = scan[Number(b.dataset.i)];
      b.onclick = () => this.handlers.onInspect(s.pid, { metric: s.metric });
    });
    if (!this.briefSignalled) {
      this.briefSignalled = true;
      this.handlers.onBriefRead();
    }
  }

  renderEvidence(inv) {
    const closed = !!inv.verdict;
    this.page.innerHTML = inv.evidence.length
      ? inv.evidence.map((e) => `
        <article class="ev-item">
          <header><span class="ev-id">${e.id}</span><span class="ev-kind">${e.kind === 'kayıt' ? 'günlük kaydı' : 'analiz bulgusu'}</span>
            ${closed ? '' : `<button class="ev-remove" data-rm="${e.id}">çıkar</button>`}</header>
          <h4>${esc(e.title)}</h4>
          <p>${esc(e.summary.length > 260 ? `${e.summary.slice(0, 259)}…` : e.summary)}</p>
          ${e.kind === 'analiz' && !e.significant ? '<span class="ev-weak">araç bu sonucu anlamlı bulmadı</span>' : ''}
          ${e.pid ? `<button class="btn-text" data-pid="${e.pid}">pid ${e.pid}</button>` : ''}
          <code class="ev-digest">SHA-256 özet ${e.digest} · ${new Date(e.addedAt).toLocaleTimeString('tr-TR')}</code>
        </article>`).join('')
      : `<p class="nb-note">Defter boş. İnceleme masasındaki bulguları ya da zaman çizelgesindeki kayıtları "delil olarak" kaydedin. Hükümde yalnızca defterdeki deliller kullanılabilir.</p>`;
    this.page.querySelectorAll('[data-rm]').forEach((b) => { b.onclick = () => this.handlers.onRemoveEvidence(b.dataset.rm); });
    this.page.querySelectorAll('[data-pid]').forEach((b) => { b.onclick = () => this.handlers.onInspect(Number(b.dataset.pid)); });
  }

  renderJournal(inv) {
    this.page.innerHTML = `
      <p class="nb-note">Soruşturmadaki her işlem zaman damgasıyla kaydedilir. Rapor bu günlüğe dayanır.</p>
      <ol class="jr">${inv.journal.slice().reverse().map((j) => `
        <li><time>${new Date(j.at).toLocaleTimeString('tr-TR')}</time><span><b>${KIND[j.kind] ?? esc(j.kind)}</b>${esc(j.text)}</span></li>`).join('')}</ol>`;
  }
}
