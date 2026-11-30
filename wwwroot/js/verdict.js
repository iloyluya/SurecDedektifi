// Hüküm tutanağı ve adli inceleme raporu.

import { esc } from './util.js';

export class VerdictSheet {
  constructor(handlers) {
    this.dlg = document.getElementById('verdict-sheet');
    this.handlers = handlers;
    this.draft = { suspect: null, mechanism: null, evidence: new Set(), conclusion: '' };
    this.dlg.addEventListener('click', (e) => {
      if (e.target === this.dlg || e.target.closest('[data-close]')) this.dlg.close();
    });
  }

  reset() { this.draft = { suspect: null, mechanism: null, evidence: new Set(), conclusion: '' }; }

  open(inv) {
    this.render(inv);
    if (!this.dlg.open) this.dlg.showModal();
  }

  render(inv) {
    if (inv.verdict) { this.renderReport(inv); return; }
    if (inv.case.isLive) {
      this.dlg.innerHTML = `
        <header class="fs-head"><div><h2>Hüküm tutanağı</h2><p>Canlı sistem kaydı</p></div><button class="x" data-close aria-label="Kapat">×</button></header>
        <div class="fs-body"><p class="narrative">Canlı kayıtlarda bilinen bir olay ya da çözüm anahtarı olmadığından hüküm puanlanmaz. Bulgularınız delil defterinde ve günlükte kayıtlı kalır.</p></div>
        <footer class="fs-foot"><span></span><button class="btn-ink" data-close>Kapat</button></footer>`;
      return;
    }

    const procs = this.candidateList(inv);
    const d = this.draft;
    if (d.suspect === null) {
      const marked = Object.entries(inv.marks).find(([, m]) => m === 'suspect');
      if (marked) d.suspect = Number(marked[0]);
    }

    this.dlg.innerHTML = `
      <header class="fs-head">
        <div><h2>Hüküm tutanağı</h2><p>${esc(inv.case.code)} · ${esc(inv.case.title)} · ${esc(inv.case.host)}</p></div>
        <button class="x" data-close aria-label="Kapat">×</button>
      </header>
      <div class="fs-body">
        <div class="field">
          <label for="v-suspect"><span class="num">1</span>Sorumlu süreç</label>
          <select id="v-suspect">
            <option value="">Seçin…</option>
            ${procs.map((g) => `<optgroup label="${esc(g.label)}">${g.items.map((p) => `<option value="${p.pid}" ${p.pid === d.suspect ? 'selected' : ''}>${p.pid} · ${esc(p.name)} (${esc(p.user)})</option>`).join('')}</optgroup>`).join('')}
          </select>
        </div>
        <div class="field">
          <span class="flabel"><span class="num">2</span>Kök neden mekanizması</span>
          <div class="opts" role="radiogroup">
            ${inv.mechanisms.map((m) => `<label class="opt"><input type="radio" name="mech" value="${m.value}" ${d.mechanism === m.value ? 'checked' : ''}><span>${esc(m.label)}</span></label>`).join('')}
          </div>
        </div>
        <div class="field">
          <span class="flabel"><span class="num">3</span>Destekleyen deliller (en az iki)</span>
          <div class="opts">
            ${inv.evidence.length ? inv.evidence.map((e) => `
              <label class="opt"><input type="checkbox" value="${e.id}" ${d.evidence.has(e.id) ? 'checked' : ''}>
                <span><b>${e.id}</b> · ${esc(e.title)}
                  <small>${esc(e.summary.slice(0, 150))}${e.summary.length > 150 ? '…' : ''}</small>
                  ${e.kind === 'analiz' && !e.significant ? '<small class="warn">Araç bu sonucu anlamlı bulmadı.</small>' : ''}</span></label>`).join('')
              : '<p class="nb-note">Delil defteri boş. Önce bulguları ve kayıtları deftere ekleyin.</p>'}
          </div>
        </div>
        <div class="field">
          <label for="v-conc"><span class="num">4</span>Gerekçe</label>
          <textarea id="v-conc" placeholder="Olayın nasıl geliştiğini kendi cümlelerinizle yazın: hangi süreç, hangi kaynağı, ne zamandan beri ve hangi kanıtla?">${esc(d.conclusion)}</textarea>
        </div>
      </div>
      <footer class="fs-foot">
        <span class="hint">Tutanak imzalandıktan sonra defter kapanır ve rapor oluşturulur.</span>
        <button class="btn-ink" id="v-submit">Tutanağı imzala</button>
      </footer>`;

    const q = (s) => this.dlg.querySelector(s);
    q('#v-suspect').onchange = (e) => { d.suspect = e.target.value ? Number(e.target.value) : null; };
    this.dlg.querySelectorAll('input[name=mech]').forEach((r) => { r.onchange = () => { d.mechanism = r.value; }; });
    this.dlg.querySelectorAll('input[type=checkbox]').forEach((c) => {
      c.onchange = () => { if (c.checked) d.evidence.add(c.value); else d.evidence.delete(c.value); };
    });
    q('#v-conc').oninput = (e) => { d.conclusion = e.target.value; };
    q('#v-submit').onclick = () => {
      if (d.suspect === null) return this.handlers.onError('Sorumlu süreci seçin.');
      if (!d.mechanism) return this.handlers.onError('Kök neden mekanizmasını seçin.');
      if (d.evidence.size < 2) return this.handlers.onError('En az iki delil seçin.');
      this.handlers.onSubmit({ suspectPid: d.suspect, mechanism: d.mechanism, evidenceIds: [...d.evidence], conclusion: d.conclusion });
    };
  }

  /** İşaretli şüpheliler, incelenenler ve diğer tüm süreçler; grup üyeleri listeyi boğmasın diye dışarıda. */
  candidateList(inv) {
    const all = [];
    const walk = (n) => { if (!n.aggregate) all.push(n); else all.push(...n.samplePids.slice(0, 1).map((pid) => ({ pid, name: `${n.name} (grup üyesi)`, user: n.user }))); n.children.forEach(walk); };
    inv.tree.forEach(walk);
    const marked = all.filter((p) => inv.marks[p.pid] === 'suspect');
    const inspected = all.filter((p) => inv.inspected.includes(p.pid) && inv.marks[p.pid] !== 'suspect');
    const rest = all.filter((p) => !marked.includes(p) && !inspected.includes(p)).sort((a, b) => a.pid - b.pid);
    return [
      { label: 'Şüpheli olarak işaretlenenler', items: marked },
      { label: 'İncelenenler', items: inspected },
      { label: 'Diğer süreçler', items: rest },
    ].filter((g) => g.items.length);
  }

  renderReport(inv) {
    const r = inv.verdict;
    const tone = r.score >= 85 ? '' : r.score >= 60 ? 'mid' : 'low';
    this.dlg.innerHTML = `
      <header class="fs-head">
        <div><h2>Adli inceleme raporu</h2><p>${esc(inv.case.code)} · ${esc(inv.case.title)} · ${new Date(r.at).toLocaleString('tr-TR')}</p></div>
        <button class="x" data-close aria-label="Kapat">×</button>
      </header>
      <div class="fs-body report">
        <div class="report-top">
          <div>
            <h3>${esc(r.grade)}</h3>
            <p>${esc(r.gradeText)}</p>
          </div>
          <div class="score-seal ${tone}"><div><b>${r.score}</b><span>/ 100 PUAN</span></div></div>
        </div>
        <table class="breakdown">
          <thead><tr><th>Ölçüt</th><th>Değerlendirme</th><th style="text-align:right">Puan</th></tr></thead>
          <tbody>
            <tr><td>Sorumlu süreç</td><td>Hükmünüz: <b>${esc(r.suspectName)} [${r.suspectPid}]</b>. ${esc(r.suspectNote)}</td><td class="pts">${r.suspectScore} / 40</td></tr>
            <tr><td>Mekanizma</td><td>Hükmünüz: <b>${esc(r.chosenMechanism)}</b>. ${esc(r.mechanismNote)}</td><td class="pts">${r.mechanismScore} / 25</td></tr>
            <tr><td>Kanıt zinciri</td><td>${esc(r.evidenceNote)} ${r.evidenceSubmitted} delil sunuldu, ${r.analysesRun} analiz çalıştırıldı.</td><td class="pts">${r.evidenceScore} / 35</td></tr>
          </tbody>
        </table>

        <h4>Kilit deliller</h4>
        <ul class="review">${r.keyEvidence.map((k) => `
          <li><span class="st ${k.collected ? 'ok' : 'miss'}">${k.collected ? 'SUNULDU' : 'EKSİK'}</span>
            <span><b>${esc(k.title)}</b>${esc(k.explanation)}</span></li>`).join('')}</ul>

        ${r.misleading.length ? `<h4>Yanıltıcı izler</h4>
        <ul class="review">${r.misleading.map((m) => `
          <li><span class="st bad">YANILTICI</span><span><b>${esc(m.evidenceId)} · ${esc(m.title)}</b>${esc(m.explanation)}</span></li>`).join('')}</ul>` : ''}

        ${r.irrelevant.length ? `<h4>Olayla bağı kurulamayan deliller</h4>
        <ul class="review">${r.irrelevant.map((t) => `<li><span class="st miss">İLGİSİZ</span><span>${esc(t)}</span></li>`).join('')}</ul>` : ''}

        <h4>Olayın yeniden kurgusu</h4>
        <p class="narrative">${esc(r.narrative)}</p>

        <h4>Araştırmacının gerekçesi</h4>
        ${r.conclusion ? `<p class="conclusion">${esc(r.conclusion)}</p>` : '<p class="nb-note">Gerekçe yazılmadı.</p>'}
      </div>
      <footer class="fs-foot">
        <button class="btn-line" id="r-print">Yazdır</button>
        <div style="display:flex;gap:8px">
          <button class="btn-line" data-close>Dosyaya dön</button>
          <button class="btn-ink" id="r-archive">Arşive dön</button>
        </div>
      </footer>`;
    this.dlg.querySelector('#r-print').onclick = () => window.print();
    this.dlg.querySelector('#r-archive').onclick = () => { this.dlg.close(); this.handlers.onArchive(); };
  }
}
