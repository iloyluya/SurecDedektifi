// Vaka arşivi: dosya defteri (ledger) ve seçili dosyanın kapağı.

import { esc } from './util.js';

const LEVEL = { 'Eğitim': 1, 'Orta': 2, 'Zor': 3 };

export class Archive {
  constructor(el, handlers) {
    this.el = el;
    this.handlers = handlers;
    this.cases = [];
    this.selected = null;
    this.busy = false;
  }

  render(cases) {
    this.cases = cases;
    if (!this.selected) this.selected = cases[0]?.id;
    const cur = cases.find((c) => c.id === this.selected);
    this.el.innerHTML = `
      <div class="archive-inner">
        <section>
          <h1>Vaka arşivi</h1>
          <p class="lede">Her dosya bir sunucuda yaşanmış teknik bir olayın adli kaydıdır: süreç tablosu, dakikalık telemetri ve sistem günlükleri. Görev, kanıtlarla sorumlu süreci ve kök nedeni ortaya koymaktır. İlk kez çalışıyorsanız eğitim dosyasıyla başlayın.</p>
          <table class="ledger">
            <thead><tr><th>Dosya no</th><th>Başlık</th><th>Kayıt aralığı</th><th>Zorluk</th></tr></thead>
            <tbody>
              ${cases.map((c) => `
                <tr aria-selected="${c.id === this.selected}" data-id="${c.id}" tabindex="0">
                  <td class="no">${esc(c.code)}</td>
                  <td><span class="title">${esc(c.title)}</span><span class="sub">${esc(c.host)} · bildiren: ${esc(c.reportedBy)}</span></td>
                  <td class="mono" style="font-size:12px">${esc(c.window)}</td>
                  <td class="diff"><span class="diff-mark">${[1, 2, 3].map((i) => `<i class="${i <= (LEVEL[c.difficulty] ?? 2) ? 'on' : ''}"></i>`).join('')}</span>${esc(c.difficulty)}</td>
                </tr>`).join('')}
            </tbody>
          </table>
          <div class="live-row">
            <div><b>Canlı sistem kaydı</b><span>Bu bilgisayarın gerçek süreç tablosundan 5 saniyelik bir kayıt alın ve aynı araçlarla inceleyin. Ebeveyn bilgisi Windows'ta Toolhelp32 anlık görüntüsünden, Linux'ta /proc'tan okunur.</span></div>
            <button class="btn-line" id="live" ${this.busy ? 'disabled' : ''}>${this.busy ? 'Kayıt alınıyor…' : 'Kaydı başlat'}</button>
          </div>
        </section>
        ${cur ? `
        <aside class="cover">
          <div class="cover-no">${esc(cur.code)}</div>
          <h2>${esc(cur.title)}</h2>
          <p>${esc(cur.brief)}</p>
          <dl>
            <dt>Ana makine</dt><dd><code>${esc(cur.host)}</code></dd>
            <dt>Bildiren</dt><dd>${esc(cur.reportedBy)}</dd>
            <dt>Kayıt aralığı</dt><dd>${esc(cur.window)}</dd>
            <dt>Tür</dt><dd>${cur.isTraining ? 'Eğitim dosyası, yönlendirmeli' : 'Soruşturma dosyası'}</dd>
          </dl>
          <div class="stamp-line">
            <span class="confidential">${cur.isTraining ? 'EĞİTİM' : 'GİZLİ'}</span>
            <button class="btn-ink" id="open-case">Dosyayı aç</button>
          </div>
        </aside>` : ''}
      </div>`;

    this.el.querySelectorAll('tbody tr').forEach((tr) => {
      tr.onclick = () => { this.selected = tr.dataset.id; this.render(this.cases); };
      tr.ondblclick = () => this.handlers.onOpen(tr.dataset.id);
      tr.onkeydown = (e) => { if (e.key === 'Enter') this.handlers.onOpen(tr.dataset.id); };
    });
    this.el.querySelector('#open-case')?.addEventListener('click', () => this.handlers.onOpen(this.selected));
    this.el.querySelector('#live').onclick = async () => {
      this.busy = true;
      this.render(this.cases);
      await this.handlers.onLive();
      this.busy = false;
    };
  }
}
