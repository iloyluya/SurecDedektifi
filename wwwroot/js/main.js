// Uygulama denetleyicisi. Soruşturmanın tek doğru kaynağı sunucudur: her işlemden sonra
// soruşturma görünümü yeniden alınır ve pano, zaman çizelgesi, defter ve masa ondan çizilir.

import { api, esc, notice, store } from './util.js';
import { Board } from './board.js';
import { Timeline } from './timeline.js';
import { Desk } from './desk.js';
import { Notebook } from './notebook.js';
import { VerdictSheet } from './verdict.js';
import { Archive } from './archive.js';

const $ = (id) => document.getElementById(id);

const state = {
  inv: null,
  t: 0,
  selected: null,
  onlyFlagged: false,
};

const board = new Board($('board-svg'), {
  onSelect: (n) => inspect(n.aggregate ? n.samplePids[0] : n.pid),
  onToggle: () => renderBench(),
});

const timeline = new Timeline($('tl-svg'), $('event-pop'), {
  onTime: (t) => setTime(t),
  onTagEvent: (e) => addEvidence({ eventId: e.id }),
  onInspect: (pid) => inspect(pid),
});

const desk = new Desk($('desk'), {
  onClose: () => { desk.close(); state.selected = null; renderBench(); },
  onMark: (pid, mark) => act(() => api('POST', `/investigations/${state.inv.id}/marks`, { pid, mark })),
  onInspect: (pid) => inspect(pid),
  onTime: (t) => setTime(t),
  onRerender: () => renderBench(),
  onAnalyze: async (req) => {
    try {
      const res = await api('POST', `/investigations/${state.inv.id}/analyses`, req);
      await refresh();
      return res;
    } catch (err) {
      notice(err.message);
      return null;
    }
  },
  onSaveEvidence: (analysisId) => addEvidence({ analysisId }),
});

const notebook = new Notebook({
  onRerender: () => notebook.render(state.inv),
  onScan: () => act(() => api('POST', `/investigations/${state.inv.id}/scan`)),
  onInspect: (pid, preset) => inspect(pid, preset),
  onRemoveEvidence: (id) => act(() => api('DELETE', `/investigations/${state.inv.id}/evidence/${id}`)),
  onBriefRead: () => api('POST', `/investigations/${state.inv.id}/signals`, { key: 'brief-read' }).then(refresh).catch(() => {}),
});

const verdict = new VerdictSheet({
  onSubmit: async (body) => {
    try {
      await api('POST', `/investigations/${state.inv.id}/verdict`, body);
      await refresh();
      verdict.render(state.inv);
    } catch (err) {
      notice(err.message);
    }
  },
  onError: (m) => notice(m),
  onArchive: () => showArchive(),
});

const archive = new Archive($('archive'), {
  onOpen: (caseId) => openCase(() => api('POST', '/investigations', { caseId })),
  onLive: () => openCase(() => api('POST', '/investigations/live')),
});

// ------------------------------------------------------------------ akış

async function act(fn) {
  try {
    await fn();
    await refresh();
  } catch (err) {
    notice(err.message);
  }
}

async function refresh() {
  if (!state.inv) return;
  state.inv = await api('GET', `/investigations/${state.inv.id}`);
  renderAll();
}

async function openCase(loader) {
  try {
    const inv = await loader();
    loadInvestigation(inv);
  } catch (err) {
    notice(err.message);
  }
}

function loadInvestigation(inv) {
  state.inv = inv;
  state.t = Math.min(inv.case.samples - 1, Math.max(0, inv.case.incidentAt || inv.case.samples - 1));
  state.selected = null;
  desk.close();
  verdict.reset();
  notebook.briefSignalled = false;
  notebook.show('brief');
  board.setData(inv);
  store.set('sd.investigation', inv.id);
  $('archive').hidden = true;
  $('workspace').hidden = false;
  $('btn-verdict').hidden = false;
  renderAll();
}

async function showArchive() {
  state.inv = null;
  store.set('sd.investigation', null);
  $('workspace').hidden = true;
  $('archive').hidden = false;
  $('btn-verdict').hidden = true;
  $('docket-case').innerHTML = '<span>Açık dosya yok</span>';
  renderStages(-1);
  try {
    archive.render(await api('GET', '/cases'));
  } catch (err) {
    $('archive').innerHTML = `<p class="loading">Arşive ulaşılamadı: ${esc(err.message)}</p>`;
  }
}

async function inspect(pid, preset) {
  try {
    const dossier = await api('GET', `/investigations/${state.inv.id}/processes/${pid}`);
    state.selected = pid;
    desk.open(dossier, preset);
    await refresh();
  } catch (err) {
    notice(err.message);
  }
}

async function addEvidence(body) {
  try {
    const item = await api('POST', `/investigations/${state.inv.id}/evidence`, body);
    notice(`${item.id} delil defterine eklendi.`, 'ok');
    await refresh();
  } catch (err) {
    notice(err.message);
  }
}

function setTime(t) {
  state.t = t;
  renderBench();
}

// ------------------------------------------------------------------ çizim

function context() {
  const inv = state.inv;
  const pins = new Map();
  for (const e of inv.evidence) if (e.pid) pins.set(e.pid, (pins.get(e.pid) ?? 0) + 1);
  const tagged = new Set(inv.evidence.filter((e) => e.eventId).map((e) => e.eventId));
  let selectedNode = null;
  const walk = (n) => { if (!n.aggregate && n.pid === state.selected) selectedNode = n; n.children.forEach(walk); };
  inv.tree.forEach(walk);
  return {
    t: state.t,
    clocks: inv.case.clocks,
    selected: state.selected,
    selectedNode,
    marks: inv.marks,
    pins,
    hints: new Set((inv.scan ?? []).map((s) => s.pid)),
    onlyFlagged: state.onlyFlagged,
    taggedEvents: tagged,
    closed: !!inv.verdict,
  };
}

function renderAll() {
  const inv = state.inv;
  if (!inv) return;
  const c = inv.case;
  $('docket-case').innerHTML = `<code>${esc(c.code)}</code><strong>${esc(c.title)}</strong><span>${esc(c.host)}</span>`;
  const stage = inv.verdict ? 2 : inv.analyses.length || inv.inspected.length ? 1 : 0;
  renderStages(stage);
  notebook.render(inv);
  renderBench();
  if (verdict.dlg.open) verdict.render(inv);
}

function renderBench() {
  const inv = state.inv;
  if (!inv) return;
  const ctx = context();
  $('board-time').textContent = `Pano zamanı ${inv.case.clocks[state.t]} · örnek ${state.t}`;
  board.render(ctx);
  timeline.render(inv, ctx);
  desk.render(inv, ctx);
}

function renderStages(stage) {
  document.querySelectorAll('#stages li').forEach((li) => {
    const s = Number(li.dataset.stage);
    li.className = stage < 0 ? '' : s < stage ? 'done' : s === stage ? 'now' : '';
  });
}

// ------------------------------------------------------------------ denetimler

$('btn-archive').onclick = () => showArchive();
$('btn-verdict').onclick = () => state.inv && verdict.open(state.inv);
$('btn-verdict-2').onclick = () => state.inv && verdict.open(state.inv);
$('zoom-in').onclick = () => board.zoom(1 / 1.25);
$('zoom-out').onclick = () => board.zoom(1.25);
$('zoom-fit').onclick = () => board.fit();
$('only-flagged').onchange = (e) => { state.onlyFlagged = e.target.checked; board.needsFit = true; renderBench(); };
$('sys-metric').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  timeline.sysMetric = b.dataset.m;
  $('sys-metric').querySelectorAll('button').forEach((x) => x.setAttribute('aria-checked', String(x === b)));
  renderBench();
});
document.addEventListener('keydown', (e) => {
  if (!state.inv || document.querySelector('dialog[open]') || e.target.matches('input, textarea, select')) return;
  if (e.key === 'ArrowLeft') setTime(Math.max(0, state.t - 1));
  if (e.key === 'ArrowRight') setTime(Math.min(state.inv.case.samples - 1, state.t + 1));
  if (e.key === 'Escape' && desk.isOpen) { desk.close(); state.selected = null; renderBench(); }
});
let resizeTimer;
window.addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(renderBench, 120); });

// Açılış: yarım kalan soruşturmayı sürdür, yoksa arşivi göster. #dosya=<id> doğrudan bir vakayı açar.
(async () => {
  const direct = location.hash.match(/dosya=([\w-]+)/)?.[1];
  if (direct) {
    await openCase(() => api('POST', '/investigations', { caseId: direct }));
    const pid = Number(location.hash.match(/incele=(\d+)/)?.[1]);
    if (pid && state.inv) await inspect(pid);
    return;
  }
  const linked = location.hash.match(/sorusturma=(\w+)/)?.[1];
  const saved = linked ?? store.get('sd.investigation');
  if (saved) {
    try {
      loadInvestigation(await api('GET', `/investigations/${saved}`));
      const pid = Number(location.hash.match(/incele=(\d+)/)?.[1]);
      if (pid) await inspect(pid);
      if (location.hash.includes('rapor')) verdict.open(state.inv);
      return;
    } catch {
      store.set('sd.investigation', null);
    }
  }
  showArchive();
})();
