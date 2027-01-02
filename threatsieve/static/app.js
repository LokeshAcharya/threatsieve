// Page behaviour for every page. Loaded with "defer", so the page is parsed when it runs.
{
  const go = {o: '/', d: '/brief', i: '/indicators', c: '/cases', w: '/watchlist', p: '/products', r: '/reports', f: '/feeds', s: '/settings', k: '/kev', b: '/exports'};
  let gAt = 0;
  document.addEventListener('keydown', e => {
    const t = e.target.tagName;
    const typing = t === 'INPUT' || t === 'TEXTAREA' || t === 'SELECT' || e.target.isContentEditable;
    if (e.key === 'Escape') { document.body.classList.remove('menu-open'); document.querySelectorAll('details.menu[open]').forEach(d => d.open = false); }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === '/') { e.preventDefault(); document.getElementById('q').focus(); }
    else if (e.key === '?') { document.getElementById('keys').showModal(); }
    else if (e.key === 'g') { gAt = Date.now(); }
    else if (gAt && Date.now() - gAt < 1200 && go[e.key]) { location.href = go[e.key]; gAt = 0; }
  });
  // close an open dropdown when clicking elsewhere
  document.addEventListener('click', e => {
    document.querySelectorAll('details.menu[open]').forEach(d => { if (!d.contains(e.target)) d.open = false; });
  });
  // investigation trail: the last indicators you opened (kept in this browser only)
  try {
    const KEY = 'threatsieve-recent', m = location.pathname.match(/^\/i\/([a-z0-9]+)\/(.+)$/);
    let r = JSON.parse(localStorage.getItem(KEY) || '[]');
    if (m) {
      const item = {p: location.pathname, v: decodeURIComponent(m[2])};
      r = [item, ...r.filter(x => x.p !== item.p)].slice(0, 6);
      localStorage.setItem(KEY, JSON.stringify(r));
    }
    const box = document.getElementById('recent'), shown = r.filter(x => x.p !== location.pathname).slice(0, 5);
    if (shown.length) {
      document.getElementById('recent-h').hidden = false;
      for (const x of shown) { const a = document.createElement('a'); a.href = x.p; a.textContent = x.v; a.title = x.v; box.appendChild(a); }
    }
  } catch (e) {}
  const order = ['', 'light', 'dark'], names = {'': 'follow system', light: 'light', dark: 'dark'};
  const tb = document.getElementById('theme');
  const show = () => { const t = document.documentElement.dataset.theme || ''; tb.title = 'Theme: ' + names[t]; };
  tb.addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme || '';
    const next = order[(order.indexOf(cur) + 1) % 3];
    if (next) { document.documentElement.dataset.theme = next; localStorage.setItem('threatsieve-theme', next); }
    else { delete document.documentElement.dataset.theme; localStorage.removeItem('threatsieve-theme'); }
    show();
  });
  show();
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-copy]');
    if (!b) return;
    navigator.clipboard.writeText(b.dataset.copy).then(() => { const o = b.textContent; b.textContent = 'Copied'; setTimeout(() => b.textContent = o, 1200); });
  });
  // small behaviours set in the templates by id or data-* (the Content-Security-Policy allows no on...= attributes)
  document.getElementById('menu').addEventListener('click', () => document.body.classList.toggle('menu-open'));
  document.querySelectorAll('[data-print]').forEach(b => b.addEventListener('click', () => print()));
  document.getElementById('keys-open').addEventListener('click', () => document.getElementById('keys').showModal());
  document.addEventListener('submit', e => {
    if (e.target.dataset.confirm && !confirm(e.target.dataset.confirm)) e.preventDefault();
  });
  document.addEventListener('change', e => { if (e.target.matches('[data-autosubmit]')) e.target.form.submit(); });
}

// Indicator page: reload after a lookup changed the score; list and graph views of the relations.
{
  document.body.addEventListener('scoreChanged', () => { setTimeout(() => location.reload(), 400); });
  const tabs = document.querySelectorAll('#relations [data-view]');
  const show = v => {
    tabs.forEach(t => { const on = t.dataset.view === v; t.classList.toggle('on', on); t.setAttribute('aria-selected', on); });
    document.querySelectorAll('#relations [data-pane]').forEach(p => p.hidden = p.dataset.pane !== v);
  };
  tabs.forEach(t => t.addEventListener('click', e => { e.preventDefault(); show(t.dataset.view); localStorage.setItem('threatsieve-rel', t.dataset.view); }));
  if (tabs.length) show(location.hash === '#graph' ? 'graph' : (localStorage.getItem('threatsieve-rel') || 'list'));
}
