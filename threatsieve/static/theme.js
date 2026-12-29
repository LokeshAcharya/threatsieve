// Loaded in <head> without "defer", so a saved theme applies before the first paint.
try {
  const t = localStorage.getItem('threatsieve-theme');
  if (t) document.documentElement.dataset.theme = t;
} catch (e) {}
