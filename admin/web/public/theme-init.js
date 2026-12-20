// Runs synchronously before first paint (same-origin classic script, strict CSP safe).
(function () {
  try {
    var mode = localStorage.getItem('litehttpd.themeMode');
    if (mode !== 'system' && mode !== 'light' && mode !== 'dark') {
      var legacy = localStorage.getItem('litehttpd.theme');
      mode = legacy === 'light' || legacy === 'dark' ? legacy : 'system';
    }
    var prefersDark =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
    var resolved = mode === 'system' ? (prefersDark ? 'dark' : 'light') : mode;
    document.documentElement.dataset.theme = resolved;
  } catch (_err) {
    document.documentElement.dataset.theme = 'light';
  }
})();
