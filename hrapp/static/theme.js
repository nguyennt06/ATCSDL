(() => {
  const root = document.documentElement;
  const preferenceKey = 'an-viet-theme';

  function initialTheme() {
    try {
      const saved = localStorage.getItem(preferenceKey);
      if (saved === 'light' || saved === 'dark') return saved;
    } catch (_) {
      // Keep the page usable when browser storage is disabled.
    }
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function setTheme(theme, save = false) {
    const dark = theme === 'dark';
    root.dataset.theme = dark ? 'dark' : 'light';
    if (save) {
      try {
        localStorage.setItem(preferenceKey, root.dataset.theme);
      } catch (_) {
        // The current page still switches even when the preference cannot be saved.
      }
    }

    const button = document.querySelector('[data-theme-toggle]');
    if (button) {
      const nextLabel = dark ? 'Chuyển sang giao diện sáng' : 'Chuyển sang giao diện tối';
      button.setAttribute('aria-pressed', String(dark));
      button.setAttribute('aria-label', nextLabel);
      const label = button.querySelector('.theme-label');
      if (label) label.textContent = dark ? 'Giao diện sáng' : 'Giao diện tối';
    }
  }

  const selectedTheme = initialTheme();
  setTheme(selectedTheme);

  function attachToggle() {
    const button = document.querySelector('[data-theme-toggle]');
    if (!button) return;
    setTheme(root.dataset.theme);
    button.addEventListener('click', () => {
      setTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', attachToggle, { once: true });
  } else {
    attachToggle();
  }
})();
