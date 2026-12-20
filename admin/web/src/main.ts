import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

// Fallback sync theme resolution in case theme-init.js was skipped in dev or restricted contexts.
try {
  const savedMode = localStorage.getItem('litehttpd.themeMode');
  const legacy = localStorage.getItem('litehttpd.theme');
  const mode =
    savedMode === 'system' || savedMode === 'light' || savedMode === 'dark'
      ? savedMode
      : legacy === 'light' || legacy === 'dark'
        ? legacy
        : 'system';
  const prefersDark =
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme =
    mode === 'system' ? (prefersDark ? 'dark' : 'light') : mode;
} catch {
  // Ignore storage access errors in restricted contexts.
}

const target = document.getElementById('app');
if (!target) {
  throw new Error('Missing #app mount target');
}

mount(App, { target });
