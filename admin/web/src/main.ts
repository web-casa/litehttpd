import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

// Apply saved theme synchronously before mount (zero inline script, strict CSP safe).
try {
  const saved = localStorage.getItem('litehttpd.theme');
  if (saved === 'light' || saved === 'dark') {
    document.documentElement.dataset.theme = saved;
  }
} catch {
  // Ignore storage access errors in restricted contexts.
}

const target = document.getElementById('app');
if (!target) {
  throw new Error('Missing #app mount target');
}

mount(App, { target });
