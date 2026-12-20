<script lang="ts">
  import { appState } from '../state.svelte';
  import Icon from './Icon.svelte';
</script>

{#if appState.toasts.length > 0}
  <div class="toast-stack" role="status" aria-live="polite">
    {#each appState.toasts as toast (toast.id)}
      <div class={['toast', `toast-${toast.kind}`]}>
        <span class={['toast-dot', `dot-${toast.kind}`]} aria-hidden="true"></span>
        <span class="toast-text">{toast.text}</span>
        <button
          type="button"
          class="toast-close"
          aria-label={appState.t.common.close}
          onclick={() => appState.dismissToast(toast.id)}
        >
          <Icon name="x" size={14} />
        </button>
      </div>
    {/each}
  </div>
{/if}

<style>
  .toast-stack {
    position: fixed;
    right: 20px;
    bottom: 20px;
    z-index: 80;
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-width: min(400px, calc(100vw - 32px));
    pointer-events: none;
  }

  .toast {
    pointer-events: auto;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 14px;
    border-radius: var(--radius-sm);
    background: var(--ink);
    color: var(--bg);
    box-shadow: var(--shadow-float);
    font-size: 13.5px;
    line-height: 1.4;
    animation: toast-in 160ms ease;
  }

  .toast-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    flex-shrink: 0;
  }

  .dot-ok {
    background: var(--accent);
  }

  .dot-warn {
    background: var(--amber);
  }

  .dot-err {
    background: var(--red);
  }

  .dot-info {
    background: var(--info);
  }

  .toast-text {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .toast-close {
    background: transparent;
    border: none;
    color: inherit;
    opacity: 0.7;
    padding: 2px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .toast-close:hover {
    opacity: 1;
  }

  @keyframes toast-in {
    from {
      opacity: 0;
      transform: translateY(8px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }
</style>
