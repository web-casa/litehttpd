<script lang="ts">
  import { appState } from '../state.svelte';
  import Icon from './Icon.svelte';
</script>

{#if appState.toasts.length > 0}
  <div class="toast-stack" role="status" aria-live="polite">
    {#each appState.toasts as toast (toast.id)}
      <div class={['toast', `toast-${toast.kind}`]}>
        <span class="toast-icon">
          {#if toast.kind === 'ok'}
            <Icon name="check" size={14} />
          {:else}
            <Icon name="alert" size={14} />
          {/if}
        </span>
        <span class="toast-text">{toast.text}</span>
        <button
          type="button"
          class="toast-close"
          aria-label={appState.t.common.close}
          onclick={() => appState.dismissToast(toast.id)}
        >
          <Icon name="close" size={13} />
        </button>
      </div>
    {/each}
  </div>
{/if}

<style>
  .toast-stack {
    position: fixed;
    right: 16px;
    bottom: 16px;
    z-index: 80;
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-width: min(420px, calc(100vw - 32px));
  }

  .toast {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    font-size: 12.5px;
    color: var(--text-primary);
  }

  .toast-ok {
    border-left: 3px solid var(--ok);
  }
  .toast-ok .toast-icon {
    color: var(--ok);
  }
  .toast-err {
    border-left: 3px solid var(--err);
  }
  .toast-err .toast-icon {
    color: var(--err);
  }
  .toast-warn {
    border-left: 3px solid var(--warn);
  }
  .toast-warn .toast-icon {
    color: var(--warn);
  }
  .toast-info {
    border-left: 3px solid var(--accent);
  }
  .toast-info .toast-icon {
    color: var(--accent);
  }

  .toast-text {
    flex: 1;
    word-break: break-word;
  }

  .toast-close {
    background: transparent;
    border: none;
    color: var(--text-muted);
    padding: 2px;
    display: inline-flex;
    align-items: center;
  }

  .toast-close:hover {
    color: var(--text-primary);
  }
</style>
