<script lang="ts">
  let {
    size = 28,
  }: {
    size?: number;
  } = $props();
</script>

<svg
  class="l14-logo"
  width={size}
  height={size}
  viewBox="0 0 64 64"
  fill="none"
  aria-hidden="true"
>
  <rect class="logo-bg" x="3" y="3" width="58" height="58" rx="15" />
  <path class="logo-l" d="M15 14H27V39H49V51H21C17.7 51 15 48.3 15 45V14Z" />
  <path class="logo-accent" d="M33 34V23C33 18 37 14 42 14H49V25H43.5C42.7 25 42 25.7 42 26.5V34H33Z" />
</svg>

<style>
  .l14-logo {
    display: block;
    flex-shrink: 0;
  }

  .logo-bg {
    fill: var(--logo-bg);
    stroke: var(--logo-stroke);
    stroke-width: 2;
  }

  .logo-l {
    fill: var(--logo-l);
  }

  .logo-accent {
    fill: var(--logo-accent);
  }
</style>
