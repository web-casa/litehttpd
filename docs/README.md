# LiteHTTPD Documentation & Website (`docs/`)

Built with [Astro](https://astro.build/) and [Starlight](https://starlight.astro.build/), hosting both English (`/`) and Simplified Chinese (`/zh/`) documentation plus the interactive 8-concept brand logo preview (`/logo-preview`).

## Requirements

- **Node.js**: `>= 22.12` (tested on Node `24.x`)
- **Package manager**: `pnpm`

## Common Commands (run inside `docs/`)

```bash
pnpm install --frozen-lockfile   # Install dependencies
pnpm dev                         # Start local dev server (http://localhost:4321)
pnpm build                       # Production static build + Starlight link validation -> ./dist
pnpm preview                     # Preview built site locally
```

## Switching the Active Brand Logo

All 8 pure-SVG brand marks (`L1`–`L8`) live in `src/data/logos.mjs` and can be compared live at `/logo-preview`. To switch the active logo and regenerate `src/assets/logo-{light,dark}.svg` plus all `public/favicon.*`, `apple-touch-icon.png`, and `web-app-manifest-{192,512}x*.png` assets:

```bash
node scripts/export-logo-assets.mjs --id L7
```
