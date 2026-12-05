#!/usr/bin/env node
/**
 * Export full brand logo & favicon asset set from docs/src/data/logos.mjs.
 *
 * Usage (from repository root or docs/):
 *   node docs/scripts/export-logo-assets.mjs [--id L7]
 *   node scripts/export-logo-assets.mjs [--id L7]
 *
 * Outputs:
 *   - docs/src/assets/logo-light.svg
 *   - docs/src/assets/logo-dark.svg
 *   - docs/public/favicon.svg
 *   - docs/public/favicon-96x96.png
 *   - docs/public/apple-touch-icon.png (180x180)
 *   - docs/public/web-app-manifest-192x192.png (192x192)
 *   - docs/public/web-app-manifest-512x512.png (512x512)
 *   - docs/public/favicon.ico (valid ICO container wrapping 16x16 + 32x32 PNGs)
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { DEFAULT_LOGO_ID, getLogoById } from "../src/data/logos.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const docsRoot = path.resolve(__dirname, "..");

const require = createRequire(path.join(docsRoot, "package.json"));
const sharp = require("sharp");

function parseArgs(argv) {
  let id = DEFAULT_LOGO_ID;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--id") {
      if (!argv[i + 1]) {
        throw new Error("--id requires a logo ID (e.g. L1..L8)");
      }
      id = argv[i + 1].toUpperCase();
      i += 1;
    } else if (argv[i] === "-h" || argv[i] === "--help") {
      console.log("Usage: node docs/scripts/export-logo-assets.mjs [--id L1..L8]");
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${argv[i]}`);
    }
  }
  return { id };
}

/**
 * Wrap one or more PNG buffers into a valid Windows ICO binary container.
 * @param {{ size: number, png: Buffer }[]} images
 * @returns {Buffer}
 */
function buildIcoFromPngs(images) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type: 1 = ICO
  header.writeUInt16LE(images.length, 4);

  const dirSize = images.length * 16;
  const directory = Buffer.alloc(dirSize);
  let offset = 6 + dirSize;

  images.forEach((img, index) => {
    const base = index * 16;
    const dim = img.size >= 256 ? 0 : img.size;
    directory.writeUInt8(dim, base + 0); // width
    directory.writeUInt8(dim, base + 1); // height
    directory.writeUInt8(0, base + 2); // color palette
    directory.writeUInt8(0, base + 3); // reserved
    directory.writeUInt16LE(1, base + 4); // color planes
    directory.writeUInt16LE(32, base + 6); // bits per pixel
    directory.writeUInt32LE(img.png.length, base + 8); // bytes in image
    directory.writeUInt32LE(offset, base + 12); // offset
    offset += img.png.length;
  });

  return Buffer.concat([header, directory, ...images.map((i) => i.png)]);
}

async function renderPng(svgString, size) {
  const buf = await sharp(Buffer.from(svgString, "utf8"), { density: 384 })
    .resize(size, size, { fit: "contain", background: { r: 0, g: 0, b: 0, alpha: 0 } })
    .png({ compressionLevel: 9 })
    .toBuffer();
  const meta = await sharp(buf).metadata();
  if (meta.width !== size || meta.height !== size) {
    throw new Error(`Rendered PNG size mismatch: expected ${size}x${size}, got ${meta.width}x${meta.height}`);
  }
  return buf;
}

async function main() {
  const { id } = parseArgs(process.argv.slice(2));
  const logo = getLogoById(id);

  const assetsDir = path.join(docsRoot, "src", "assets");
  const publicDir = path.join(docsRoot, "public");
  fs.mkdirSync(assetsDir, { recursive: true });
  fs.mkdirSync(publicDir, { recursive: true });

  fs.writeFileSync(path.join(assetsDir, "logo-light.svg"), `${logo.lightSvg.trim()}\n`, "utf8");
  fs.writeFileSync(path.join(assetsDir, "logo-dark.svg"), `${logo.darkSvg.trim()}\n`, "utf8");
  fs.writeFileSync(path.join(publicDir, "favicon.svg"), `${logo.faviconSvg.trim()}\n`, "utf8");

  const [png16, png32, png96, png180, png192, png512] = await Promise.all([
    renderPng(logo.faviconSvg, 16),
    renderPng(logo.faviconSvg, 32),
    renderPng(logo.faviconSvg, 96),
    renderPng(logo.faviconSvg, 180),
    renderPng(logo.faviconSvg, 192),
    renderPng(logo.faviconSvg, 512),
  ]);

  fs.writeFileSync(path.join(publicDir, "favicon-96x96.png"), png96);
  fs.writeFileSync(path.join(publicDir, "apple-touch-icon.png"), png180);
  fs.writeFileSync(path.join(publicDir, "web-app-manifest-192x192.png"), png192);
  fs.writeFileSync(path.join(publicDir, "web-app-manifest-512x512.png"), png512);

  const icoBuf = buildIcoFromPngs([
    { size: 16, png: png16 },
    { size: 32, png: png32 },
  ]);
  // Verify ICO header magic and entry count
  if (icoBuf.readUInt16LE(0) !== 0 || icoBuf.readUInt16LE(2) !== 1 || icoBuf.readUInt16LE(4) !== 2) {
    throw new Error("Generated ICO header verification failed");
  }
  fs.writeFileSync(path.join(publicDir, "favicon.ico"), icoBuf);

  console.log(
    `OK: exported logo ${logo.id} (${logo.nameEn}) -> src/assets/logo-{light,dark}.svg + public/favicon.{svg,ico}, 96/180/192/512 PNGs`
  );
}

main().catch((err) => {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
});
