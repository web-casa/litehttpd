/**
 * LiteHTTPD Brand Logo Collection (16 pure-SVG marks across 2 curated batches)
 * - Active default: L7 (Swiss Grid L / 瑞士模数印章)
 * - Batch 2 (L9-L16): New studio-grade minimalist concepts
 * - Batch 1 (L1-L8): Original 8 concepts retained for comparison
 */

export const DEFAULT_LOGO_ID = "L14";

/**
 * @typedef {Object} LogoEntry
 * @property {string} id
 * @property {1 | 2} batch
 * @property {string} nameEn
 * @property {string} nameZh
 * @property {string} tagEn
 * @property {string} tagZh
 * @property {string} descEn
 * @property {string} descZh
 * @property {string} lightSvg
 * @property {string} darkSvg
 * @property {string} faviconSvg
 */

/** @type {LogoEntry[]} */
export const LOGOS = [
  /* ===================== BATCH 2: NEW 8 STUDIO CONCEPTS (L9-L16) ===================== */
  {
    id: "L9",
    batch: 2,
    nameEn: "Monolith Cut",
    nameZh: "负空间独石",
    tagEn: "Swiss · Negative Space",
    tagZh: "极简建筑 · 负空间",
    descEn:
      "A solid obsidian squircle cleanly incised with an architectural negative-space L and a precision emerald corner wedge.",
    descZh:
      "饱满墨黑独石方印中一刀切出极简建筑 L 负空间，右上嵌一粒精密翠绿方楔，极致克制。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#0E0E0E"/>
  <path fill-rule="evenodd" clip-rule="evenodd" d="M20 14H31V39H48V50H20V14Z" fill="#FFFFFF"/>
  <path d="M38 14H48V24L38 14Z" fill="#22C55E"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#F4F4F1"/>
  <path fill-rule="evenodd" clip-rule="evenodd" d="M20 14H31V39H48V50H20V14Z" fill="#0E0E0E"/>
  <path d="M38 14H48V24L38 14Z" fill="#16A34A"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#0E0E0E"/>
  <path d="M19 13H31V39H49V51H19V13Z" fill="#FFFFFF"/>
  <path d="M38 13H49V24L38 13Z" fill="#22C55E"/>
</svg>`,
  },
  {
    id: "L10",
    batch: 2,
    nameEn: "Optical Raster",
    nameZh: "光学等宽光栅",
    tagEn: "Kinetic · Swiss Print",
    tagZh: "瑞士光栅 · 动能韵律",
    descEn:
      "Precision horizontal raster bars stepped into a sculptural L silhouette, anchored by a single luminous emerald datum bar.",
    descZh:
      "以瑞士海报经典的等宽横向光栅错落拼出立体 L 轮廓，底部一条翠绿基准轨锚定视觉重心。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="15" fill="#F5F5F2" stroke="#0E0E0E" stroke-width="3.2"/>
  <rect x="15" y="14" width="14" height="6" rx="3" fill="#0E0E0E"/>
  <rect x="15" y="23.5" width="14" height="6" rx="3" fill="#0E0E0E"/>
  <rect x="15" y="33" width="22" height="6" rx="3" fill="#0E0E0E"/>
  <rect x="15" y="42.5" width="34" height="7" rx="3.5" fill="#16A34A"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="15" fill="#141615" stroke="#343C37" stroke-width="3"/>
  <rect x="15" y="14" width="14" height="6" rx="3" fill="#F4F4F1"/>
  <rect x="15" y="23.5" width="14" height="6" rx="3" fill="#F4F4F1"/>
  <rect x="15" y="33" width="22" height="6" rx="3" fill="#F4F4F1"/>
  <rect x="15" y="42.5" width="34" height="7" rx="3.5" fill="#22C55E"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="15" fill="#0E0E0E"/>
  <rect x="15" y="14" width="14" height="6" rx="3" fill="#FFFFFF"/>
  <rect x="15" y="24" width="14" height="6" rx="3" fill="#FFFFFF"/>
  <rect x="15" y="34" width="23" height="6" rx="3" fill="#FFFFFF"/>
  <rect x="15" y="44" width="34" height="7" rx="3.5" fill="#22C55E"/>
</svg>`,
  },
  {
    id: "L11",
    batch: 2,
    nameEn: "Ribbon Fold",
    nameZh: "丝带折纸 L",
    tagEn: "Tactile · Dimensional",
    tagZh: "立体折纸 · 现代感",
    descEn:
      "A continuous folded ribbon forming a sculpted L with crisp tonal depth — clean, unmistakable, and built for high-DPI displays.",
    descZh:
      "一笔折叠的立体丝带自然拐出雕塑感 L，以明暗切面呈现空间纵深，现代开源产品高级感拉满。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#0E0E0E"/>
  <path d="M18 16C18 13.8 19.8 12 22 12H30V38L18 48V16Z" fill="#FFFFFF"/>
  <path d="M18 48L30 38H46C48.2 38 50 39.8 50 42V48C50 50.2 48.2 52 46 52H22C19.8 52 18 50.2 18 48Z" fill="#22C55E"/>
  <path d="M18 48L30 38V52H22C19.8 52 18 50.2 18 48Z" fill="#15803D"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#161917" stroke="#2D3530" stroke-width="2"/>
  <path d="M18 16C18 13.8 19.8 12 22 12H30V38L18 48V16Z" fill="#F4F4F1"/>
  <path d="M18 48L30 38H46C48.2 38 50 39.8 50 42V48C50 50.2 48.2 52 46 52H22C19.8 52 18 50.2 18 48Z" fill="#4ADE80"/>
  <path d="M18 48L30 38V52H22C19.8 52 18 50.2 18 48Z" fill="#16A34A"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#0E0E0E"/>
  <path d="M17 15C17 12.8 18.8 11 21 11H30V38L17 49V15Z" fill="#FFFFFF"/>
  <path d="M17 49L30 38H47C49.2 38 51 39.8 51 42V49C51 51.2 49.2 53 47 53H21C18.8 53 17 51.2 17 49Z" fill="#22C55E"/>
  <path d="M17 49L30 38V53H21C18.8 53 17 51.2 17 49Z" fill="#15803D"/>
</svg>`,
  },
  {
    id: "L12",
    batch: 2,
    nameEn: "Dot-Matrix Nine",
    nameZh: "九点精密矩阵",
    tagEn: "Minimal · Iconic",
    tagZh: "极简点阵 · 规则中枢",
    descEn:
      "A 3x3 precision circular dot matrix where five ink dots form L, one vivid emerald core marks .htaccess, and three subtle anchors complete the grid.",
    descZh:
      "3×3 极简圆形点阵：五颗实心圆点构成 L，正中偏右一颗翠绿核心代表 .htaccess 引擎，三颗微淡锚点平衡呼吸感。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#FFFFFF" stroke="#E5E5E0" stroke-width="2"/>
  <circle cx="19" cy="19" r="5" fill="#0E0E0E"/>
  <circle cx="32" cy="19" r="3.2" fill="#D4D4CE"/>
  <circle cx="45" cy="19" r="5" fill="#16A34A"/>
  <circle cx="19" cy="32" r="5" fill="#0E0E0E"/>
  <circle cx="32" cy="32" r="3.2" fill="#D4D4CE"/>
  <circle cx="45" cy="32" r="3.2" fill="#D4D4CE"/>
  <circle cx="19" cy="45" r="5" fill="#0E0E0E"/>
  <circle cx="32" cy="45" r="5" fill="#0E0E0E"/>
  <circle cx="45" cy="45" r="5" fill="#0E0E0E"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#141615" stroke="#282E2A" stroke-width="2"/>
  <circle cx="19" cy="19" r="5" fill="#F4F4F1"/>
  <circle cx="32" cy="19" r="3.2" fill="#353D38"/>
  <circle cx="45" cy="19" r="5" fill="#22C55E"/>
  <circle cx="19" cy="32" r="5" fill="#F4F4F1"/>
  <circle cx="32" cy="32" r="3.2" fill="#353D38"/>
  <circle cx="45" cy="32" r="3.2" fill="#353D38"/>
  <circle cx="19" cy="45" r="5" fill="#F4F4F1"/>
  <circle cx="32" cy="45" r="5" fill="#F4F4F1"/>
  <circle cx="45" cy="45" r="5" fill="#F4F4F1"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#0E0E0E"/>
  <circle cx="18" cy="18" r="5.5" fill="#FFFFFF"/>
  <circle cx="46" cy="18" r="5.5" fill="#22C55E"/>
  <circle cx="18" cy="32" r="5.5" fill="#FFFFFF"/>
  <circle cx="18" cy="46" r="5.5" fill="#FFFFFF"/>
  <circle cx="32" cy="46" r="5.5" fill="#FFFFFF"/>
  <circle cx="46" cy="46" r="5.5" fill="#FFFFFF"/>
</svg>`,
  },
  {
    id: "L13",
    batch: 2,
    nameEn: "Berlin Stamp",
    nameZh: "柏林粗体印刻",
    tagEn: "Editorial · Bold",
    tagZh: "柏林海报 · 厂牌印章",
    descEn:
      "Heavy Swiss poster-weight geometric L paired with a contrasting pastel yellow-green pill badge — unmistakably inspired by Berlin graphic design studios.",
    descZh:
      "超粗海报字重几何 L 碰撞柔和鹅黄/翠绿胶囊块，高度呼应柏林独立设计厂牌的视觉记忆点。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#FFF0AF"/>
  <path d="M16 14H28V38H48V50H16V14Z" fill="#0E0E0E"/>
  <rect x="33" y="14" width="15" height="15" rx="7.5" fill="#16A34A"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#FFE36E"/>
  <path d="M16 14H28V38H48V50H16V14Z" fill="#0E0E0E"/>
  <rect x="33" y="14" width="15" height="15" rx="7.5" fill="#0F4D22"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#FFE36E"/>
  <path d="M15 13H28V38H49V51H15V13Z" fill="#0E0E0E"/>
  <rect x="33" y="13" width="16" height="16" rx="8" fill="#16A34A"/>
</svg>`,
  },
  {
    id: "L14",
    batch: 2,
    nameEn: "Twin Gate",
    nameZh: "双拱速门",
    tagEn: "Routing · Proxy",
    tagZh: "高速路由 · 网关通道",
    descEn:
      "Two interlocking curved architectural arches framing an implicit L-shaped fast lane for zero-overhead HTTP request routing.",
    descZh:
      "双圆角几何拱门错位咬合出高速通路与隐形 L，隐喻极低开销的 HTTP 请求路由与代理网关。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#0E0E0E"/>
  <path d="M16 15H27V39H48V50H22C18.7 50 16 47.3 16 44V15Z" fill="#FFFFFF"/>
  <path d="M33 34V24C33 19 37 15 42 15H48V25H43C42.4 25 42 25.4 42 26V34H33Z" fill="#22C55E"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#161A18" stroke="#2D3631" stroke-width="2"/>
  <path d="M16 15H27V39H48V50H22C18.7 50 16 47.3 16 44V15Z" fill="#F4F4F1"/>
  <path d="M33 34V24C33 19 37 15 42 15H48V25H43C42.4 25 42 25.4 42 26V34H33Z" fill="#4ADE80"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#0E0E0E"/>
  <path d="M15 14H27V39H49V51H21C17.7 51 15 48.3 15 45V14Z" fill="#FFFFFF"/>
  <path d="M33 34V23C33 18 37 14 42 14H49V25H43.5C42.7 25 42 25.7 42 26.5V34H33Z" fill="#22C55E"/>
</svg>`,
  },
  {
    id: "L15",
    batch: 2,
    nameEn: "Cornerstone Seal",
    nameZh: "无框基石角标",
    tagEn: "Open Form · Pure",
    tagZh: "无框呼吸 · 纯粹角尺",
    descEn:
      "An open, borderless architectural L-bracket cradling a single emerald sphere — effortless elegance on floating pill navbars.",
    descZh:
      "彻底摆脱外框束缚的开放式建筑角尺，怀抱一颗纯净翠绿圆珠，在悬浮黑岛与白底导航上极致轻盈。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M12 10H26V38H54V52H18C14.7 52 12 49.3 12 46V10Z" fill="#0E0E0E"/>
  <circle cx="44" cy="20" r="10" fill="#16A34A"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M12 10H26V38H54V52H18C14.7 52 12 49.3 12 46V10Z" fill="#FFFFFF"/>
  <circle cx="44" cy="20" r="10" fill="#4ADE80"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#FFFFFF"/>
  <path d="M13 11H26V38H51V51H18C15.2 51 13 48.8 13 46V11Z" fill="#0E0E0E"/>
  <circle cx="43" cy="21" r="9.5" fill="#16A34A"/>
</svg>`,
  },
  {
    id: "L16",
    batch: 2,
    nameEn: "Hex Prism",
    nameZh: "六边棱镜光圈",
    tagEn: "Crypto · Precision",
    tagZh: "密码学 · 精密棱镜",
    descEn:
      "An isometric hexagon housing a precision cut L-core and emerald facet, representing Ed25519 cryptography and optical throughput.",
    descZh:
      "精密等边六边形棱镜内嵌锐利 L 核心与翠绿折射面，象征 Ed25519 密码学与高速光学吞吐。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M32 4L56.2 18V46L32 60L7.8 46V18L32 4Z" fill="#0E0E0E"/>
  <path d="M32 4L56.2 18V32L32 18V4Z" fill="#16A34A"/>
  <path d="M22 20H31V37H44V45H22V20Z" fill="#FFFFFF"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M32 4L56.2 18V46L32 60L7.8 46V18L32 4Z" fill="#171C19" stroke="#36463C" stroke-width="2"/>
  <path d="M32 5.5L55 18.8V32L32 18.8V5.5Z" fill="#22C55E"/>
  <path d="M22 20H31V37H44V45H22V20Z" fill="#F4F4F1"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M32 3L57 17.5V46.5L32 61L7 46.5V17.5L32 3Z" fill="#0E0E0E"/>
  <path d="M32 3L57 17.5V32L32 17.5V3Z" fill="#16A34A"/>
  <path d="M21 20H31V37H45V46H21V20Z" fill="#FFFFFF"/>
</svg>`,
  },

  /* ===================== BATCH 1: ORIGINAL 8 CONCEPTS (L1-L8) ===================== */
  {
    id: "L7",
    batch: 1,
    nameEn: "Swiss Grid L",
    nameZh: "瑞士模数印章",
    tagEn: "Current Active",
    tagZh: "当前启用",
    descEn:
      "A 3x3 Swiss modular block grid forming a bold L monogram with a vivid emerald corner dot for .htaccess — crisp down to 16px.",
    descZh:
      "以 3×3 瑞士模数圆角块构筑沉稳厚重的 L 字标，右上角点缀翠绿圆点呼应 .htaccess 与平面秩序，缩至 16px 依然极其锐利。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#0E0E0E"/>
  <rect x="15" y="15" width="11" height="11" rx="3" fill="#FFFFFF"/>
  <rect x="15" y="28" width="11" height="11" rx="3" fill="#FFFFFF"/>
  <rect x="15" y="41" width="11" height="11" rx="3" fill="#FFFFFF"/>
  <rect x="28" y="41" width="11" height="11" rx="3" fill="#FFFFFF"/>
  <rect x="41" y="41" width="11" height="11" rx="3" fill="#22C55E"/>
  <circle cx="46.5" cy="20.5" r="5.5" fill="#4ADE80"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#F4F4F1"/>
  <rect x="15" y="15" width="11" height="11" rx="3" fill="#0E0E0E"/>
  <rect x="15" y="28" width="11" height="11" rx="3" fill="#0E0E0E"/>
  <rect x="15" y="41" width="11" height="11" rx="3" fill="#0E0E0E"/>
  <rect x="28" y="41" width="11" height="11" rx="3" fill="#0E0E0E"/>
  <rect x="41" y="41" width="11" height="11" rx="3" fill="#16A34A"/>
  <circle cx="46.5" cy="20.5" r="5.5" fill="#16A34A"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="15" fill="#0E0E0E"/>
  <rect x="14" y="14" width="12" height="12" rx="3" fill="#FFFFFF"/>
  <rect x="14" y="28" width="12" height="12" rx="3" fill="#FFFFFF"/>
  <rect x="14" y="42" width="12" height="12" rx="3" fill="#FFFFFF"/>
  <rect x="28" y="42" width="12" height="12" rx="3" fill="#FFFFFF"/>
  <rect x="42" y="42" width="12" height="12" rx="3" fill="#22C55E"/>
  <circle cx="48" cy="20" r="6" fill="#4ADE80"/>
</svg>`,
  },
  {
    id: "L1",
    batch: 1,
    nameEn: "Prism Bolt",
    nameZh: "棱镜闪电 L",
    tagEn: "Speed · Angular",
    tagZh: "极速 · 锐利切角",
    descEn:
      "Architectural L-monogram sliced by a 45-degree emerald light beam, signaling LiteSpeed velocity with clean geometry.",
    descZh:
      "建筑感粗体 L 字标嵌入 45° 翠绿光束斜切，兼具极速张力与开源基础设施的硬朗秩序。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#0E0E0E"/>
  <path d="M19 15H31V37L19 49V15Z" fill="#FFFFFF"/>
  <path d="M19 49L31 37H46V49H19Z" fill="#19A35A"/>
  <path d="M35 15H46L34 31H24L35 15Z" fill="#4ADE80"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#181C19" stroke="#2D3830" stroke-width="2"/>
  <path d="M19 15H31V37L19 49V15Z" fill="#F4F4F1"/>
  <path d="M19 49L31 37H46V49H19Z" fill="#22C55E"/>
  <path d="M35 15H46L34 31H24L35 15Z" fill="#86EFAC"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="15" fill="#0E0E0E"/>
  <path d="M17 13H30V37L17 51V13Z" fill="#FFFFFF"/>
  <path d="M17 51L30 37H48V51H17Z" fill="#19A35A"/>
  <path d="M36 13H48L34 31H23L36 13Z" fill="#4ADE80"/>
</svg>`,
  },
  {
    id: "L2",
    batch: 1,
    nameEn: "Dot Aperture",
    nameZh: "点阵门户 .ht",
    tagEn: "Editorial · .htaccess",
    tagZh: "编辑风 · .htaccess",
    descEn:
      "Berlin graphic studio minimalism: the iconic .htaccess leading dot paired with a bold geometric L portal frame.",
    descZh:
      "呼应柏林平面编辑风格：左侧标志性的 .htaccess 翠绿圆点与厚重几何 L 门框形成强烈视觉锚点。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#F4F4F1" stroke="#0E0E0E" stroke-width="3.5"/>
  <circle cx="20" cy="44" r="6.5" fill="#16A34A"/>
  <path d="M31 15H42V38H50V49H31V15Z" fill="#0E0E0E"/>
  <rect x="14" y="15" width="12" height="12" rx="3" fill="#0E0E0E"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#121513" stroke="#E4E4DF" stroke-width="3.5"/>
  <circle cx="20" cy="44" r="6.5" fill="#22C55E"/>
  <path d="M31 15H42V38H50V49H31V15Z" fill="#F4F4F1"/>
  <rect x="14" y="15" width="12" height="12" rx="3" fill="#F4F4F1"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="3" y="3" width="58" height="58" rx="14" fill="#F4F4F1" stroke="#0E0E0E" stroke-width="4"/>
  <circle cx="20" cy="44" r="7" fill="#16A34A"/>
  <path d="M31 14H43V38H51V50H31V14Z" fill="#0E0E0E"/>
  <rect x="13" y="14" width="13" height="13" rx="3" fill="#0E0E0E"/>
</svg>`,
  },
  {
    id: "L3",
    batch: 1,
    nameEn: "Dual-Track Layers",
    nameZh: "双轨叠层",
    tagEn: "Architecture",
    tagZh: "双轨架构",
    descEn:
      "Two precision-angled parallel blades interlocking into an abstract L, symbolizing the C11 LSIAPI + pure-std Rust hybrid core.",
    descZh:
      "两片精密倾角平行棱片交错叠合为抽象 L，隐喻 C11 LSIAPI 热路径与纯 std Rust 安全内核的双轨架构。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#0E0E0E"/>
  <path d="M22 14H35L26 42H13L22 14Z" fill="#FFFFFF"/>
  <path d="M31 28H51L46 42H26L31 28Z" fill="#19A35A"/>
  <path d="M24 44H50L47 52H21L24 44Z" fill="#4ADE80"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#171C19" stroke="#2D3831" stroke-width="2"/>
  <path d="M22 14H35L26 42H13L22 14Z" fill="#F4F4F1"/>
  <path d="M31 28H51L46 42H26L31 28Z" fill="#22C55E"/>
  <path d="M24 44H50L47 52H21L24 44Z" fill="#86EFAC"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="15" fill="#0E0E0E"/>
  <path d="M22 12H36L26 42H12L22 12Z" fill="#FFFFFF"/>
  <path d="M31 27H52L47 42H26L31 27Z" fill="#19A35A"/>
  <path d="M23 44H51L48 53H20L23 44Z" fill="#4ADE80"/>
</svg>`,
  },
  {
    id: "L4",
    batch: 1,
    nameEn: "Aperture Shield",
    nameZh: "折光几何盾",
    tagEn: "Edge Defense",
    tagZh: "边缘防御",
    descEn:
      "A faceted geometric hexagon-shield carved with a negative-space L, highlighting 5D BotChallenge, ALTCHA, and RFC 9421 verification.",
    descZh:
      "六边折纸几何盾以负空间精准刻画锋利 L，突出 5D 原生边缘防御与 RFC 9421 密码学验签。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M32 4L56 14V34C56 47 45.5 56 32 60C18.5 56 8 47 8 34V14L32 4Z" fill="#0E0E0E"/>
  <path d="M32 4L56 14V34C56 47 45.5 56 32 60V4Z" fill="#18261E"/>
  <path d="M22 18H31V37H44V46H22V18Z" fill="#FFFFFF"/>
  <rect x="35" y="18" width="9" height="9" rx="2.5" fill="#22C55E"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M32 4L56 14V34C56 47 45.5 56 32 60C18.5 56 8 47 8 34V14L32 4Z" fill="#17241D" stroke="#22C55E" stroke-width="2.5"/>
  <path d="M22 18H31V37H44V46H22V18Z" fill="#F4F4F1"/>
  <rect x="35" y="18" width="9" height="9" rx="2.5" fill="#4ADE80"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M32 3L57 13.5V34C57 47.5 46 57 32 61C18 57 7 47.5 7 34V13.5L32 3Z" fill="#0E0E0E"/>
  <path d="M21 17H31V37H45V47H21V17Z" fill="#FFFFFF"/>
  <rect x="35" y="17" width="10" height="10" rx="2.5" fill="#22C55E"/>
</svg>`,
  },
  {
    id: "L5",
    batch: 1,
    nameEn: "Terminal Slash",
    nameZh: "终端光束框",
    tagEn: "Developer · CLI",
    tagZh: "极客终端",
    descEn:
      "Prompt chevron and baseline rule fused inside a tactile rounded frame, tailored for developers living in SSH and CI pipelines.",
    descZh:
      "将命令行提示符与底线融于圆角微框之中，极具工程终端质感，在 GitHub 仓库下辨识度极高。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#0E0E0E"/>
  <path d="M16 18L30 31L16 44" stroke="#4ADE80" stroke-width="7.5" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M32 44H49" stroke="#FFFFFF" stroke-width="7.5" stroke-linecap="round"/>
  <circle cx="46" cy="20" r="4.5" fill="#19A35A"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#161B18" stroke="#2F3B33" stroke-width="2"/>
  <path d="M16 18L30 31L16 44" stroke="#4ADE80" stroke-width="7.5" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M32 44H49" stroke="#F4F4F1" stroke-width="7.5" stroke-linecap="round"/>
  <circle cx="46" cy="20" r="4.5" fill="#22C55E"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="15" fill="#0E0E0E"/>
  <path d="M15 17L30 31L15 45" stroke="#4ADE80" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M32 45H50" stroke="#FFFFFF" stroke-width="8" stroke-linecap="round"/>
  <circle cx="47" cy="19" r="5" fill="#19A35A"/>
</svg>`,
  },
  {
    id: "L6",
    batch: 1,
    nameEn: "Velocity Pulse",
    nameZh: "动能脉冲轨",
    tagEn: "Low Overhead",
    tagZh: "高吞吐滑轨",
    descEn:
      "Three asymmetric pill tracks cascading into a dynamic L silhouette, visualizing high-RPS pipelining and sub-1% overhead.",
    descZh:
      "三条错落不等长的圆头滑轨顺势排布成动感 L 轮廓，直观传递高 RPS 并发流与超低解析开销。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#DCF4E7"/>
  <rect x="15" y="14" width="11" height="36" rx="5.5" fill="#0E0E0E"/>
  <rect x="30" y="24" width="11" height="26" rx="5.5" fill="#16A34A"/>
  <rect x="15" y="39" width="35" height="11" rx="5.5" fill="#0E0E0E"/>
  <circle cx="44.5" cy="19.5" r="5.5" fill="#16A34A"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#13261C" stroke="#254A36" stroke-width="2"/>
  <rect x="15" y="14" width="11" height="36" rx="5.5" fill="#F4F4F1"/>
  <rect x="30" y="24" width="11" height="26" rx="5.5" fill="#22C55E"/>
  <rect x="15" y="39" width="35" height="11" rx="5.5" fill="#F4F4F1"/>
  <circle cx="44.5" cy="19.5" r="5.5" fill="#4ADE80"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="15" fill="#DCF4E7"/>
  <rect x="14" y="13" width="12" height="38" rx="6" fill="#0E0E0E"/>
  <rect x="30" y="24" width="11" height="27" rx="5.5" fill="#16A34A"/>
  <rect x="14" y="39" width="37" height="12" rx="6" fill="#0E0E0E"/>
  <circle cx="45" cy="19" r="6" fill="#16A34A"/>
</svg>`,
  },
  {
    id: "L8",
    batch: 1,
    nameEn: "Kinetic Spark",
    nameZh: "光学星芒",
    tagEn: "Luminous",
    tagZh: "光学聚焦",
    descEn:
      "A clean squircle emblem pairing a precision optical four-point spark with a solid L base — refined modern open-source aesthetic.",
    descZh:
      "圆润 squircle 徽章内以精密四角光学星芒搭配稳固 L 基座，兼具现代开源基础设施的克制与高识别度。",
    lightSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#0F4D22"/>
  <path d="M18 16H27V39H46V48H18V16Z" fill="#FFFFFF"/>
  <path d="M41 13C41.8 19.2 44.8 22.2 51 23C44.8 23.8 41.8 26.8 41 33C40.2 26.8 37.2 23.8 31 23C37.2 22.2 40.2 19.2 41 13Z" fill="#FFE36E"/>
</svg>`,
    darkSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#16A34A"/>
  <path d="M18 16H27V39H46V48H18V16Z" fill="#0E0E0E"/>
  <path d="M41 13C41.8 19.2 44.8 22.2 51 23C44.8 23.8 41.8 26.8 41 33C40.2 26.8 37.2 23.8 31 23C37.2 22.2 40.2 19.2 41 13Z" fill="#FFF0AF"/>
</svg>`,
    faviconSvg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="2" y="2" width="60" height="60" rx="16" fill="#0F4D22"/>
  <path d="M17 15H27V39H47V49H17V15Z" fill="#FFFFFF"/>
  <path d="M41 11C42 18.2 45 21.2 52 22C45 22.8 42 25.8 41 33C40 25.8 37 22.8 30 22C37 21.2 40 18.2 41 11Z" fill="#FFE36E"/>
</svg>`,
  },
];

/**
 * Look up a logo entry by ID.
 * @param {string} id
 * @returns {LogoEntry}
 */
export function getLogoById(id) {
  const found = LOGOS.find((item) => item.id === id);
  if (!found) {
    throw new Error(
      `Unknown logo ID "${id}". Valid IDs: ${LOGOS.map((l) => l.id).join(", ")}`
    );
  }
  return found;
}
