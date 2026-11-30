import type { TenantBranding } from '../db/schema.js';
import { DARK_TOKENS, LIGHT_TOKENS } from '../views/assets.js';

/** Every customizable option, with its allowed values. The first value is the default. */
export const OPTIONS = {
  bgStyle: ['soft', 'solid', 'gradient', 'image'],
  layout: ['center', 'left', 'right'],
  cardRadius: ['medium', 'none', 'small', 'large'],
  buttonRadius: ['rounded', 'square', 'pill'],
  shadow: ['soft', 'none', 'strong'],
  logoSize: ['md', 'sm', 'lg'],
  font: ['system', 'humanist', 'geometric', 'serif', 'rounded', 'mono'],
  colorScheme: ['auto', 'light', 'dark'],
  topBar: ['light', 'dark', 'brand'],
} as const;
export type OptionKey = keyof typeof OPTIONS;

export const LABELS: { [K in OptionKey]: Record<(typeof OPTIONS)[K][number], string> } = {
  bgStyle: { soft: 'Plain (default)', solid: 'Solid color', gradient: 'Gradient', image: 'Image' },
  layout: { center: 'Centered', left: 'Left', right: 'Right' },
  cardRadius: { medium: 'Rounded', none: 'Sharp', small: 'Slightly rounded', large: 'Very rounded' },
  buttonRadius: { rounded: 'Rounded', square: 'Square', pill: 'Pill' },
  shadow: { soft: 'Soft', none: 'None (flat)', strong: 'Strong' },
  logoSize: { md: 'Medium', sm: 'Small', lg: 'Large' },
  font: { system: 'System (Inter)', humanist: 'Humanist sans', geometric: 'Geometric sans', serif: 'Serif', rounded: 'Rounded', mono: 'Monospace' },
  colorScheme: { auto: 'Follow the device', light: 'Always light', dark: 'Always dark' },
  topBar: { light: 'Light (default)', dark: 'Dark', brand: 'Brand color' },
};

export const DEFAULT_COLORS = { primaryColor: '#1f5fc8', pageColor: '#f4f5f7', gradientColor: '#dbe7fb', cardColor: '#ffffff' } as const;
export type ColorKey = keyof typeof DEFAULT_COLORS;

export const TEXT_LIMITS = {
  headline: 60,
  subheadline: 80,
  buttonLabel: 30,
  message: 300,
  footerText: 80,
  helpLabel: 40,
  dashboardTitle: 60,
  dashboardMessage: 200,
} as const;
export type TextKey = keyof typeof TEXT_LIMITS;
export const LINK_KEYS = ['helpUrl', 'privacyUrl', 'termsUrl'] as const;
export type LinkKey = (typeof LINK_KEYS)[number];

export const FONT_STACKS: Record<(typeof OPTIONS)['font'][number], string> = {
  system: 'Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif',
  humanist: '"Segoe UI","Helvetica Neue",Helvetica,Arial,sans-serif',
  geometric: 'Avenir,"Avenir Next",Montserrat,"Century Gothic",Futura,sans-serif',
  serif: 'Charter,"Bitstream Charter","Sitka Text",Cambria,Georgia,serif',
  rounded: 'ui-rounded,"SF Pro Rounded","Hiragino Maru Gothic ProN",Quicksand,Comfortaa,"Arial Rounded MT Bold",Calibri,sans-serif',
  mono: 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace',
};
const CARD_RADIUS = { none: '0', small: '4px', medium: '8px', large: '20px' };
const BUTTON_RADIUS = { square: '2px', rounded: '8px', pill: '999px' };
const SHADOW = { none: 'none', soft: 'var(--shadow-lg)', strong: '0 24px 64px rgba(0,0,0,.28)' };
const LOGO = { sm: ['32px', '140px'], md: ['56px', '220px'], lg: ['84px', '300px'] };

/** One-click themes; applied in the browser by filling the form. */
export const PRESETS: { name: string; values: Partial<Record<string, string>> }[] = [
  { name: 'Gatekeep', values: { primaryColor: '#1f5fc8', bgStyle: 'soft', pageColor: '#f4f5f7', gradientColor: '#dbe7fb', cardColor: '#ffffff', cardRadius: 'medium', buttonRadius: 'rounded', shadow: 'soft', font: 'system', layout: 'center', colorScheme: 'auto', topBar: 'light' } },
  { name: 'Midnight', values: { primaryColor: '#8b5cf6', bgStyle: 'gradient', pageColor: '#0b1020', gradientColor: '#312e81', cardColor: '#111827', cardRadius: 'large', buttonRadius: 'pill', shadow: 'strong', font: 'geometric', layout: 'center', colorScheme: 'dark', topBar: 'light' } },
  { name: 'Ocean', values: { primaryColor: '#0284c7', bgStyle: 'gradient', pageColor: '#e0f2fe', gradientColor: '#a5f3fc', cardColor: '#ffffff', cardRadius: 'large', buttonRadius: 'rounded', shadow: 'soft', font: 'system', layout: 'center', colorScheme: 'light', topBar: 'brand' } },
  { name: 'Forest', values: { primaryColor: '#15803d', bgStyle: 'solid', pageColor: '#ecfdf3', gradientColor: '#bbf7d0', cardColor: '#ffffff', cardRadius: 'small', buttonRadius: 'square', shadow: 'soft', font: 'humanist', layout: 'center', colorScheme: 'light', topBar: 'light' } },
  { name: 'Sunset', values: { primaryColor: '#e11d48', bgStyle: 'gradient', pageColor: '#fff1f2', gradientColor: '#fed7aa', cardColor: '#ffffff', cardRadius: 'large', buttonRadius: 'pill', shadow: 'strong', font: 'geometric', layout: 'center', colorScheme: 'light', topBar: 'brand' } },
  { name: 'Corporate', values: { primaryColor: '#1e3a8a', bgStyle: 'solid', pageColor: '#eef2f7', gradientColor: '#dbeafe', cardColor: '#ffffff', cardRadius: 'small', buttonRadius: 'square', shadow: 'none', font: 'humanist', layout: 'left', colorScheme: 'light', topBar: 'dark' } },
  { name: 'Minimal', values: { primaryColor: '#111827', bgStyle: 'solid', pageColor: '#ffffff', gradientColor: '#f3f4f6', cardColor: '#ffffff', cardRadius: 'none', buttonRadius: 'square', shadow: 'none', font: 'system', layout: 'center', colorScheme: 'light', topBar: 'light' } },
];

export const HEX_COLOR = /^#[0-9a-f]{6}$/i;
export const opt = <K extends OptionKey>(b: TenantBranding, k: K): (typeof OPTIONS)[K][number] => {
  const v = (b as Record<string, unknown>)[k];
  return ((OPTIONS[k] as readonly string[]).includes(v as string) ? v : OPTIONS[k][0]) as (typeof OPTIONS)[K][number];
};
export const color = (b: TenantBranding, k: ColorKey) => {
  const v = (b as Record<string, unknown>)[k];
  return typeof v === 'string' && HEX_COLOR.test(v) ? v.toLowerCase() : DEFAULT_COLORS[k];
};

export const luminance = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
};
const isDark = (hex: string) => luminance(hex) < 0.35;

/** CSS string literal: escape everything but plain characters so admin text can't break out. */
const cssString = (s: string) => `"${[...s].map((ch) => (/[A-Za-z0-9 .,!?:@()'-]/.test(ch) ? ch : `\\${ch.codePointAt(0)!.toString(16)} `)).join('')}"`;

const ASSET_URL = /^\/t\/[a-z0-9-]+\/brand\/(logo|icon|background)\?v=[a-f0-9]+$/;
export const assetUrl = (u: string | undefined) => (u && ASSET_URL.test(u) ? u : null);

/** The <style>/<link> injected into every org page. Every value is validated or comes from a fixed table. */
export function brandHead(b: TenantBranding | null | undefined): string {
  if (!b || Object.keys(b).length === 0) return '';
  const css: string[] = [];
  const scheme = opt(b, 'colorScheme');
  if (scheme === 'light') css.push(`:root{color-scheme:light}@media (prefers-color-scheme:dark){:root{${LIGHT_TOKENS}}}`);
  if (scheme === 'dark') css.push(`:root{${DARK_TOKENS}color-scheme:dark}`);

  // Brand color (light and dark variants; a forced scheme uses just one).
  if (b.primaryColor && HEX_COLOR.test(b.primaryColor)) {
    const c = b.primaryColor;
    const lightVars = `--accent:${c};--accent-hover:color-mix(in srgb,${c} 85%,#000);--accent-soft:color-mix(in srgb,${c} 12%,var(--surface));--accent-text:${luminance(c) > 0.45 ? '#111418' : '#ffffff'}`;
    const darkVars = `--accent:color-mix(in srgb,${c} 70%,#fff);--accent-hover:color-mix(in srgb,${c} 55%,#fff);--accent-soft:color-mix(in srgb,${c} 22%,var(--surface));--accent-text:#0e1014`;
    if (scheme === 'dark') css.push(`:root{${darkVars}}`);
    else if (scheme === 'light') css.push(`:root{${lightVars}}`);
    else css.push(`:root{${lightVars}}@media (prefers-color-scheme:dark){:root{${darkVars}}}`);
  }

  const font = opt(b, 'font');
  if (font !== 'system') css.push(`body{font-family:${FONT_STACKS[font]}}`);
  const btn = opt(b, 'buttonRadius');
  if (btn !== 'rounded') css.push(`button,.btn,.bp-btn{border-radius:${BUTTON_RADIUS[btn]}}`);

  const top = opt(b, 'topBar');
  if (top === 'brand') css.push(`.gk-top{background:var(--accent);--top-text:var(--accent-text);--top-muted:color-mix(in srgb,var(--accent-text) 70%,transparent)}.gk-top .gk-org-tag{color:var(--top-muted)}.gk-top .gk-sep{background:rgba(255,255,255,.25)}.gk-top .gk-avatar{background:rgba(255,255,255,.15);color:var(--accent-text);border-color:rgba(255,255,255,.3)}`);
  if (top === 'dark') css.push(`.gk-top{background:#14171c;--top-text:#e9ebef;--top-muted:#a3aab5;border-bottom-color:#14171c}.gk-top .gk-sep{background:#2c313a}.gk-top .gk-org-mark,.gk-top .gk-avatar{background:#22262d;color:#e9ebef;border-color:#363b44}`);

  // Sign-in page background.
  const bg = opt(b, 'bgStyle');
  const page = color(b, 'pageColor');
  const bgImg = assetUrl(b.backgroundUrl);
  let footDark = isDark(page);
  if (bg === 'solid') css.push(`main.wrap{background:${page}}`);
  if (bg === 'gradient') css.push(`main.wrap{background:linear-gradient(135deg,${page},${color(b, 'gradientColor')})}`);
  if (bg === 'image' && bgImg) {
    css.push(`main.wrap{background:${page} url("${bgImg}") center/cover no-repeat}main.wrap::after{text-shadow:0 1px 3px rgba(0,0,0,.6)}`);
    footDark = true;
  }
  if (bg !== 'soft') css.push(`main.wrap::after{color:${footDark ? 'rgba(255,255,255,.78)' : 'rgba(20,22,26,.6)'}}`);

  const layout = opt(b, 'layout');
  if (layout !== 'center') css.push(`@media (min-width:900px){main.wrap{justify-items:${layout === 'left' ? 'start' : 'end'};padding-${layout}:max(8vw,40px)}}`);

  // The sign-in card.
  if (b.cardColor && HEX_COLOR.test(b.cardColor) && b.cardColor.toLowerCase() !== '#ffffff') {
    const c = b.cardColor;
    css.push(
      isDark(c)
        ? `main.wrap>.card{background:${c};--surface:color-mix(in srgb,${c} 88%,#fff);--surface-2:color-mix(in srgb,${c} 82%,#fff);--text:#eef0f4;--muted:#b4bbc8;--subtle:#8d95a3;--border:rgba(255,255,255,.14);color:var(--text);border-color:rgba(255,255,255,.08)}`
        : `main.wrap>.card{background:${c};--surface:#fff;--text:#14161a;--muted:#5d6675;--border:rgba(0,0,0,.12);color:var(--text)}`,
    );
  }
  const radius = opt(b, 'cardRadius');
  if (radius !== 'medium') css.push(`main.wrap>.card{border-radius:${CARD_RADIUS[radius]}}`);
  const shadow = opt(b, 'shadow');
  if (shadow !== 'soft') css.push(`main.wrap>.card{box-shadow:${SHADOW[shadow]}}`);

  // Logo on the card, org icon in the top bar / tab.
  const logo = assetUrl(b.logoUrl);
  const icon = assetUrl(b.iconUrl);
  const [lh, lw] = LOGO[opt(b, 'logoSize')];
  if (logo) css.push(`main.wrap>.card::before{background-image:url("${logo}");width:100%;max-width:${lw};height:${lh};background-size:contain;background-repeat:no-repeat;background-position:center}`);
  const mark = icon ?? logo;
  if (mark) css.push(`.gk-org-mark{background:#fff url("${mark}") center/contain no-repeat;color:transparent;border:1px solid rgba(255,255,255,.2)}`);

  if (b.hideFooter) css.push(`main.wrap::after{content:none}`);
  else if (b.footerText) css.push(`main.wrap::after{content:${cssString(b.footerText)}}`);

  const fav = icon ?? logo;
  return `<style>${css.join('')}</style>${fav ? `<link rel="icon" href="${fav}">` : ''}`;
}
