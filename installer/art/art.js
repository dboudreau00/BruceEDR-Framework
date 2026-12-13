// Shared drawing for the installer artwork (dialog.html, banner.html): the glyph rain inside the BruceEDR shield and
// a faint honeycomb, both deterministic so the bitmaps come out the same on every render.
const BRAND = { teal: '#3FA9B8', tealGlow: '#5CC8D6', accent: '#7C6CFF' };
const GLYPHS = '01AF1D0アカ1E0F1サ0A11B7Cタ9ナ';
const NS = 'http://www.w3.org/2000/svg';

function el(name, attrs, parent) {
  const e = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}

function glyphRain(svg, { width, height, step = 12, rowHeight = 11, fontSize = 8, violetAt = -1, seed = 0 }) {
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('width', width);
  svg.setAttribute('height', height);
  const g = el('g', { 'font-family': "'Cascadia Code', Consolas, monospace", 'font-size': fontSize, 'text-anchor': 'middle' }, svg);
  const cols = Math.floor(width / step);
  const rows = Math.ceil(height / rowHeight) + 2;
  for (let c = 0; c < cols; c++) {
    const x = step / 2 + c * step;
    const offset = ((c * 37 + seed * 11) % 9) * (rowHeight / 3);
    const head = (c * 7 + seed * 5) % rows;
    const tail = 4 + ((c * 3 + seed) % 6);
    for (let r = 0; r < rows; r++) {
      if ((c * 5 + r * 11 + seed) % 4 === 0) continue;
      const dist = head - r;
      const inTail = dist >= 0 && dist <= tail;
      const isHead = dist === 0;
      const opacity = isHead ? 0.75 : inTail ? 0.34 - (dist / tail) * 0.24 : 0.07;
      const fill = isHead ? (c === violetAt ? BRAND.accent : BRAND.tealGlow) : BRAND.teal;
      const t = el('text', { x, y: r * rowHeight - offset, fill, opacity }, g);
      t.textContent = GLYPHS[(c * 3 + r * 7 + seed) % GLYPHS.length];
    }
  }
}

function honeycomb(svg) {
  for (let r = 0; r < 5; r++)
    for (let c = 0; c < r + 2; c++) {
      const cx = 150 - c * 22.52 - (r % 2) * 11.26, cy = 16 + r * 19.5;
      const o = Math.max(0.03, Math.min(0.13, 0.035 + 0.03 * (r - c + 1)));
      const pts = Array.from({ length: 6 }, (_, i) => {
        const a = (Math.PI / 3) * i + Math.PI / 6;
        return `${(cx + 13 * Math.cos(a)).toFixed(2)},${(cy + 13 * Math.sin(a)).toFixed(2)}`;
      }).join(' ');
      el('polygon', { points: pts, fill: 'none', stroke: BRAND.teal, 'stroke-width': 1, opacity: o }, svg);
    }
}
