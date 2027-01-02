const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

const IS_MAC = /mac|iphone|ipad/i.test(
  (navigator.userAgentData && navigator.userAgentData.platform) ||
  navigator.platform || navigator.userAgent || '');
const MOD_KEY = IS_MAC ? '⌘' : 'Ctrl';
const MOD_LABEL = k => IS_MAC ? MOD_KEY + k : MOD_KEY + '+' + k;

// The exhibit a request is about: the one on screen when it was asked for,
// whatever the engine has moved to since.
const forExhibit = id => (id == null ? {} : { 'X-Strata-Exhibit': String(id) });

const api = {
  async get(path, params = {}, exhibit = S.activeId) {
    const q = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null));
    const r = await fetch(`/api/${path}?${q}`,
                          { headers: forExhibit(exhibit) });
    return r.json();
  },
  async post(path, body = {}, exhibit = S.activeId) {
    const r = await fetch(`/api/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...forExhibit(exhibit) },
      body: JSON.stringify(body),
    });
    const out = await r.json();
    // A task belongs to the exhibit it was started for, not to the one that
    // is chosen by the time the engine says it has begun.
    if (out && out.id && out.state) out.asked = exhibit;
    return out;
  },
};

const S = {
  open: false,
  image: null,
  volumes: null,
  caseInfo: null,
  scope: { part: null, size: 0, label: '' },
  cursor: 0,
  selection: null,
  marks: [],
  carveHits: [],
  carveTypes: null,
  findHits: [],
  timeline: null,
  profile: null,
  volmap: null,
  selectedNode: null,
  structures: [],
  focusField: null,
  structToken: null,
  fileHits: [],
  tags: [],
  notes: [],
  tagCounts: {},
  suggestedTags: [],
  savedSearches: [],
  hashSets: [],
  tz: null,
  registry: [],
  tzCandidates: [],
  archive: null,
  hashRows: [],
  indexState: null,
  lastEntry: null,
  lastSearchPart: null,
  prefs: {},
  markCats: [],
  snap: null,
  readOnly: false,
};

const fmt = {
  hex(n, pad = 8) { return n.toString(16).toUpperCase().padStart(pad, '0'); },
  bytes(n) {
    if (n === null || n === undefined) return '—';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0, v = n;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (i === 0 ? v : v.toFixed(v < 10 ? 2 : 1)) + ' ' + u[i];
  },
  time(t) {
    if (!t) return '—';
    // Recorded with no zone (FAT, DOS times, exFAT without an offset): shown
    // as-is, neither labelled UTC nor converted to the display zone.
    if (!hasZone(t)) return t.replace('T', ' ');
    // A time with an offset of its own is said in UTC like the rest.
    if (!/Z$/.test(t)) {
      const d = new Date(t);
      if (!isNaN(d)) t = d.toISOString().replace(/\.000Z$/, 'Z');
    }
    const utc = t.replace('T', ' ').replace('Z', '');
    if (!S.tz || timeDisplay === 'utc') return utc + ' UTC';
    const local = fmt.localOf(t);
    if (!local) return utc + ' UTC';
    const label = tzLabelAt(t);
    if (timeDisplay === 'local' && label) return `${local} ${label}`;
    return `${local} ${label} · ${utc} UTC`;
  },
  count(n) { return Number(n || 0).toLocaleString(); },
  localOf(t) {
    if (!S.tz || !t || !hasZone(t)) return null;
    const d = new Date(t);
    if (isNaN(d)) return null;
    const shifted = new Date(d.getTime() + tzOffsetAt(S.tz, d) * 60000);
    return shifted.toISOString().replace('T', ' ').replace(/\.\d+Z$|Z$/, '');
  },
};

function hasZone(t) {
  return /(Z|[+-]\d\d:\d\d)$/.test(String(t));
}

const DAYS_IN_MONTH = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

function daysInMonth(year, month) {
  if (month === 2 && ((year % 4 === 0 && year % 100 !== 0) || year % 400 === 0)) {
    return 29;
  }
  return DAYS_IN_MONTH[month - 1];
}

function ruleFiresAt(rule, year) {
  if (!rule || !rule.month) return null;
  let day;
  if (rule.year) {
    day = rule.week || 1;
    year = rule.year;
  } else {
    const first = new Date(Date.UTC(year, rule.month - 1, 1)).getUTCDay();
    const delta = (rule.dow - first + 7) % 7;
    day = 1 + delta + (rule.week - 1) * 7;
    const last = daysInMonth(year, rule.month);
    while (day > last) day -= 7;
  }
  return Date.UTC(year, rule.month - 1, day, rule.hour || 0, rule.minute || 0);
}

function tzOffsetAt(tz, when) {
  const tr = tz && tz.dst_transitions;
  if (tr && tr.changes) {
    let mins = tr.before;
    for (const [at, to] of when ? tr.changes : []) {
      if (at * 1000 > when.getTime()) break;
      mins = to;
    }
    return mins;
  }
  if (!tr || !tr.daylight || !tr.standard || !when) {
    return (tz && tz.offset_minutes) || 0;
  }
  const stdMinutes = -(tr.bias + tr.standard_bias);
  const dstMinutes = -(tr.bias + tr.daylight_bias);
  const local = when.getTime() + stdMinutes * 60000;
  const year = new Date(local).getUTCFullYear();
  const start = ruleFiresAt(tr.daylight, year);
  let end = ruleFiresAt(tr.standard, year);
  if (start == null || end == null) return stdMinutes;
  // Windows gives the end in the daylight time that is then in force.
  end -= (dstMinutes - stdMinutes) * 60000;
  const inDst = start < end
    ? (local >= start && local < end)
    : (local >= start || local < end);
  return inDst ? dstMinutes : stdMinutes;
}

function tzLabelAt(t) {
  if (!S.tz) return '';
  if (!S.tz.dst_transitions) return S.tz.label;
  const d = new Date(hasZone(t) ? t : t + 'Z');
  if (isNaN(d)) return S.tz.label;
  return tzLabel(tzOffsetAt(S.tz, d));
}

const HL_FILL = {
  mark:       'rgba(224,161,74,.18)',
  'field-a':  'rgba(94,148,214,.15)',
  'field-b':  'rgba(96,178,142,.15)',
  'field-on': 'rgba(224,161,74,.34)',
};

let fieldIndex = [];

function buildFieldIndex(structs) {
  const flat = [];
  structs.forEach(s => s.fields.forEach((f, i) => flat.push({
    start: f.offset, end: f.offset + f.size, i,
    field: f, struct: s,
  })));
  flat.sort((a, b) => a.start - b.start || a.end - b.end);
  fieldIndex = flat;
}

function fieldAt(off) {
  let lo = 0, hi = fieldIndex.length - 1, best = null;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const e = fieldIndex[mid];
    if (off < e.start) hi = mid - 1;
    else if (off >= e.end) lo = mid + 1;
    else { best = e; break; }
  }
  return best;
}

async function loadStructures() {
  const part = S.scope.part;
  const token = Symbol();
  S.structToken = token;
  S.structures = [];
  fieldIndex = [];
  S.focusField = null;
  const r = await api.get('structure', { part }, shownExhibit());
  if (S.structToken !== token) return;
  S.structures = r.structures || [];
  buildFieldIndex(S.structures);
  renderStructures();
  hex.draw();
}

function renderStructures() {
  const box = $('#structs');
  if (!box) return;
  const n = S.structures.length;
  $('#struct-count').textContent = n ? String(n) : '';
  if (!n) {
    box.innerHTML = `<p class="empty">${txt('ui.templated_structures_scope')}</p>`;
    return;
  }
  box.innerHTML = S.structures.map((s, si) => `
    <div class="struct" data-s="${si}">
      <div class="struct-head">
        <span class="nm">${esc(s.name)}</span>
        <span class="at">0x${fmt.hex(s.offset, 8)}</span>
      </div>
      <div class="struct-fields">
        ${s.fields.map((f, fi) => `
          <div class="fld" data-s="${si}" data-f="${fi}"
               title="${esc(f.note || '')}">
            <span class="fnm">${esc(f.name)}</span>
            <span class="fval">${esc(String(f.value))}</span>
            ${f.meaning ? `<span class="fmean">${esc(f.meaning)}</span>` : ''}
            <span class="foff">+${f.offset - s.offset} · ${f.size}B</span>
          </div>`).join('')}
      </div>
    </div>`).join('');

  $$('#structs .fld').forEach(el => el.addEventListener('click', () => {
    const s = S.structures[+el.dataset.s];
    const f = s.fields[+el.dataset.f];
    S.cursor = f.offset;
    S.selection = { start: f.offset, length: f.size };
    S.focusField = fieldAt(f.offset);
    $$('#structs .fld.is-on').forEach(n => n.classList.remove('is-on'));
    el.classList.add('is-on');
    hex.reveal(f.offset);
    hex.draw();
    updateStatus();
  }));
}

const HEX_GROUP = 8;

class HexView {
  constructor(canvas, secondary = false) {
    this.c = canvas;
    this.secondary = secondary;
    this._cur = 0;
    this._sel = null;
    this.ctx = canvas.getContext('2d');
    this.bpr = 16;
    this.top = 0;
    this.cache = { off: -1, data: new Uint8Array(0) };
    this.pending = null;
    this.dpr = 1;

    canvas.addEventListener('wheel', e => this.onWheel(e), { passive: false });
    canvas.addEventListener('mousedown', e => this.onDown(e));
    canvas.addEventListener('mousemove', e => this.onMove(e));
    window.addEventListener('mouseup', () => { this.dragging = false; });
    canvas.addEventListener('keydown', e => this.onKey(e));
    if (!secondary) {
      canvas.addEventListener('contextmenu', e => {
        e.preventDefault();
        hexMenu(e);
      });
    }
    canvas.addEventListener('touchstart', e => this.onTouch(e), { passive: true });
    canvas.addEventListener('touchmove', e => this.onTouchMove(e), { passive: false });

    new ResizeObserver(() => this.resize()).observe(canvas.parentElement);
  }

  get size() { return S.scope.size || 0; }
  get headH() { return this.rowH || 0; }
  get rows() {
    return Math.max(1, Math.floor((this.h - this.headH) / this.rowH));
  }
  get span() { return this.rows * this.bpr; }

  get cur() { return this.secondary ? this._cur : S.cursor; }
  set cur(v) { if (this.secondary) this._cur = v; else S.cursor = v; }

  get sel() { return this.secondary ? this._sel : S.selection; }
  set sel(v) { if (this.secondary) this._sel = v; else S.selection = v; }

  announce() {
    if (!this.secondary) return updateStatus();
    const box = $('#hex-b-at');
    if (box) {
      box.textContent = '0x' + fmt.hex(this.cur, 10)
        + (this.sel ? ` · ${this.sel.length} B` : '');
    }
  }

  resize() {
    const box = this.c.getBoundingClientRect();
    if (!box.width || !box.height) return;
    this.dpr = window.devicePixelRatio || 1;
    this.w = box.width; this.h = box.height;
    const cw = Math.floor(box.width * this.dpr);
    const ch = Math.floor(box.height * this.dpr);
    if (this.c.width !== cw) this.c.width = cw;
    if (this.c.height !== ch) this.c.height = ch;
    const ctx = this.ctx;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    this.fontSize = box.width < 560 ? 11 : 12.5;
    ctx.font = `${this.fontSize}px ${getComputedStyle(document.body).fontFamily}`;
    this.charW = ctx.measureText('0').width;
    this.rowH = Math.round(this.fontSize * 1.55);

    const offCols = 12;
    for (const n of [64, 48, 32, 24, 16, 8]) {
      const cols = offCols + 2 + n * 3 + Math.floor(n / 8) + 2 + n;
      if (cols * this.charW + 24 <= box.width) { this.bpr = n; break; }
      this.bpr = 8;
    }
    this.load(true);
  }

  clamp(v) { return Math.max(0, Math.min(v, Math.max(0, this.size - 1))); }

  scrollTo(offset, { center = false } = {}) {
    if (!Number.isFinite(offset)) { this.draw(); return; }
    let top = center ? offset - Math.floor(this.rows / 2) * this.bpr : offset;
    top = Math.max(0, top - (top % this.bpr));
    const maxTop = Math.max(0, Math.ceil(this.size / this.bpr) * this.bpr
      - this.span);
    this.top = Math.min(top, maxTop);
    this.load();
    if (!this.secondary) core?.draw();
  }

  reveal(offset) {
    if (offset < this.top || offset >= this.top + this.span) {
      this.scrollTo(offset, { center: true });
    } else { this.draw(); }
  }

  async load(force = false) {
    if (!S.open) { this.draw(); return; }
    const margin = this.span * 2;
    const want = Math.max(0, this.top - margin);
    const len = Math.min(this.span + margin * 2, this.size - want);
    const have = this.cache;
    if (!force && have.off >= 0 && want >= have.off &&
        want + len <= have.off + have.data.length) { this.draw(); return; }
    const token = Symbol();
    this.pending = token;
    const r = await api.get('hex', { offset: want, length: len,
                                     part: S.scope.part,
                                     entry: S.scope.entry
                                       ? JSON.stringify(S.scope.entry)
                                       : undefined,
                                     stream: S.scope.stream || undefined,
                                     snap: S.scope.snap ?? undefined },
                              shownExhibit());
    if (this.pending !== token) return;
    const bin = atob(r.data || '');
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    this.cache = { off: want, data: arr };
    this.failed = r.error || '';
    this.draw();
  }

  byteAt(off) {
    const i = off - this.cache.off;
    if (!Number.isInteger(i) || i < 0 || i >= this.cache.data.length) {
      return null;
    }
    const b = this.cache.data[i];
    return typeof b === 'number' ? b : null;
  }

  highlightFor(off) {
    const sel = this.sel;
    if (sel && off >= sel.start && off < sel.start + sel.length) return 'sel';
    for (const m of marksHere()) {
      const s = m.offset - (S.scope.file || inPieces() ? 0 : (S.scope.part || 0));
      if (off >= s && off < s + Math.max(1, m.length)) {
        const c = markColour(m);
        return c ? { fill: c + '30' } : 'mark';
      }
    }
    const f = fieldAt(off);
    if (f) return f === S.focusField ? 'field-on' : (f.i % 2 ? 'field-b' : 'field-a');
    return null;
  }

  draw() {
    const ctx = this.ctx;
    const css = getComputedStyle(document.documentElement);
    const col = n => css.getPropertyValue(n).trim();
    ctx.fillStyle = col('--ink');
    ctx.fillRect(0, 0, this.w, this.h);
    if (!S.open) {
      ctx.fillStyle = col('--dimmer');
      ctx.textBaseline = 'middle';
      ctx.fillText(txt('help.inspect.no_evidence_open'), 16, this.h / 2);
      return;
    }
    if (!this.size) {
      ctx.fillStyle = col('--dimmer');
      ctx.textBaseline = 'middle';
      ctx.font = `${this.fontSize}px ${getComputedStyle(document.body).fontFamily}`;
      ctx.fillText(txt('help.inspect.no_bytes_here'), 16, this.h / 2);
      return;
    }
    ctx.font = `${this.fontSize}px ${getComputedStyle(document.body).fontFamily}`;
    ctx.textBaseline = 'top';

    const cw = this.charW;
    const padX = 12;
    const offW = 12 * cw;
    const hexX = padX + offW + cw * 2;
    const asciiX = hexX + this.bpr * 3 * cw
                 + Math.floor(this.bpr / HEX_GROUP) * cw + cw * 2;

    const cText = col('--text'), cDim = col('--dim'), cDimmer = col('--dimmer');
    const cAmber = col('--amber'), cSel = col('--select'), cGood = col('--good');

    const twoWays = twoOffsetReadings();
    ctx.fillStyle = (twoWays && effectiveMode() === 'physical') ? cAmber : cDimmer;
    ctx.fillText(!twoWays ? 'Offset'
                 : effectiveMode() === 'physical' ? 'Offset ⌖phys'
                 : S.scope.file ? 'Offset ⌖file' : 'Offset ⌖vol',
                 padX, 3);
    const curCol = this.cur % this.bpr;
    for (let i = 0; i < this.bpr; i++) {
      const gx = hexX + (i * 3 + Math.floor(i / HEX_GROUP)) * cw;
      ctx.fillStyle = i === curCol ? cAmber : cDim;
      ctx.fillText(i.toString(16).toUpperCase().padStart(2, '0'), gx, 3);
    }
    ctx.fillStyle = cDimmer;
    ctx.fillText('ASCII', asciiX, 3);
    ctx.strokeStyle = col('--line-soft');
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, this.headH - 0.5);
    ctx.lineTo(this.w, this.headH - 0.5);
    ctx.stroke();

    for (let r = 0; r < this.rows; r++) {
      const rowOff = this.top + r * this.bpr;
      if (rowOff >= this.size) break;
      const y = this.headH + r * this.rowH + 3;

      if ((rowOff / this.bpr) % 8 < 4) {
        ctx.fillStyle = col('--panel');
        ctx.globalAlpha = 0.35;
        ctx.fillRect(0, y - 3, this.w, this.rowH);
        ctx.globalAlpha = 1;
      }

      ctx.fillStyle = cDimmer;
      let label;
      if (S.scope.file && effectiveMode() === 'physical' && twoOffsetReadings()) {
        const dev = deviceOffset(rowOff);
        label = dev == null ? '—'.repeat(11) : fmt.hex(dev, 11);
      } else {
        label = fmt.hex(rowOff + offsetBase(), 11);
      }
      ctx.fillText(label, padX, y);

      let ascii = '';
      for (let i = 0; i < this.bpr; i++) {
        const off = rowOff + i;
        if (off >= this.size) break;
        const b = this.byteAt(off);
        const gx = hexX + (i * 3 + Math.floor(i / HEX_GROUP)) * cw;
        const hl = this.highlightFor(off);
        if (hl) {
          ctx.fillStyle = hl === 'sel' ? cSel
            : (hl.fill ? hl.fill : HL_FILL[hl]);
          ctx.fillRect(gx - cw * 0.25, y - 2, cw * 2.5, this.rowH - 1);
          ctx.fillRect(asciiX + i * cw - 1, y - 2, cw + 2, this.rowH - 1);
        }
        if (typeof b !== 'number') {
          ctx.fillStyle = cDimmer;
          ctx.fillText('··', gx, y);
          ascii += ' ';
          continue;
        }
        ctx.fillStyle = b === 0 ? cDimmer
          : (b >= 32 && b < 127) ? cText
          : b === 255 ? cDim : cGood;
        ctx.fillText(b.toString(16).toUpperCase().padStart(2, '0'), gx, y);
        ascii += (b >= 32 && b < 127) ? String.fromCharCode(b) : '·';
      }

      ctx.fillStyle = cDim;
      for (let i = 0; i < ascii.length; i++) {
        const ch = ascii[i];
        ctx.fillStyle = ch === '·' || ch === ' ' ? cDimmer : cText;
        ctx.fillText(ch, asciiX + i * cw, y);
      }

      if (this.cur >= rowOff && this.cur < rowOff + this.bpr) {
        const i = this.cur - rowOff;
        const gx = hexX + (i * 3 + Math.floor(i / HEX_GROUP)) * cw;
        ctx.strokeStyle = cAmber;
        ctx.lineWidth = 1;
        ctx.strokeRect(gx - cw * 0.3 + .5, y - 2.5, cw * 2.6, this.rowH - 1);
      }
    }

    if (this.failed) {
      // Dots alone do not say why there are no bytes.
      ctx.fillStyle = col('--panel');
      ctx.fillRect(hexX, this.headH + this.rowH, this.w - hexX, this.rowH + 4);
      ctx.fillStyle = cAmber;
      ctx.fillText(txt('messages.hex_not_read', { error: this.failed }), hexX,
                   this.headH + this.rowH + 4);
    }

    this.geom = { padX, offW, hexX, asciiX, cw };
    core.draw();
  }

  hitTest(x, y) {
    if (!this.geom) return null;
    const r = Math.floor((y - this.headH) / this.rowH);
    if (r < 0) return null;
    const { hexX, asciiX, cw } = this.geom;
    let i = -1;
    if (x >= asciiX) i = Math.floor((x - asciiX) / cw);
    else if (x >= hexX) {
      const rel = (x - hexX) / cw;
      const span = HEX_GROUP * 3 + 1;
      const g = Math.floor(rel / span);
      const within = rel - g * span;
      i = g * HEX_GROUP + Math.min(HEX_GROUP - 1, Math.floor(within / 3));
      i = Math.min(i, this.bpr - 1);
    }
    if (i < 0 || i >= this.bpr) return null;
    const off = this.top + r * this.bpr + i;
    return off < this.size ? off : null;
  }

  onDown(e) {
    if (e.button !== 0) return;
    this.c.focus();
    const b = this.c.getBoundingClientRect();
    const x = e.clientX - b.left, y = e.clientY - b.top;
    if (this.geom && x < this.geom.hexX && !this.secondary
        && twoOffsetReadings()) {
      setOffsetMode(effectiveMode() === 'physical' ? 'logical' : 'physical');
      return;
    }
    const off = this.hitTest(x, y);
    if (off === null) return;
    this.cur = off;
    this.anchor = off;
    this.dragging = true;
    this.sel = null;
    this.draw();
    this.announce();
  }

  onMove(e) {
    if (!this.dragging) {
      const b = this.c.getBoundingClientRect();
      const over = this.geom && (e.clientX - b.left) < this.geom.hexX
                   && !this.secondary && twoOffsetReadings();
      this.c.style.cursor = over ? 'pointer' : '';
      this.c.title = !over ? ''
        : S.scope.file ? txt('messages.click_switch_file_physical_offsets')
        : txt('messages.click_switch_between_offsets_volume_offsets_start');
      return;
    }
    const b = this.c.getBoundingClientRect();
    const off = this.hitTest(e.clientX - b.left, e.clientY - b.top);
    if (off === null) return;
    this.cur = off;
    this.sel = { start: Math.min(this.anchor, off),
                    length: Math.abs(off - this.anchor) + 1 };
    this.draw();
    this.announce();
  }

  onWheel(e) {
    e.preventDefault();
    const rows = Math.sign(e.deltaY) * Math.max(1, Math.round(Math.abs(e.deltaY) / 32));
    this.scrollTo(this.top + rows * 3 * this.bpr);
  }

  onTouch(e) { this.tY = e.touches[0].clientY; this.tTop = this.top; }
  onTouchMove(e) {
    e.preventDefault();
    const dy = this.tY - e.touches[0].clientY;
    this.scrollTo(this.tTop + Math.round(dy / this.rowH) * this.bpr);
  }

  onKey(e) {
    const k = e.key;
    const moves = {
      ArrowDown: this.bpr, ArrowUp: -this.bpr, ArrowRight: 1, ArrowLeft: -1,
      PageDown: this.span, PageUp: -this.span,
    };
    if (k in moves) {
      e.preventDefault();
      this.cur = this.clamp(this.cur + moves[k]);
      this.sel = null;
      this.reveal(this.cur);
      this.announce();
    } else if (k === 'Home') {
      e.preventDefault(); this.cur = 0; this.scrollTo(0); this.announce();
    } else if (k === 'End') {
      e.preventDefault(); this.cur = this.clamp(this.size - 1);
      this.scrollTo(this.size, { center: true }); this.announce();
    }
  }
}

const CLASS_COLOURS = ['--c-zero', '--c-text', '--c-struct', '--c-dense',
                       '--c-crypt', '--c-ff'];

const CLASS_LABELS = ['zero', 'text', 'struct', 'dense', 'entropy', 'FF'];

class CoreSample {
  constructor(canvas) {
    this.c = canvas;
    this.ctx = canvas.getContext('2d');
    let dragging = false;
    const jump = e => {
      const b = this.c.getBoundingClientRect();
      const y = ('touches' in e ? e.touches[0].clientY : e.clientY) - b.top;
      const frac = Math.max(0, Math.min(1, y / b.height));
      hex.scrollTo(Math.floor(frac * S.scope.size), { center: true });
      S.cursor = Math.floor(frac * S.scope.size);
      updateStatus();
    };
    canvas.addEventListener('mousedown', e => { dragging = true; jump(e); });
    canvas.addEventListener('mousemove', e => { if (dragging) jump(e); });
    window.addEventListener('mouseup', () => { dragging = false; });
    canvas.addEventListener('touchstart', jump, { passive: true });
    canvas.addEventListener('touchmove', e => { e.preventDefault(); jump(e); },
                            { passive: false });
    new ResizeObserver(() => this.draw()).observe(canvas.parentElement);
    this.initGrip();
  }

  initGrip() {
    const grip = $('#core-grip');
    if (!grip) return;
    const body = $('.hex-body');
    let dragging = false;

    const setW = px => {
      const max = Math.max(60, body.getBoundingClientRect().width - 220);
      const w = Math.max(24, Math.min(px, max));
      body.style.setProperty('--core-w', w + 'px');
      hex.resize();
      this.draw();
      return w;
    };
    this.setWidth = setW;

    grip.addEventListener('mousedown', e => {
      dragging = true;
      grip.classList.add('is-dragging');
      e.preventDefault();
    });
    window.addEventListener('mousemove', e => {
      if (!dragging) return;
      setW(body.getBoundingClientRect().right - e.clientX);
    });
    window.addEventListener('mouseup', () => {
      dragging = false;
      grip.classList.remove('is-dragging');
    });
    grip.addEventListener('dblclick', () => {
      const cur = $('#core').getBoundingClientRect().width;
      setW(cur > 90 ? 46 : 240);
    });
    grip.addEventListener('keydown', e => {
      const d = { ArrowLeft: 20, ArrowRight: -20 }[e.key];
      if (!d) return;
      e.preventDefault();
      setW($('#core').getBoundingClientRect().width + d);
    });
  }

  draw() {
    const box = this.c.getBoundingClientRect();
    if (!box.height) return;
    const dpr = window.devicePixelRatio || 1;
    const w = Math.floor(box.width * dpr), h = Math.floor(box.height * dpr);
    if (this.c.width !== w) this.c.width = w;
    if (this.c.height !== h) this.c.height = h;
    const ctx = this.ctx;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(document.documentElement);
    const col = n => css.getPropertyValue(n).trim();
    const W = box.width, H = box.height;

    ctx.fillStyle = col('--panel');
    ctx.fillRect(0, 0, W, H);
    if (!S.open) return;

    const buckets = S.profile ? S.profile.buckets : null;
    if (buckets) {
      const bh = H / buckets.length;
      for (let i = 0; i < buckets.length; i++) {
        ctx.fillStyle = col(CLASS_COLOURS[buckets[i][0]] || '--c-zero');
        ctx.fillRect(0, i * bh, W - 10, Math.max(bh, 0.6));
      }
    } else {
      ctx.fillStyle = col('--raise');
      ctx.fillRect(0, 0, W - 10, H);
      ctx.save();
      ctx.translate(W / 2 - 5, H / 2);
      ctx.rotate(-Math.PI / 2);
      ctx.fillStyle = col('--dimmer');
      ctx.font = '9px ' + getComputedStyle(document.body).fontFamily;
      ctx.textAlign = 'center';
      ctx.fillText('PROFILE PENDING', 0, 3);
      ctx.restore();
    }

    if (S.volumes && S.scope.part === null) {
      ctx.strokeStyle = col('--line');
      for (const p of S.volumes.partitions) {
        const y = (p.offset / S.scope.size) * H;
        ctx.beginPath(); ctx.moveTo(0, y + .5); ctx.lineTo(W - 10, y + .5);
        ctx.stroke();
      }
    }

    const vmap = (!S.scope.file && S.scope.part !== null && S.volmap
                  && S.volmap.covered) ? S.volmap.spans : null;
    if (vmap && S.scope.size) {
      for (const sp of vmap) {
        const y = (sp.offset / S.scope.size) * H;
        if (y < 0 || y > H) continue;
        const h = Math.max(1.5, ((sp.length || 0) / S.scope.size) * H);
        const c = col(SPAN_COLOURS[sp.kind] || '--c-struct');
        ctx.globalAlpha = 0.55;
        ctx.fillStyle = c;
        ctx.fillRect(0, y, W - 10, Math.min(h, H - y));
        ctx.globalAlpha = 1;
        ctx.fillRect(0, Math.round(y), 4, 1.5);
      }
    }

    for (const m of marksHere()) {
      const rel = m.offset - (S.scope.file || inPieces() ? 0 : (S.scope.part || 0));
      if (rel < 0 || rel > S.scope.size) continue;
      ctx.fillStyle = markColour(m) || col('--good');
      ctx.fillRect(W - 8, (rel / S.scope.size) * H, 6, 2);
    }

    const MIN_MARK = 6;
    const vy = (hex.top / S.scope.size) * H;
    const vh = Math.max(MIN_MARK, (hex.span / S.scope.size) * H);
    const vtop = Math.min(vy, Math.max(0, H - vh));
    ctx.fillStyle = 'rgba(224,161,74,.18)';
    ctx.fillRect(0, vtop, W - 10, vh);
    ctx.strokeStyle = col('--amber');
    ctx.lineWidth = 1;
    ctx.strokeRect(-1, vtop - .5, W - 8, vh);

    if (W >= 96) this.annotate(ctx, col, W, H);
  }

  annotate(ctx, col, W, H) {
    const size = S.scope.size || 0;
    if (!size) return;
    ctx.font = `9px ${getComputedStyle(document.body).fontFamily}`;
    ctx.textBaseline = 'middle';

    const ticks = Math.max(2, Math.min(16, Math.floor(H / 46)));
    ctx.strokeStyle = col('--line');
    for (let i = 0; i <= ticks; i++) {
      const y = (i / ticks) * H;
      const off = Math.floor((i / ticks) * size);
      ctx.beginPath();
      ctx.moveTo(0, Math.round(y) + .5);
      ctx.lineTo(5, Math.round(y) + .5);
      ctx.stroke();
      ctx.fillStyle = col('--dimmer');
      const label = W >= 150 ? `0x${fmt.hex(off, 8)}` : fmt.bytes(off);
      ctx.fillText(label, 8, Math.min(H - 5, Math.max(5, y)));
    }

    if (S.volumes && S.scope.part === null && W >= 130) {
      for (const p of S.volumes.partitions) {
        const y = (p.offset / size) * H;
        if (y < 0 || y > H) continue;
        ctx.fillStyle = p.allocated === false ? col('--dimmer') : col('--text');
        const nm = p.allocated === false ? 'gap' : (p.detected || p.type || '');
        ctx.fillText(nm.slice(0, 18), 8, Math.min(H - 5, Math.max(12, y + 9)));
      }
    }

    if (S.volmap && S.volmap.covered && S.scope.part !== null
        && !S.scope.file && W >= 130) {
      let lastY = -99, hidden = 0;
      for (const sp of S.volmap.spans) {
        const y = (sp.offset / size) * H;
        if (y < 0 || y > H) continue;
        if (y - lastY < 11) { hidden++; continue; }
        lastY = y;
        ctx.fillStyle = col(SPAN_COLOURS[sp.kind] || '--c-struct');
        ctx.fillText(String(sp.name).slice(0, 18), 8,
                     Math.min(H - 16, Math.max(12, y + 9)));
      }
      if (hidden) {
        ctx.fillStyle = col('--dimmer');
        ctx.fillText(`+${hidden} more`, 8, Math.min(H - 16, lastY + 20));
      }
    }

    if (W >= 170) {
      const cur = hex.top;
      ctx.fillStyle = col('--amber');
      ctx.fillText(`${fmt.bytes(cur)} of ${fmt.bytes(size)}`, 8, H - 6);
    }
  }
}

const EPOCH_1601 = -11644473600000;

function fmtDate(ms) {
  if (!Number.isFinite(ms) || ms < -62135596800000 || ms > 253402300799999) {
    return null;
  }
  return new Date(ms).toISOString()
    .replace('T', ' ')
    .replace(/\.000Z$/, ' UTC')
    .replace(/\.(\d{3})Z$/, '.$1 UTC');
}

function dosDateTime(v) {
  const time = v & 0xFFFF, date = (v >>> 16) & 0xFFFF;
  const y = ((date >> 9) & 0x7F) + 1980, mo = (date >> 5) & 0x0F, d = date & 0x1F;
  const h = (time >> 11) & 0x1F, mi = (time >> 5) & 0x3F, s = (time & 0x1F) * 2;
  if (!mo || mo > 12 || !d || d > 31 || h > 23 || mi > 59 || s > 59) return null;
  return `${y}-${String(mo).padStart(2,'0')}-${String(d).padStart(2,'0')} ` +
         `${String(h).padStart(2,'0')}:${String(mi).padStart(2,'0')}:${String(s).padStart(2,'0')}`;
}

function guidFrom(b) {
  const h = [...b].map(x => x.toString(16).padStart(2, '0'));
  const j = (a, z) => h.slice(a, z).join('');
  return `${h[3]}${h[2]}${h[1]}${h[0]}-${h[5]}${h[4]}-${h[7]}${h[6]}-` +
         `${j(8,10)}-${j(10,16)}`;
}

function renderInterp() {
  const box = $('#interp');
  if (!box) return;
  if (!S.open) {
    $('#interp-at').textContent = '';
    box.innerHTML = `<p class="empty">${txt('help.inspect.click_hex_view')}</p>`;
    return;
  }
  const at = S.selection ? S.selection.start : S.cursor;
  const n = 8;
  const b = new Uint8Array(n);
  let have = 0;
  for (let i = 0; i < n; i++) {
    const v = hex.byteAt(at + i);
    if (v === null) break;
    b[i] = v; have++;
  }
  $('#interp-at').textContent = `0x${fmt.hex(at, 8)}`;
  if (!have) {
    box.innerHTML = `<p class="empty">${txt('ui.bytes_loaded_cursor')}</p>`;
    return;
  }
  const dv = new DataView(b.buffer);
  const u64 = have >= 8 ? dv.getBigUint64(0, true) : null;
  const u64be = have >= 8 ? dv.getBigUint64(0, false) : null;

  const ft = u64 !== null && u64 > 0n && u64 < 0x8000000000000000n
    ? fmtDate(Number(u64 / 10000n) + EPOCH_1601) : null;
  const unix32 = have >= 4 ? fmtDate(dv.getUint32(0, true) * 1000) : null;
  const dos = have >= 4 ? dosDateTime(dv.getUint32(0, true)) : null;

  const rows = [
    ['int8',    have >= 1 && `${dv.getInt8(0)}`,  have >= 1 && `${dv.getUint8(0)}`],
    ['int16',   have >= 2 && `${dv.getInt16(0, true)}`,  have >= 2 && `${dv.getInt16(0, false)}`],
    ['uint16',  have >= 2 && `${dv.getUint16(0, true)}`, have >= 2 && `${dv.getUint16(0, false)}`],
    ['int32',   have >= 4 && `${dv.getInt32(0, true)}`,  have >= 4 && `${dv.getInt32(0, false)}`],
    ['uint32',  have >= 4 && `${dv.getUint32(0, true)}`, have >= 4 && `${dv.getUint32(0, false)}`],
    ['int64',   have >= 8 && `${dv.getBigInt64(0, true)}`,  have >= 8 && `${dv.getBigInt64(0, false)}`],
    ['uint64',  have >= 8 && `${u64}`, have >= 8 && `${u64be}`],
    ['float32', have >= 4 && `${+dv.getFloat32(0, true).toPrecision(9)}`,
                have >= 4 && `${+dv.getFloat32(0, false).toPrecision(9)}`],
    ['float64', have >= 8 && `${+dv.getFloat64(0, true).toPrecision(17)}`,
                have >= 8 && `${+dv.getFloat64(0, false).toPrecision(17)}`],
  ];

  const dual = `<table class="interp-t">
    <thead><tr><th></th><th>${txt('ui.little_endian')}</th><th>${txt('ui.big_endian')}</th></tr></thead>
    <tbody>${rows.map(([k, le, be]) => le === false ? '' : `<tr>
      <td class="k">${k}</td><td class="v">${esc(le)}</td>
      <td class="v">${esc(be === false ? '—' : be)}</td></tr>`).join('')}
    </tbody></table>`;

  const single = [
    ['binary', have >= 1 && b[0].toString(2).padStart(8, '0')],
    ['octal', have >= 1 && '0o' + b[0].toString(8)],
    ['FILETIME', ft],
    ['Unix (32-bit)', unix32],
    ['DOS date/time', dos],
    ['GUID', have >= 8 ? (hexBytes(at, 16)?.length === 16
                          ? guidFrom(hexBytes(at, 16)) : null) : null],
    ['ASCII', asciiRun(at, 24)],
    ['UTF-16LE', utf16Run(at, 24)],
  ].filter(([, v]) => v);

  box.innerHTML = dual + `<dl class="kv interp-kv">${single.map(([k, v]) =>
    `<dt>${k}</dt><dd class="num">${esc(String(v))}</dd>`).join('')}</dl>` +
    (S.focusField ? `<div class="interp-field">
       <span class="fnm">${esc(S.focusField.field.name)}</span>
       <span class="fsrc">${esc(S.focusField.struct.name)}</span>
       ${S.focusField.field.note
         ? `<p class="hint">${esc(S.focusField.field.note)}</p>` : ''}
     </div>` : '');
}

function hexBytes(at, n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    const v = hex.byteAt(at + i);
    if (v === null) return null;
    out[i] = v;
  }
  return out;
}

function asciiRun(at, n) {
  let s = '';
  for (let i = 0; i < n; i++) {
    const v = hex.byteAt(at + i);
    if (v === null || v === 0) break;
    if (v < 32 || v > 126) break;
    s += String.fromCharCode(v);
  }
  return s.length >= 2 ? s : null;
}

function utf16Run(at, n) {
  let s = '';
  for (let i = 0; i < n * 2; i += 2) {
    const lo = hex.byteAt(at + i), hi = hex.byteAt(at + i + 1);
    if (lo === null || hi === null) break;
    const c = lo | (hi << 8);
    if (!c) break;
    if (c < 32 || c > 0xD7FF) break;
    s += String.fromCharCode(c);
  }
  return s.length >= 2 ? s : null;
}

let offsetMode = 'physical';

let timeDisplay = 'both';

function deviceOffset(fileOff) {
  const ch = S.scope.chunks;
  if (ch && ch.size && ch.offsets && ch.offsets.length) {
    const n = Math.floor(fileOff / ch.size);
    return n < ch.offsets.length ? ch.offsets[n] : null;
  }
  const ex = S.scope.extents;
  if (!ex || !ex.length) return null;
  for (const r of ex) {
    if (fileOff >= r.at && fileOff < r.at + r.length) {
      return r.media == null ? null : r.media + (fileOff - r.at);
    }
  }
  return null;
}

function marksHere() {
  if (inPieces()) {
    return S.marks.filter(m => m.frame === 'volume' && m.part === S.scope.part);
  }
  if (!S.scope.file) return S.marks.filter(m => (m.frame || 'media') === 'media');
  const e = S.scope.entry;
  if (!e) return [];
  const node = String(nodeValue(e) ?? e.path ?? '');
  const stream = S.scope.stream || null;
  return S.marks.filter(m => m.frame === 'file'
    && String(m.node ?? '') === node
    && (m.part ?? null) === (S.scope.part ?? null)
    && String(m.snap ?? '') === String(S.scope.snap ?? '')
    && (m.stream || null) === stream);
}

function twoOffsetReadings() {
  if (!S.open) return false;
  if (S.scope.file) {
    return !!(S.scope.extents || []).length;
  }
  return !!S.scope.part && !inPieces();
}

const displaced = p => !!p && (p.pieces > 1 || !!p.shared || !!p.displaced);

// Whether the bytes of the volume in view are not in the image at its start
// plus their offset: a logical volume in several places, or an unlocked one
// whose data starts after its header.
function inPieces() {
  return !S.scope.file && (S.volumes?.partitions || [])
    .some(p => p.offset === S.scope.part && displaced(p));
}

function effectiveMode() {
  return offsetMode;
}

function offsetBase() {
  if (S.scope.file) return 0;
  return effectiveMode() === 'physical' && !inPieces() ? (S.scope.part || 0) : 0;
}

function setTimeDisplay(mode) {
  timeDisplay = ['utc', 'local'].includes(mode) ? mode : 'both';
  savePref('time_display', timeDisplay);
  renderNotes();
  if (dirView.entries.length) renderDirView();
  if (inspecting && inspecting.entry) {
    showEntry(inspecting.entry, inspecting.part, inspecting.from,
              inspecting.stream);
  }
  updateStatus();
}

function setOffsetMode(mode) {
  offsetMode = mode === 'physical' ? 'physical' : 'logical';
  savePref('offset_mode', offsetMode);
  hex.draw();
  updateStatus();
  const where = S.scope.file
    ? (effectiveMode() === 'physical'
       ? txt('messages.offsets_now_count_start_image')
       : txt('messages.offsets_now_count_start_file'))
    : S.scope.part
    ? (effectiveMode() === 'physical'
        ? txt('messages.offsets_now_count_start_image')
        : txt('messages.offsets_now_count_start_volume'))
    : txt('messages.whole_image_scope_two_readings_same');
  toast(where);
}

function updateStatus() {
  if (!S.open) return;
  const abs = S.cursor + (S.scope.part || 0);
  if (S.scope.empty) {
    $('#stat-offset').textContent = '';
    $('#stat-value').textContent = '';
    $('#stat-context').textContent = txt('messages.no_bytes_for_this_selection');
    return;
  }
  const dev = S.scope.file ? deviceOffset(S.cursor) : null;
  $('#stat-offset').textContent = S.scope.file
    ? (dev != null
        ? (S.scope.chunks
            ? `0x${fmt.hex(S.cursor, 8)} in file · 0x${fmt.hex(dev, 8)} in image`
            : effectiveMode() === 'physical'
            ? `0x${fmt.hex(dev, 8)} phys · 0x${fmt.hex(S.cursor, 8)} in file`
            : `0x${fmt.hex(S.cursor, 8)} in file · phys 0x${fmt.hex(dev, 8)}`)
        : `0x${fmt.hex(S.cursor, 8)} in file`)
    : !S.scope.part || inPieces()
    ? `0x${fmt.hex(S.cursor, 8)}`
    : (effectiveMode() === 'physical'
        ? `0x${fmt.hex(abs, 8)} phys · 0x${fmt.hex(S.cursor, 8)} in volume`
        : `0x${fmt.hex(S.cursor, 8)} · phys 0x${fmt.hex(abs, 8)}`);
  const b = hex.byteAt(S.cursor);
  if (b === null) { $('#stat-value').textContent = ''; }
  else {
    const ch = (b >= 32 && b < 127) ? String.fromCharCode(b) : '·';
    $('#stat-value').textContent = `${b} · 0x${b.toString(16).toUpperCase()
      .padStart(2, '0')} · ${b.toString(2).padStart(8, '0')} · '${ch}'`;
  }
  const sel = S.selection;
  const f = fieldAt(S.cursor);
  S.focusField = f;
  const vs = f ? null : spanAt(S.cursor);
  $('#stat-context').textContent = f
    ? `${f.struct.name} · ${f.field.name}${f.field.meaning
        ? ` — ${f.field.meaning}` : ''}`
    : vs
    ? `${vs.name}${vs.note ? ` — ${vs.note}` : ''}`
    : sel
    ? txt('ui.sel_bytes_selected_0x_start', { sel: sel.length, start: fmt.hex(sel.start, 8) })
    : (S.scope.label || '');
  renderInterp();
}

function spanAt(off) {
  const m = S.volmap;
  if (!m || !m.covered || S.scope.file || S.scope.part === null) return null;
  for (const sp of m.spans) {
    if (!sp.length) continue;
    if (off >= sp.offset && off < sp.offset + sp.length) return sp;
  }
  return null;
}

const dirCache = new Map();

// What each volume's reader found damaged, as the server last said it. A
// damaged volume lists less than it held, so this goes wherever its files are
// listed or searched.
const damage = new Map();
const damageKey = (ev, part, snap) => `${ev ?? ''}:${part}:${snap ?? ''}`;

function noteDamage(rows, tell = false) {
  for (const row of rows || []) {
    const key = damageKey(row.evidence, row.part, row.snap);
    const before = damage.get(key)?.texts.length || 0;
    damage.set(key, row);
    if (tell && row.texts.length > before) {
      toast(txt('ui.damage.found', { volume: damageName(row) }));
    }
  }
}

const damageName = row => [S.exhibits?.length > 1 ? row.exhibit : null,
  row.volume || txt('ui.damage.this_volume')].filter(Boolean).join(' \u00b7 ');

const damageOf = part => damage.get(damageKey(
  part.ev_id ?? S.activeId, partOffset(part), snapParam(part)));

function damageHTML(rows, named = false) {
  return rows.filter(Boolean).map(row => `<div class="notice bad">${
    esc(named ? txt('ui.damage.search', { volume: damageName(row) })
              : txt('ui.damage.listing'))}<ul>${
    row.texts.map(t => `<li>${esc(t)}</li>`).join('')}</ul></div>`).join('');
}

// The damaged volumes among those a search covered: one, or all of them.
const damageSearched = part => [...damage.values()].filter(row =>
  part == null || (row.part === part && row.evidence === S.activeId));
const dirKey = (part, node, ev, snap) =>
  `${ev ?? S.activeId ?? '?'}:${part}:${node ?? 'root'}${snap != null ? `:s${snap}` : ''}`;

const walkCache = new Map();
const walkKey = (part, node) =>
  dirKey(partOffset(part), node, part && part.ev_id,
         part && part.snap);

async function fetchDir(part, nodeId, path, ev, snap = null) {
  const key = dirKey(part, nodeId, ev, snap);
  const hit = dirCache.get(key);
  if (hit) return hit;

  let r = await api.get('dir', { part, node: nodeId, path, types: 1,
                                 ev: ev ?? undefined,
                                 snap: snap ?? undefined });
  if (r.building) {
    const mft = r.task.name === 'mft-index';
    const done = await awaitTask(r.task, mft ? 'Indexing MFT' : r.task.label, { anyExhibit: true,
      modal: {
        title: mft ? txt('ui.indexing_master_file_table') : r.task.label,
        detail: mft ? txt('help.strata_reads_directory_tree_file_name_parent')
          : r.task.detail,
      },
    });
    if (!done) return { error: txt('messages.indexing_interrupted') };
    r = await api.get('dir', { part, node: nodeId, path, types: 1,
                               ev: ev ?? undefined,
                               snap: snap ?? undefined });
  }
  if (!r.error) dirCache.set(key, r);
  if (r.fs?.damage?.length) {
    noteDamage([{ evidence: ev ?? S.activeId, part: r.part, snap,
                  volume: (S.volumes?.partitions || []).find(
                    p => p.offset === r.part)?.slot, texts: r.fs.damage }]);
  }
  return r;
}

// A snapshot is carried on the part object: part.snap is a Windows shadow
// copy's index or an APFS snapshot's name. Every request for a file or a
// folder has to pass it on, or it is answered from the volume as it is now.
const snapParam = part =>
  (part && part.snap != null ? part.snap : undefined);
const snapNamed = part => (snapParam(part) == null ? null
  : part.snap_name || String(part.snap));

// What the case keeps of a file in a snapshot has it in `snap`.
function inSnapshot(part, kept) {
  if (!part || kept.snap == null || kept.snap === '') return part;
  return { ...part, ev_id: part.ev_id ?? S.activeId,
           snap: /^\d+$/.test(kept.snap) ? +kept.snap : kept.snap,
           snap_name: kept.snap_name || null };
}

let selectedRow = null;
function selectRow(el) {
  if (selectedRow === el) return;
  selectedRow?.classList.remove('is-on');
  selectedRow = el;
  el.classList.add('is-on');
}

function node({ label, tag, meta = null, cls = '', depth = 0,
                expandable = false, onClick, onMenu = null, expand = null,
                data = null, onPick = null, picked = false,
                pickTitle = '' }) {
  const el = document.createElement('div');
  el.className = 'node ' + cls + (meta ? ' has-meta' : '');
  if (data) for (const [k, v] of Object.entries(data)) el.dataset[k] = v;
  el.style.paddingLeft = (8 + depth * 14) + 'px';
  el.innerHTML = `<span class="twist">${expandable ? '▸' : ''}</span>${
    onPick ? `<input type="checkbox" class="pick"${picked ? ' checked' : ''}
                data-own-title="${esc(pickTitle)}"
                title="${esc(pickTitle)}" aria-label="${esc(pickTitle)}">` : ''}
    <span class="stack">
      <span class="label"></span>
      ${meta ? '<span class="meta"></span>' : ''}
    </span>${tag ? `<span class="tag">${tag}</span>` : ''}`;
  $('.label', el).textContent = label;
  if (meta) $('.meta', el).textContent = meta;
  // The tree pane is narrow and both lines ellipsise; the hover title keeps
  // the full text (a filesystem label, say) reachable.
  $('.stack', el).title = meta ? `${label}\n${meta}` : label;

  if (onPick) {
    const box = $('.pick', el);
    box.addEventListener('click', ev => ev.stopPropagation());
    box.addEventListener('change', () => onPick(box.checked, el));
  }

  let kids = null, loaded = false, busy = false;
  el.isOpen = false;

  el.toggle = async function (want) {
    if (!expandable || busy) return;
    const open = want === undefined ? !el.isOpen : want;
    if (open === el.isOpen && loaded) return;
    el.isOpen = open;
    el.classList.toggle('is-open', open);
    if (!kids) {
      kids = document.createElement('div');
      kids.className = 'kids';
      el.after(kids);
    }
    kids.hidden = !open;
    if (open && !loaded) {
      busy = true;
      el.classList.add('is-busy');
      try {
        loaded = (await expand(kids, depth + 1)) !== false;
      } finally {
        busy = false;
        el.classList.remove('is-busy');
      }
    }
    $('.twist', el).textContent = el.isOpen ? '▾' : '▸';
  };

  $('.twist', el).addEventListener('click', ev => {
    ev.stopPropagation();
    el.toggle();
  });
  el.addEventListener('click', ev => {
    ev.stopPropagation();
    selectRow(el);
    onClick(el);
    if (expandable && !el.isOpen) el.toggle(true);
  });
  if (onMenu) {
    el.addEventListener('contextmenu', ev => {
      ev.preventDefault();
      ev.stopPropagation();
      onMenu(ev, el);
    });
  }
  return el;
}

function partNumber(p, parts) {
  if (!p || p.allocated === false) return null;
  const list = parts || S.volumes?.partitions || [];
  let n = 0;
  for (const x of list) {
    if (x.allocated === false || x.lvm || x.ldm || x.md || x.android || x.apfs
        || x.lost) continue;
    n += 1;
    if (x.offset === p.offset) return n;
  }
  return null;
}

const logicalRegion = p => !!(p && p.logical);

function partName(p, parts) {
  if (!p) return txt('ui.whole_image');
  if (p.allocated === false) return p.lvm || p.ldm || p.md || p.android ? p.type
    : txt('ui.unpartitioned_space');
  if (logicalRegion(p) || p.memory) return p.slot;
  // A logical volume has a name of its own, and no number in any table.
  if (p.lvm || p.ldm || p.md || p.android) return p.name;
  if (p.lost) return p.label ? `${p.slot} “${p.label}”` : p.slot;
  if (p.apfs) return p.name ? `${p.slot} “${p.name}”` : p.slot;
  const n = partNumber(p, parts);
  // The name the partition table gives the partition (as FTK Imager and
  // Disk Management show it); a partition with none, as on an MBR disk, is
  // titled by its filesystem's label instead.
  const name = p.name || p.label;
  return `Partition ${n === null ? '?' : n}${name ? ` “${name}”` : ''}`;
}

function partDetail(p) {
  if (p.allocated === false) return fmt.bytes(p.size);
  const parts = [fmt.bytes(p.size), p.detected || p.type || 'unrecognised'];
  // The title carries the partition's name; the filesystem's own label is a
  // separate thing and is shown here when there is both.
  if (p.name && p.label) parts.push(txt('ui.part.volume_label', { name: p.label }));
  return parts.join(' · ');
}

function partLabel(p, parts) {
  if (p.allocated === false) {
    return txt('ui.unpartitioned_space_size_0x_offset', { size: fmt.bytes(p.size), offset: fmt.hex(p.offset, 10) });
  }
  const fs = p.detected || p.type || 'unrecognised';
  return `${partName(p, parts)} (${fmt.bytes(p.size)} · ${fs}) · `
       + `0x${fmt.hex(p.offset, 10)}`;
}

function partLines(p, parts) {
  return { label: partName(p, parts), meta: partDetail(p) };
}

function renderTree() {
  const t = $('#tree');
  t.innerHTML = '';
  selectedRow = null;
  if (!S.open) {
    t.innerHTML = `<p class="empty">${txt('ui.open_image_see_volume_structure')}</p>`;
    return;
  }

  const items = (S.exhibits && S.exhibits.length)
    ? S.exhibits
    : [{ evidence_id: S.evidenceId ?? null, label: S.image.segments[0],
         path: S.image.segments[0], size: S.image.size,
         format: S.image.format, volumes: S.volumes }];

  const head = document.createElement('div');
  head.className = 'group-head';
  head.textContent = items.length === 1
    ? `${S.volumes.scheme} · ${fmt.bytes(S.image.size)}`
    : `${items.length} exhibits`;
  t.appendChild(head);

  for (const ev of items) {
    const active = ev.evidence_id === S.activeId;
    const vols = (ev.volumes || {});
    const parts = vols.partitions || [];

    const root = node({
      label: ev.label || ev.path,
      meta: `${ev.format || ''} · ${fmt.bytes(ev.size)}`.replace(/^ · /, ''),
      cls: 'exhibit-root' + (active ? ' is-active' : ''),
      data: { ev: ev.evidence_id ?? '' },
      depth: 0,
      expandable: true,
      onClick: async () => {
        if (!await useExhibit(ev)) return;
        const only = parts.length === 1 ? parts[0] : null;
        if (only && logicalRegion(only)) {
          setScope(only.offset, only.size, ev.label || ev.path, only);
          return previewRoot(only);
        }
        setScope(null, S.image.size, ev.label || ev.path, S.image);
        showLayout(ev);
      },
      onMenu: (mev, row) => exhibitMenu(mev, ev, items.length, row),
      expand: async (holder, depth) => {
        const only = parts.length === 1 ? parts[0] : null;
        if (only && logicalRegion(only)) {
          if (!await useExhibit(ev)) return;
          return listInto(holder, only, null, depth, '/', ev.label || '/');
        }
        for (const part of parts) {
          holder.appendChild(partitionNode(ev, part, parts, depth));
        }
      },
    });
    t.appendChild(root);
    if (active) root.toggle(true);
  }
  markListScope();
}

function showLayout(ev) {
  const vols = ev.volumes || {};
  const parts = vols.partitions || [];
  dirView.entries = [];
  dirView.trail = [];
  dirView.id = undefined;
  dirView.self = null;
  dirView.name = ev.label || ev.path;

  const live = parts.filter(p => p.allocated !== false).length;
  const gaps = parts.length - live;
  const rows = parts.map(p => {
    const cls = p.allocated === false ? 'gap' : '';
    return `<div class="layout-row ${cls}" data-off="${p.offset}">
      <span class="nm">${esc(partLabel(p, parts))}</span>
      <span class="sl">${esc(p.slot || '')}</span>
    </div>`;
  }).join('');

  dirSet(ev.label || ev.path,
         `${vols.scheme || 'layout'} · ${txt('ui.count.partitions',
           { count: live })}${gaps ? ` · ${txt('ui.count.gaps',
           { count: gaps })}` : ''}`,
         rows || `<p class="empty">${txt('ui.volume_layout_could_read')}</p>`);

  $$('#dirlist .layout-row').forEach(el => el.addEventListener('click', () => {
    const p = parts.find(x => x.offset === +el.dataset.off);
    if (!p) return;
    $$('#dirlist .layout-row').forEach(r => r.classList.remove('is-on'));
    el.classList.add('is-on');
    selectPartition(ev, p);
  }));
}

async function selectPartition(ev, p) {
  if (!await useExhibit(ev)) return;
  S.lastPick = { kind: 'partition', ev, p };
  setScope(p.offset, p.size, partLabel(p, S.volumes?.partitions), p);
  if (p.allocated === false) {
    return previewNone(txt('messages.unpartitioned_space_filesystem_list'));
  }
  if (p.memory) return showMemProcesses();
  if (await maybeUnlock(p, false)) return;
  previewRoot(p);
}

function partitionMenu(mev, ev, p, row) {
  const mountable = p.allocated !== false && !!p.detected;
  openMenu(mev.clientX, mev.clientY, [
    { label: txt('ui.hash_every_file_volume'),
      hint: mountable ? 'MD5, SHA-1 and SHA-256' : '',
      disabled: !mountable,
      why: p.allocated === false
        ? txt('help.unpartitioned_space_holds_files_hash_carve_instead')
        : txt('messages.filesystem_identified_here_files_walk'),
      action: async () => {
        if (!await useExhibit(ev)) return;
        hashScope(p, 'all', null, partName(p, partsOf(ev)));
      } },
    (on => ({
      label: on ? txt('ui.list_only_this_volume')
                : txt('ui.list_all_in_volume'),
      disabled: !mountable,
      why: txt('messages.recurse_needs_filesystem'),
      action: async () => {
        if (!await useExhibit(ev)) return;
        toggleListAll(!on, p, null, ev);
      },
    }))(isListScope(p, null)),
    { label: txt('ui.verify_file_types'),
      disabled: !mountable,
      why: txt('messages.filesystem_identified_here'),
      action: async () => {
        if (!await useExhibit(ev)) return;
        setScope(p.offset, p.size, partLabel(p, partsOf(ev)), p);
        $('#btn-filetypes')?.click();
      } },
  ], row);
}

function partsOf(ev) {
  return (ev.volumes || {}).partitions || S.volumes?.partitions || [];
}

function partitionNode(ev, p, parts, depth) {
  const { label, meta } = partLines(p, parts);
  return node({
    label,
    meta,
    onMenu: (mev, row) => partitionMenu(mev, ev, p, row),
    onPick: p.allocated !== false && p.detected
      ? on => toggleListAll(on, p, null, ev) : null,
    picked: isListScope(p, null),
    pickTitle: txt('ui.tree.list_volume'),
    tag: p.lvm ? 'LVM' : p.ldm ? 'Dynamic' : p.md ? 'RAID' : p.android ? 'Android' : p.apfs ? 'APFS'
      : p.lost ? 'Not in table' : p.slot,
    cls: p.allocated === false ? 'gap' : '',
    depth,
    data: { part: p.offset, ev: ev.evidence_id ?? '' },
    expandable: p.allocated !== false && !p.memory,
    onClick: () => selectPartition(ev, p),
    expand: async (holder, d) => {
      if (!await useExhibit(ev)) {
        holder.innerHTML = `<div class="empty" style="padding-left:${
          8 + d * 14}px">${txt('ui.could_switch_exhibit')}</div>`;
        return;
      }
      return listInto(holder, p, null, d, '/', partName(p, parts) + ' · /');
    },
  });
}

function markActiveExhibit() {
  $$('#tree .exhibit-root').forEach(el => {
    el.classList.toggle('is-active',
                        +el.dataset.ev === S.activeId);
  });
}

// One exhibit is chosen at a time, and the last one asked for is the one that
// counts. An answer that comes after something else was chosen changes nothing,
// or the bytes of one exhibit would be shown under the name of another.
const choosing = { turn: 0, engine: null, line: Promise.resolve() };

function useExhibit(ev) {
  const id = ev.evidence_id;
  if (id == null) return Promise.resolve(true);
  const turn = ++choosing.turn;
  const mine = choosing.line.then(async () => {
    if (turn !== choosing.turn) return false;
    if (id === S.activeId && (choosing.engine ?? id) === id) return true;
    choosing.engine = id;
    const r = await api.post('evidence/select', { evidence_id: id });
    if (turn !== choosing.turn) return false;
    if (r.error) {
      choosing.engine = S.activeId;
      toast(r.error);
      return false;
    }
    if (id !== S.activeId) switchTo(r, { keepTree: true });
    return true;
  });
  choosing.line = mine.catch(() => { choosing.engine = null; });
  return mine;
}

// The exhibit that a file's volume belongs to, and the one whose bytes are on
// show. What is read or recorded for them names it, whatever is chosen since.
const ownerOf = part => part?.ev_id ?? S.activeId;
const shownExhibit = () => S.scope.ev ?? S.activeId;

// The answer to something asked about the exhibit now chosen, or null where
// another has been chosen since: it would be shown and kept as that one's.
// Given a name for what was asked, it says that it was dropped.
async function ofChosen(answer, what = null) {
  const asked = S.activeId;
  const r = await answer;
  if (S.activeId === asked) return r;
  if (what) saidElsewhere(what, asked);
  return null;
}

function saidElsewhere(what, id) {
  toast(txt('messages.task.other_exhibit',
            { what, exhibit: exhibitName(id) || id }));
}

// An exhibit's name, for where more than one is in the case.
const exhibitName = id =>
  (S.exhibits || []).find(x => x.evidence_id === id)?.label;
const nameIfSeveral = id =>
  ((S.exhibits || []).length > 1 && exhibitName(id)) || '';

function exhibitMenu(mev, ev, total, row) {
  if (ev.evidence_id == null) return;
  const name = ev.label || ev.path;
  openMenu(mev.clientX, mev.clientY, [
    { label: txt('ui.verify_acquisition_hashes'),
      hint: txt('ui.reads_whole_image'),
      action: async () => {
        if (!await useExhibit(ev)) return;
        runVerify();
      } },
    null,
    { label: txt('ui.remove_name_case', { name: name }),
      hint: txt('ui.deletes_work'),
      action: () => removeExhibit(ev) },
  ], row);
}

const HOLDING_KEYS = {
  bookmarks: 'ui.holdings.bookmarks',
  tagged_items: 'ui.holdings.tagged_items',
  saved_searches: 'ui.holdings.saved_searches',
  file_hashes: 'ui.holdings.file_hashes',
  artefacts: 'ui.holdings.artefacts',
  attack_tags: 'ui.holdings.attack_tags',
  report_rows: 'ui.holdings.report_rows',
  type_mismatches: 'ui.holdings.type_mismatches',
  content_index: 'ui.holdings.content_index',
};

async function removeExhibit(ev) {
  const got = await api.post('evidence/holdings',
                             { evidence_id: ev.evidence_id });
  if (got.error) return toast(got.error);

  const lines = Object.entries(got.holdings || {}).map(([k, n]) =>
    (HOLDING_KEYS[k]
      ? txt(HOLDING_KEYS[k], { count: n, n: n.toLocaleString() })
      : `${n.toLocaleString()} ${k}`));

  $('#remove-what').textContent = got.label || got.path;
  $('#remove-path').textContent = got.path;
  $('#remove-holdings').innerHTML = lines.length
    ? `<p>${txt('ui.deletes_permanently')}</p><ul>${
        lines.map(l => `<li>${esc(l)}</li>`).join('')}</ul>`
    : `<p>${txt('help.nothing_been_recorded_against_exhibit_yet_nothing')}</p>`;
  const dlg = $('#dlg-remove');
  dlg.dataset.ev = ev.evidence_id;
  dlg.returnValue = '';
  dlg.showModal();
}

$('#dlg-remove')?.addEventListener('close', async () => {
  const dlg = $('#dlg-remove');
  if (dlg.returnValue !== 'ok') return;
  const id = +dlg.dataset.ev;
  const r = await api.post('evidence/remove', { evidence_id: id });
  if (r.error) return toast(r.error);
  toast(txt('help.exhibit_removed_case_evidence_file_itself_untouched', { exhibit: r.removed?.label || 'The exhibit' }));
  clearTimelinePanel();
  switchTo(r);
});

function lockedNote(holder, part, why, depth) {
  const el = document.createElement('div');
  el.className = 'empty locked';
  el.style.paddingLeft = (8 + depth * 14) + 'px';
  el.innerHTML = `${esc(why)} <button class="linkish" type="button">${
    txt('ui.list_into.unlock')}</button>`;
  $('button', el).addEventListener('click', async ev => {
    ev.stopPropagation();
    if (await maybeUnlock(part)) return;
    renderTree();
  });
  holder.appendChild(el);
}

function freeSpaceNote(holder, part, left, depth, again) {
  const el = document.createElement('div');
  el.className = 'empty';
  el.style.paddingLeft = (8 + depth * 14) + 'px';
  el.innerHTML = `${esc(txt('ui.free_search.note', {
    done: fmt.bytes(left.searched), free: fmt.bytes(left.free) }))}
    <button class="linkish" type="button">${
    txt('ui.free_search.go')}</button>`;
  $('button', el).addEventListener('click', async ev => {
    ev.stopPropagation();
    const t = await api.post('free-space',
      { part: part.offset, ev: part.ev_id ?? undefined });
    const r = await awaitTask(t, txt('ui.free_search.title'), {
      modal: { title: txt('ui.free_search.title'),
               detail: txt('ui.free_search.detail') },
    });
    if (!r) return;
    toast(txt('ui.free_search.found', { count: r.found }));
    dirCache.clear();
    walkCache.clear();
    again();
    previewRoot(part);
  });
  holder.appendChild(el);
}

async function listInto(holder, part, nodeId, depth, path, dirName) {
  const r = await fetchDir(part.offset, nodeId, path, part.ev_id);
  if (r.error) {
    const pad = `padding-left:${8 + depth * 14}px`;
    if (r.encrypted) return lockedNote(holder, part, r.error, depth);
    holder.innerHTML = `<div class="empty" style="${pad}">${esc(r.error)}</div>`;
    return false;
  }

  const frag = document.createDocumentFragment();
  if (r.locked) lockedNote(frag, part, r.locked, depth);
  if (r.fs?.free_search && (nodeId == null || nodeId === r.root_node)) {
    freeSpaceNote(frag, part, r.fs.free_search, depth, () => {
      holder.innerHTML = '';
      listInto(holder, part, nodeId, depth, path, dirName);
    });
  }
  if (r.fs?.damage?.length && (nodeId == null || nodeId === r.root_node)) {
    const el = document.createElement('div');
    el.className = 'empty is-damaged';
    el.style.paddingLeft = (8 + depth * 14) + 'px';
    el.textContent = txt('ui.damage.tree');
    el.title = r.fs.damage.join('\n');
    frag.appendChild(el);
  }
  for (const e of r.entries.filter(x => !x.deleted)
    .concat(r.entries.filter(x => x.deleted))) {
    const childId = nodeValue(e);
    frag.appendChild(node({
      label: e.tree_label || e.name,
      meta: e.tree_label
        ? ([e.source_size != null ? fmt.bytes(e.source_size)
                                  : e.source_size_text,
            e.filesystem].filter(Boolean).join(' \u00b7 ') || null)
        : (e.locked ? txt('ui.tree.locked') : null),
      tag: e.tree_slot !== undefined ? e.tree_slot
           : (e.is_dir ? '' : fmt.bytes(e.size_was ?? e.size)),
      cls: (e.deleted ? 'deleted ' : '') + (e.system ? 'system' : ''),
      depth,
      data: { node: childId == null ? '' : String(childId) },
      expandable: !!e.is_dir,
      onClick: () => showEntry(e, part,
                               { entries: r.entries, name: dirName, id: nodeId }),
      onMenu: (ev, row) =>
        openMenu(ev.clientX, ev.clientY, entryMenu(e, part), row),
      onPick: e.is_dir ? on => toggleListAll(on, part, e) : null,
      picked: e.is_dir && isListScope(part, childId),
      pickTitle: txt('ui.tree.list_below'),
      expand: (sub, d) => listInto(sub, part, childId, d, e.path, e.name),
    }));
  }
  if (!r.entries.length) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.style.paddingLeft = (8 + depth * 14) + 'px';
    empty.textContent = txt('messages.empty_directory');
    frag.appendChild(empty);
  }
  holder.appendChild(frag);
  markListScope();
}

function isListScope(part, nodeId) {
  return !!dirView.recursive && sameVolume(part, dirView.part)
         && String(nodeId ?? '') === String(dirView.id ?? '');
}

function markListScope() {
  const tree = $('#tree');
  if (!tree) return;
  tree.classList.toggle('is-scoped', !!dirView.recursive);
  $$('#tree .node.is-scope').forEach(el => el.classList.remove('is-scope'));
  $$('#tree .pick').forEach(box => {
    box.checked = false;
    box.disabled = false;
    const own = box.dataset.ownTitle || '';
    box.title = own;
    box.setAttribute('aria-label', own);
  });
  if (!dirView.recursive) return;
  const sel = dirView.id === null || dirView.id === undefined
    ? `#tree .node[data-part="${partOffset(dirView.part)}"]`
    : `#tree .node[data-node="${dirView.id}"]`;
  for (const row of $$(sel)) {
    row.classList.add('is-scope');
    const box = $('.pick', row);
    if (box) box.checked = true;
    const kids = row.nextElementSibling;
    if (!kids || !kids.classList.contains('kids')) continue;
    for (const b of $$('.pick', kids)) {
      b.checked = true;
      b.disabled = true;
      const why = txt('ui.tree.included_in_scope');
      b.title = why;
      b.setAttribute('aria-label', why);
    }
  }
}

function toggleListAll(on, part, e, ev = null) {
  if (on) return listAllBelow(part, e);
  if (e) return showEntry(e, part);
  return ev ? selectPartition(ev, part) : previewRoot(part);
}

function activeView() {
  return document.querySelector('.view.is-on')?.dataset.view || null;
}

function clearViewer() {
  setEmptyScope(txt('ui.viewer.no_selection'), null);
  $('#inspect').innerHTML =
    `<p class="empty">${txt('ui.viewer.select_item')}</p>`;
  previewNone(txt('ui.viewer.select_item'));
  S.scopeView = null;
}

function setScope(part, size, label, meta) {
  S.scope = { part, size, label, entry: null, stream: null,
              extents: null, chunks: null, ev: S.activeId, snap: null };
  S.scopeView = activeView();
  S.profile = profileCache.get(profileKey(part)) || null;
  S.cursor = 0;
  S.selection = null;
  hex.cache = { off: -1, data: new Uint8Array(0) };
  $('#hex-scope').textContent = label;
  hex.scrollTo(0);
  updateStatus();
  loadStructures();
  loadVolumeMap();
  if (meta) showPartition(meta);
  if (S.profile) { renderLegend(); core.draw(); } else runProfile();
}

function scopedTo(part) {
  return S.scope.part === partOffset(part) && S.scope.ev === S.activeId
         && !S.scope.file && !S.scope.empty;
}

async function revealInTree(part, nodeId) {
  const tree = $('#tree');
  if (!tree) return;

  const kidsOf = el => (el && el.nextElementSibling &&
    el.nextElementSibling.classList.contains('kids'))
    ? el.nextElementSibling : null;

  const root = $(`#tree .exhibit-root[data-ev="${S.activeId}"]`);
  if (!root) return;
  if (!root.isOpen) await root.toggle(true);

  let holder = kidsOf(root);
  if (!holder) return;

  const want = partOffset(part);
  const prow = [...holder.children].find(
    el => el.dataset && el.dataset.part === String(want));
  if (prow) {
    if (!prow.isOpen) await prow.toggle(true);
    holder = kidsOf(prow);
    if (!holder) return;
  }

  const chain = [...(dirView.trail || []).map(t => t.id), nodeId]
    .filter(id => id !== null && id !== undefined);
  let last = prow || root;
  for (const id of chain) {
    const row = [...holder.children].find(
      el => el.dataset && el.dataset.node === String(id));
    if (!row) break;
    last = row;
    if (!row.isOpen) await row.toggle(true);
    const next = kidsOf(row);
    if (!next) break;
    holder = next;
  }
  if (last && last !== root) {
    selectRow(last);
    last.scrollIntoView({ block: 'nearest' });
  }
}

function setEmptyScope(label, part) {
  S.scope = { part: partOffset(part), size: 0, label, entry: null,
              stream: null, extents: null, chunks: null, empty: true,
              ev: S.activeId, snap: null };
  S.scopeView = activeView();
  S.profile = null;
  S.cursor = 0;
  S.selection = null;
  hex.cache = { off: -1, data: new Uint8Array(0) };
  $('#hex-scope').textContent = label;
  hex.scrollTo(0);
  S.structures = [];
  fieldIndex = [];
  S.focusField = null;
  S.volmap = null;
  updateStatus();
  core.draw();
}

function setFileScope(entry, part, size, label, stream = null,
                     extents = null, chunks = null) {
  S.scope = { part: partOffset(part), size: size || 0, label,
              entry, stream, file: true, extents: extents || null,
              chunks: chunks || null, ev: S.activeId,
              snap: snapParam(part) ?? null, snap_name: snapNamed(part) };
  S.scopeView = activeView();
  S.profile = profileCache.get(profileKey(partOffset(part), S.scope)) || null;
  S.cursor = 0;
  S.selection = null;
  hex.cache = { off: -1, data: new Uint8Array(0) };
  $('#hex-scope').textContent = label;
  hex.scrollTo(0);
  S.structures = [];
  fieldIndex = [];
  S.focusField = null;
  S.volmap = null;
  updateStatus();
  if (S.profile) { renderLegend(); core.draw(); } else runProfile();
}

// Most of what is listed this way is text from the evidence, so it is escaped
// here: `Smith <a@b>` is a name, not markup. A cell that is markup says so.
const markup = html => ({ html });

function kv(pairs) {
  const cell = v => (v && typeof v === 'object' && 'html' in v ? v.html
    : esc(v == null ? '' : v));
  return `<dl class="kv">${pairs.filter(Boolean).map(([k, v, num]) =>
    `<dt>${cell(k)}</dt><dd class="${num ? 'num' : ''}">${cell(v)}</dd>`)
    .join('')}</dl>`;
}

// What a RAID set is made of, as the inspector lists it.
function raidRows(a) {
  if (a['snapshot id']) {
    return [[txt('ui.kv.snapshot'), a.snapshot],
            [txt('ui.kv.snapshot_taken'), fmt.time(a['snapshot taken'])],
            [txt('ui.kv.snapshot_in'), a['member 1']]];
  }
  const rows = [[txt('ui.kv.raid_level'), a.level || '']];
  if (a['chunk size']) rows.push([txt('ui.kv.raid_chunk'), fmt.bytes(a['chunk size'])]);
  if (a.layout) rows.push([txt('ui.kv.raid_layout'), a.layout]);
  if (a['read from']) rows.push([txt('ui.kv.raid_read_from'), a['read from']]);
  for (const k of Object.keys(a).filter(k => /^member \d+$/.test(k))) {
    rows.push([k.replace('member', txt('ui.kv.raid_member')), a[k]]);
  }
  return rows;
}

// The states of the disk that its image keeps inside it, each with a button
// that opens it as an exhibit beside this one.
function snapshotRows(img) {
  if (!(img.snapshots || []).length) return '';
  return `<h3>${esc(txt('ui.snapshots.title'))}</h3>
    ${kv(img.snapshots.map((s, i) => [s.name || s.id,
      markup(`${esc(fmt.time(s.taken))} <button type="button" class="ghost" data-inner="${i}">${
        esc(txt('ui.snapshots.open'))}</button>`)]))}`;
}

async function openInnerSnapshot(img, s, path) {
  const name = txt('ui.snapshots.name', { image: img.segments[0],
                                          snapshot: s.name || s.id });
  await openDefinition({ name: name.slice(0, 80), level: 'snapshot',
                         snapshot: s.id, members: [{ path }] },
                       { add: true, examiner: examinerName() });
}

// A memory image's container facts: how much was captured, and what the
// header claims (labelled as the header's by the engine), in its order.
function memoryRows(img) {
  const m = img.memory;
  const skip = new Set(['container size on disk', 'captured memory',
                        'physical runs', 'address space']);
  const extra = Object.entries(img.acquisition || {})
    .filter(([k]) => !skip.has(k))
    .map(([k, v]) => [k, typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v)]);
  return `<h3>${txt('ui.show_partition.memory')}</h3>
    ${kv([
      [txt('ui.kv.captured'), fmt.bytes(m.captured_bytes)],
      [txt('ui.kv.address_space'), fmt.bytes(m.address_space)],
      [txt('ui.kv.physical_runs'), (m.runs || []).length.toLocaleString()],
      ...extra,
    ])}`;
}

// What the memory itself says about the machine: found by the engine from
// the page tables and the kernel's own debug record, once per exhibit.
async function loadMemIdent() {
  const key = String(S.activeId ?? 'single');
  S.memIdent = S.memIdent || {};
  let r = S.memIdent[key];
  if (!r) {
    const el = $('#mem-ident');
    if (el) {
      el.innerHTML = `<h3>${txt('ui.mem.os')}</h3>
        <p class="empty">${txt('ui.mem.identifying')}</p>`;
    }
    const t = await api.post('memory/identify', {});
    r = await awaitTask(t, txt('ui.mem.identifying'));
    if (!r) return;
    S.memIdent[key] = r;
  }
  const el = $('#mem-ident');
  if (el && String(S.activeId ?? 'single') === key) {
    el.innerHTML = memIdentRows(r);
    bindMemPdb(key);
  }
}

// As a tree: each process under the parent the engine could name (on
// Windows the same parent PID, created before it; on Linux the parent the
// kernel points at); depth indents the name.
function memTreeOrder(ps) {
  const depth = new Map();
  let order = ps;
  if (S.memTree) {
    const kids = new Map();
    ps.forEach((p, i) => {
      const k = p.parent ?? -1;
      if (!kids.has(k)) kids.set(k, []);
      kids.get(k).push(i);
    });
    order = [];
    const seen = new Set();
    const walk = (i, d) => {
      if (seen.has(i)) return;
      seen.add(i); depth.set(i, d); order.push(ps[i]);
      (kids.get(i) || []).forEach(j => walk(j, d + 1));
    };
    (kids.get(-1) || []).forEach(i => walk(i, 0));
    ps.forEach((_, i) => walk(i, 0));
  }
  return { order, depth };
}

// Linux processes: the task list, the PID table and the scan side by side.
function showMemLinuxProcesses(r) {
  const title = txt('ui.mem.processes');
  const ps = r.processes || [];
  const { order, depth } = memTreeOrder(ps);
  const where = p => [p.on_list && 'ui.mem.linux_in_list', p.in_table && 'ui.mem.linux_in_table',
                      p.in_scan && 'ui.mem.linux_in_scan'].filter(Boolean).map(k => txt(k)).join(', ');
  const rows = order.map(p => `
    <tr${p.on_list || p.in_table ? ` class="mem-proc" data-task="${esc(p.task)}"` : ''}>
      <td class="num">${esc(String(p.pid ?? '—'))}</td>
      <td class="num">${esc(String(p.ppid ?? '—'))}</td>
      <td class="nm" style="padding-left:${8 + 16 * (depth.get(ps.indexOf(p)) || 0)}px">${esc(p.name ?? '—')}</td>
      <td class="num">${esc(String(p.uid ?? '—'))}</td>
      <td class="dt">${fmt.time(p.created)}</td>
      <td class="ty2">${p.state ? esc(txt('ui.mem.linux_state_' + p.state)) : '—'}${p.kernel_thread ? `, ${esc(txt('ui.mem.linux_kernel_thread'))}` : ''}</td>
      <td class="num">${esc(String(p.threads ?? '—'))}</td>
      <td class="ty2">${esc(where(p))}</td>
      <td class="ty2">${esc(p.task)}</td>
    </tr>`).join('');
  dirSet(title,
         txt('ui.mem.linux_count', { listed: r.listed.toLocaleString(), table: r.in_table.toLocaleString(),
                                     scanned: r.scanned.toLocaleString() }),
         `<p><button class="ghost" id="mem-show-modules">${esc(txt('ui.mem.modules'))}</button>
           <button class="ghost" id="mem-show-network">${esc(txt('ui.mem.network'))}</button>
           <button class="ghost" id="mem-show-keys">${esc(txt('ui.mem.keys'))}</button>
           <button class="ghost" id="mem-tree">${esc(txt(S.memTree ? 'ui.mem.as_list' : 'ui.mem.as_tree'))}</button>
           <span class="hint">${esc(txt('ui.mem.linux_hint'))}</span></p>
         ${(r.findings || []).length ? `<div class="notice bad">${r.findings.map(esc).join('<br>')}</div>` : ''}
         <table class="dv-list">
           <thead><tr><th>${txt('ui.mem.pid')}</th><th>${txt('ui.mem.ppid')}</th>
             <th>${txt('ui.mem.name')}</th><th>${txt('ui.mem.linux_user')}</th>
             <th>${txt('ui.mem.created')}</th><th>${txt('ui.mem.linux_state')}</th>
             <th>${txt('ui.mem.threads')}</th><th>${txt('ui.mem.where')}</th>
             <th>${txt('ui.mem.object')}</th></tr></thead>
           <tbody>${rows}</tbody></table>`);
  $('#mem-show-modules')?.addEventListener('click', () => showMemLinuxModules());
  $('#mem-show-network')?.addEventListener('click', () => showMemLinuxNetwork());
  $('#mem-show-keys')?.addEventListener('click', () => showMemKeys());
  $('#mem-tree')?.addEventListener('click', () => { S.memTree = !S.memTree; showMemProcesses(); });
  document.querySelectorAll('tr.mem-proc').forEach(tr => {
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => showMemLinuxProcess(ps.find(p => p.task === tr.dataset.task)));
  });
}

async function showMemLinuxProcess(p) {
  const token = Symbol();
  pvToken = token;
  const title = txt('ui.mem.linux_process', { name: p.name ?? '—', pid: p.pid ?? '—' });
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  const show = body => {
    dirSet(title, '', back + body);
    $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  };
  show(`<p class="empty">${esc(txt('ui.mem.modules_reading'))}</p>`);
  const t = await api.post('memory/linux/process', { task: p.task });
  const r = await awaitTask(t, txt('ui.mem.modules_reading'));
  if (pvToken !== token || !r) return;
  if (r.unavailable) return show(`<div class="notice bad">${esc(r.unavailable)}</div>`);
  const q = r.process;
  const ids = (...k) => k.map(f => q[f] ?? '—').join(', ');
  const none = txt('ui.mem.not_in_memory');
  const own = !q.kernel_thread;
  const rows = [
    own && ['ui.mem.linux_arguments', r.arguments ? r.arguments.map(a =>
      `<div class="nm">${esc(a) || '&nbsp;'}</div>`).join('') : esc(none)],
    own && ['ui.mem.linux_program', esc(r.exe ?? none)],
    ['ui.mem.current_directory', esc(r.cwd ?? none)],
    ['ui.mem.linux_users', esc(ids('uid', 'euid', 'suid', 'fsuid'))],
    ['ui.mem.linux_groups', esc(ids('gid', 'egid', 'sgid', 'fsgid'))],
  ].filter(Boolean);
  const env = r.environment || [];
  const open = r.open_files?.files || [];
  const flaws = r.open_files?.findings || [];
  const files = `<details class="mem-env" open><summary>${esc(txt('ui.mem.linux_files',
      { n: open.length.toLocaleString() }))}</summary>
    ${flaws.length ? `<div class="notice">${flaws.map(esc).join('<br>')}</div>` : ''}
    <table class="dv-list"><thead><tr><th>${txt('ui.mem.linux_fd')}</th>
      <th>${txt('ui.mem.name')}</th><th>${txt('ui.mem.linux_file_type')}</th>
      <th>${txt('ui.mem.linux_file_access')}</th><th>${txt('ui.mem.linux_file_position')}</th>
      <th>${txt('ui.mem.linux_inode')}</th></tr></thead>
    <tbody>${open.map(f => `<tr>
      <td class="num">${esc(String(f.fd))}${f.thread == null ? '' : ` (${esc(txt('ui.mem.linux_thread', { n: f.thread }))})`}</td>
      <td class="nm">${esc(f.name ?? '—')}</td><td class="ty2">${esc(f.type ?? '—')}</td>
      <td class="ty2">${esc(f.access ?? '—')}</td>
      <td class="num">${esc(String(f.position ?? '—'))}</td>
      <td class="num">${esc(String(f.inode ?? '—'))}</td></tr>`).join('')}
    </tbody></table></details>`;
  show(`${(r.findings || []).length ? `<div class="notice">${r.findings.map(esc).join('<br>')}</div>` : ''}
    ${r.renamed_itself ? `<div class="notice">${esc(txt('ui.mem.linux_renamed'))}</div>` : ''}
    <table class="dv-list"><tbody>${rows.map(([k, v]) =>
      `<tr><th>${esc(txt(k))}</th><td class="nm">${v}</td></tr>`).join('')}</tbody></table>
    ${own ? `<details class="mem-env" open><summary>${esc(txt('ui.mem.environment',
      { n: env.length.toLocaleString() }))}</summary>
      <table class="dv-list"><tbody>${env.map(([k, v]) =>
        `<tr><th class="nm">${esc(k)}</th><td class="nm">${esc(v)}</td></tr>`).join('')}
      </tbody></table></details>` : ''}
    ${own || open.length ? files : ''}`);
}

// A list of the Linux kernel's, read in the background and shown as a table.
async function showMemLinuxList(title, endpoint, reading, count, head, rowsOf) {
  const token = Symbol();
  pvToken = token;
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  const show = (sub, body) => {
    dirSet(title, sub, back + body);
    $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  };
  show('', `<p class="empty">${esc(reading)}</p>`);
  const t = await api.post(endpoint, {});
  const r = await awaitTask(t, reading);
  if (pvToken !== token || !r) return;
  if (r.unavailable) return show('', `<div class="notice bad">${esc(r.unavailable)}</div>`);
  show(count(r), `${(r.findings || []).length
    ? `<div class="notice bad">${r.findings.map(esc).join('<br>')}</div>` : ''}
    <table class="dv-list"><thead><tr>${head.map(k => `<th>${esc(txt(k))}</th>`).join('')}</tr></thead>
    <tbody>${rowsOf(r)}</tbody></table>`);
}

// Kernel modules: the list, /sys/module, the address tree and the scan.
function showMemLinuxModules() {
  const where = m => m.on_list && m.in_sysfs && m.in_tree && m.in_scan
    ? txt('ui.mem.linux_mod_all') : [m.on_list && 'ui.mem.linux_mod_list', m.in_sysfs && 'ui.mem.linux_mod_sysfs',
      m.in_tree && 'ui.mem.linux_mod_tree', m.in_scan && 'ui.mem.linux_in_scan']
      .filter(Boolean).map(k => txt(k)).join(', ');
  return showMemLinuxList(
    txt('ui.mem.modules'), 'memory/modules', txt('ui.mem.modules_reading'),
    r => txt('ui.mem.linux_mod_count', { n: r.modules.length.toLocaleString(), listed: r.listed.toLocaleString() }),
    ['ui.mem.name', 'ui.mem.base', 'ui.mem.size', 'ui.mem.linux_state', 'ui.mem.linux_mod_uses',
     'ui.mem.linux_mod_used_by', 'ui.mem.linux_mod_taints', 'ui.mem.linux_mod_version', 'ui.mem.where'],
    r => r.modules.map(m => `<tr>
      <td class="nm">${esc(m.name || '—')}</td><td class="ty2">${esc(m.base ?? '—')}</td>
      <td class="num">${m.size == null ? '—' : fmt.bytes(m.size)}</td>
      <td class="ty2">${esc(m.state ?? '—')}</td><td class="num">${esc(String(m.uses ?? '—'))}</td>
      <td class="nm">${esc(m.used_by.join(', '))}</td><td class="ty2">${esc(m.taints ?? '—')}</td>
      <td class="ty2">${esc(m.version || m.srcversion || '')}</td>
      <td class="ty2">${esc(where(m))}</td></tr>`).join(''));
}

// Sockets from the kernel's tables and the processes' open files.
function showMemLinuxNetwork() {
  const end = (a, p) => a == null && p == null ? '—'
    : `${esc(a ?? '?')}${p != null ? ':' + p : ''}`;
  return showMemLinuxList(
    txt('ui.mem.network'), 'memory/network', txt('ui.mem.linux_net_reading'),
    r => txt('ui.mem.network_count', { n: r.connections.length.toLocaleString() }),
    ['ui.mem.net_proto', 'ui.mem.net_local', 'ui.mem.net_remote', 'ui.mem.net_state',
     'ui.mem.linux_net_detail', 'ui.mem.linux_net_processes', 'ui.mem.linux_user',
     'ui.mem.linux_net_namespace', 'ui.mem.where'],
    r => r.connections.map(c => `<tr>
      <td class="ty2">${esc(c.protocol)}</td>
      <td class="nm">${end(c.local_address, c.local_port)}</td>
      <td class="nm">${end(c.remote_address, c.remote_port)}</td>
      <td class="ty2">${esc(c.state ?? '')}</td><td class="ty2">${esc(c.detail ?? '')}</td>
      <td class="nm">${c.processes.map(p => esc(txt('ui.mem.linux_net_holder',
        { name: p.name ?? '—', pid: p.pid, fd: p.fd }))).join('<br>')}</td>
      <td class="num">${esc(String(c.uid ?? '—'))}</td>
      <td class="ty2">${esc(c.own_namespace ? txt('ui.mem.linux_net_own') : String(c.namespace ?? '—'))}</td>
      <td class="ty2">${esc([c.in_table && txt('ui.mem.linux_net_table'),
        c.processes.length && txt('ui.mem.linux_net_files')].filter(Boolean).join(', '))}</td></tr>`).join(''));
}

// The kernel's active process list, read with the exact build's layout.
async function showMemProcesses() {
  previewNone(txt('messages.memory_no_filesystem'));
  const token = Symbol();
  pvToken = token;
  dirSet(txt('ui.mem.processes'), '',
         `<p class="empty">${esc(txt('ui.mem.processes_reading'))}</p>`);
  const t = await api.post('memory/processes', {});
  const r = await awaitTask(t, txt('ui.mem.processes_reading'));
  if (pvToken !== token || !r) return;
  if (r.unavailable) {
    return dirSet(txt('ui.mem.processes'), '',
                  `<p class="empty">${esc(r.unavailable)}</p>`);
  }
  if (r.os === 'Linux') return showMemLinuxProcesses(r);
  const ps = r.processes || [];
  const { order, depth } = memTreeOrder(ps);
  const parentNote = p => p.parent_note === 'pid_reused'
    ? txt('ui.mem.parent_reused', { ppid: p.ppid })
    : p.parent_note === 'absent' ? txt('ui.mem.parent_absent', { ppid: p.ppid }) : '';
  const rows = order.map(p => `
    <tr${p.reached === 'backward' ? ` title="${esc(txt('ui.mem.reached_backward'))}"` : ''}${p.on_list && p.eprocess ? ` class="mem-proc" data-ep="${esc(p.eprocess)}" data-name="${esc(p.name ?? '')}" data-pid="${esc(String(p.pid ?? ''))}"` : ''}>
      <td class="num">${esc(String(p.pid ?? '—'))}</td>
      <td class="num"${parentNote(p) ? ` title="${esc(parentNote(p))}"` : ''}>${esc(String(p.ppid ?? '—'))}${parentNote(p) ? ' *' : ''}</td>
      <td class="nm" style="padding-left:${8 + 16 * (depth.get(ps.indexOf(p)) || 0)}px">${esc(p.name ?? '—')}${p.reached === 'backward' ? ' ↺' : ''}</td>
      <td class="dt">${fmt.time(p.created)}</td>
      <td class="dt">${fmt.time(p.exited)}</td>
      <td class="num">${esc(String(p.threads ?? '—'))}</td>
      <td class="ty2">${esc(txt(p.on_list && p.in_scan ? 'ui.mem.where_both'
        : p.on_list ? 'ui.mem.where_list'
        : p.copy_of_listed ? 'ui.mem.where_copy' : 'ui.mem.where_scan'))}</td>
      <td class="ty2">${esc(p.eprocess || p.physical + ' (physical)')}</td>
    </tr>`).join('');
  const cs = r.compressed_store;
  const notes = ((r.findings || []).length
    ? `<div class="notice bad">${r.findings.map(esc).join('<br>')}</div>` : '')
    + (cs ? `<div class="notice">${esc(cs.read
      ? txt('ui.mem.store_read', { build: cs.build ?? '', number: String(cs.store_page_file),
                                    pid: String(cs.memcompression_pid ?? '') }) + ' ' + cs.label
      : cs.why_not)}</div>` : '');
  dirSet(txt('ui.mem.processes'),
         txt('ui.mem.processes_count', { listed: (r.listed ?? ps.length).toLocaleString(),
                                          scanned: (r.scanned ?? 0).toLocaleString() }),
         `<p><button class="ghost" id="mem-show-modules">${esc(txt('ui.mem.modules'))}</button>
           <button class="ghost" id="mem-show-hives">${esc(txt('ui.mem.hives'))}</button>
           <button class="ghost" id="mem-show-keys">${esc(txt('ui.mem.keys'))}</button>
           <button class="ghost" id="mem-show-files">${esc(txt('ui.mem.files'))}</button>
           <button class="ghost" id="mem-show-network">${esc(txt('ui.mem.network'))}</button>
           <button class="ghost" id="mem-show-pagefile">${esc(txt('ui.mem.pagefile'))}</button>
           <button class="ghost" id="mem-tree">${esc(txt(S.memTree ? 'ui.mem.as_list' : 'ui.mem.as_tree'))}</button>
           <span class="hint">${esc(txt('ui.mem.dlls_hint'))}</span></p>
         ${notes}<table class="dv-list">
           <thead><tr><th>${txt('ui.mem.pid')}</th><th>${txt('ui.mem.ppid')}</th>
             <th>${txt('ui.mem.name')}</th><th>${txt('ui.mem.created')}</th>
             <th>${txt('ui.mem.exited')}</th><th>${txt('ui.mem.threads')}</th>
             <th>${txt('ui.mem.where')}</th><th>${txt('ui.mem.object')}</th></tr></thead>
           <tbody>${rows}</tbody></table>`);
  $('#mem-show-modules')?.addEventListener('click', () => showMemModules());
  $('#mem-show-hives')?.addEventListener('click', () => showMemHives());
  $('#mem-show-keys')?.addEventListener('click', () => showMemKeys());
  $('#mem-show-files')?.addEventListener('click', () => showMemFiles());
  $('#mem-show-network')?.addEventListener('click', () => showMemNetwork());
  $('#mem-show-pagefile')?.addEventListener('click', () => showMemPagefile());
  $('#mem-tree')?.addEventListener('click', () => { S.memTree = !S.memTree; showMemProcesses(); });
  document.querySelectorAll('tr.mem-proc').forEach(tr => {
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => showMemDlls(tr.dataset.ep, tr.dataset.name, tr.dataset.pid));
  });
}

// One table of loaded modules: the kernel's drivers, or one process's DLLs.
function memModuleTable(list) {
  const rows = list.map(m => `
    <tr${m.reached === 'backward' ? ` title="${esc(txt('ui.mem.reached_backward'))}"` : ''}>
      <td class="ty2">${esc(m.base ?? '—')}</td>
      <td class="num">${m.size == null ? '—' : esc('0x' + m.size.toString(16).toUpperCase())}</td>
      <td class="nm">${esc(m.name ?? '—')}${m.reached === 'backward' ? ' ↺' : ''}</td>
      <td class="nm">${esc(m.path ?? '—')}</td>
    </tr>`).join('');
  return `<table class="dv-list">
    <thead><tr><th>${txt('ui.mem.base')}</th><th>${txt('ui.mem.size')}</th>
      <th>${txt('ui.mem.name')}</th><th>${txt('ui.mem.path')}</th></tr></thead>
    <tbody>${rows}</tbody></table>`;
}

async function showMemModuleList(title, endpoint, body, key, countKey) {
  const token = Symbol();
  pvToken = token;
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  dirSet(title, '', `${back}<p class="empty">${esc(txt('ui.mem.modules_reading'))}</p>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  const t = await api.post(endpoint, body);
  const r = await awaitTask(t, txt('ui.mem.modules_reading'));
  if (pvToken !== token || !r) return;
  const list = r[key] || [];
  const pp = r.parameters;
  const params = pp ? `<table class="dv-list"><tbody>${pp.unavailable
    ? `<tr><td>${esc(pp.unavailable)}</td></tr>`
    : [['ui.mem.command_line', pp.command_line], ['ui.mem.image_path', pp.image_path],
       ['ui.mem.current_directory', pp.current_directory]].map(([k, v]) =>
        // A NUL inside the recorded length is shown, not hidden.
        `<tr><th>${esc(txt(k))}</th><td class="nm">${esc(v == null ? txt('ui.mem.not_in_memory') : v.replace(/\u0000/g, '␀'))}</td></tr>`).join('')
    }</tbody></table>` : '';
  const ev = r.environment;
  const nul = v => String(v).replace(/\u0000/g, '␀');
  const env = ev ? `<details class="mem-env"><summary>${esc(txt('ui.mem.environment',
      { n: (ev.variables || []).length.toLocaleString() }))}</summary>
    ${ev.unavailable || ev.note ? `<div class="notice">${esc(ev.unavailable || ev.note)}</div>` : ''}
    <table class="dv-list"><tbody>${(ev.variables || []).map(([k, v]) =>
      `<tr><th class="nm">${esc(nul(k))}</th><td class="nm">${esc(v == null ? '' : nul(v))}</td></tr>`).join('')}
    </tbody></table></details>` : '';
  // The process's open handles: what it had open (files, registry keys,
  // other processes, named objects) when the memory was captured.
  const hv = r.handles;
  const hex = v => v == null ? '—' : '0x' + v.toString(16).toUpperCase();
  const handles = hv ? `<details class="mem-env"><summary>${esc(txt('ui.mem.handles',
      { n: (hv.handles || []).length.toLocaleString() }))}</summary>
    ${hv.unavailable || (hv.findings || []).length
      ? `<div class="notice">${[hv.unavailable, ...(hv.findings || [])].filter(Boolean).map(esc).join('<br>')}</div>` : ''}
    <table class="dv-list"><thead><tr><th>${txt('ui.mem.handle')}</th>
      <th>${txt('ui.mem.handle_type')}</th><th>${txt('ui.mem.handle_access')}</th>
      <th>${txt('ui.mem.name')}</th><th>${txt('ui.mem.handle_object')}</th></tr></thead>
    <tbody>${(hv.handles || []).map(h => `<tr${h.note ? ` title="${esc(h.note)}"` : ''}>
      <td class="num">${esc(hex(h.handle))}</td><td class="ty2">${esc(h.type ?? '—')}</td>
      <td class="num">${esc(hex(h.access))}</td><td class="nm">${esc(h.name ?? '')}</td>
      <td class="ty2">${esc(h.object ?? h.header)}</td></tr>`).join('')}
    </tbody></table></details>` : '';
  // The process's memory regions (its VAD tree), and those reserved both
  // writable and executable that hold something: possible injected code.
  const rv = r.regions;
  const xs = v => v == null ? '—' : String(v);
  const regionNotes = rv && (rv.unavailable || (rv.findings || []).length)
    ? `<div class="notice">${[rv.unavailable, ...(rv.findings || [])].filter(Boolean).map(esc).join('<br>')}</div>` : '';
  const sus = rv ? rv.suspicious || [] : [];
  const injected = rv ? `<details class="mem-env"${sus.length ? ' open' : ''}><summary>${esc(txt('ui.mem.injected',
      { n: sus.length.toLocaleString() }))}</summary>
    <div class="notice">${esc(txt(sus.length ? 'ui.mem.injected_about' : 'ui.mem.injected_none'))}</div>
    ${sus.length ? `<table class="dv-list"><thead><tr><th>${txt('ui.mem.region_start')}</th>
      <th>${txt('ui.mem.region_end')}</th><th>${txt('ui.mem.region_protection')}</th>
      <th>${txt('ui.mem.region_kind')}</th><th>${txt('ui.mem.injected_bytes')}</th></tr></thead>
    <tbody>${sus.map(g => `<tr>
      <td class="num">${esc(g.start)}</td><td class="num">${esc(g.end)}</td>
      <td class="ty2">${esc(xs(g.protection))}${g.reason === 'written' ? `<br>${esc(txt('ui.mem.injected_written', { page: g.written_page }))}` : ''}</td>
      <td class="ty2">${esc(txt(g.private ? 'ui.mem.region_private' : 'ui.mem.region_mapped'))}</td>
      <td class="nm"><code>${esc((g.bytes || '').replace(/(..)/g, '$1 ').trim() || '—')}</code>${g.mz ? `<br>${esc(txt('ui.mem.injected_mz'))}` : ''}${g.checked_whole === false ? `<br>${esc(txt('ui.mem.injected_partly'))}` : ''}</td></tr>`).join('')}
    </tbody></table>` : ''}</details>` : '';
  const regions = rv ? `<details class="mem-env"><summary>${esc(txt('ui.mem.regions',
      { n: (rv.regions || []).length.toLocaleString() }))}</summary>${regionNotes}
    <table class="dv-list"><thead><tr><th>${txt('ui.mem.region_start')}</th>
      <th>${txt('ui.mem.region_end')}</th><th>${txt('ui.mem.region_protection')}</th>
      <th>${txt('ui.mem.region_kind')}</th><th>${txt('ui.mem.region_commit')}</th>
      <th>${txt('ui.mem.region_file')}</th><th>${txt('ui.mem.region_tag')}</th></tr></thead>
    <tbody>${(rv.regions || []).map(g => `<tr>
      <td class="num">${esc(g.start)}</td><td class="num">${esc(g.end)}</td>
      <td class="ty2">${esc(xs(g.protection))}</td>
      <td class="ty2">${esc(g.private == null ? '—' : txt(g.private ? 'ui.mem.region_private' : 'ui.mem.region_mapped'))}</td>
      <td class="num">${esc(xs(g.commit))}</td><td class="nm">${esc(g.file ?? '')}</td>
      <td class="ty2">${esc(xs(g.tag))}</td></tr>`).join('')}
    </tbody></table></details>` : '';
  const notes = [...(r.findings || [])];
  if (r.unavailable) notes.push(r.unavailable);
  dirSet(title, txt(countKey, { n: list.length.toLocaleString() }),
         `${back}${params}${env}${injected}${handles}${regions}${notes.length ? `<div class="notice bad">${notes.map(esc).join('<br>')}</div>` : ''}
          ${list.length ? memModuleTable(list) : ''}`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
}

// The registry hives the kernel had loaded, with how much of each one's
// stable (on-disk) part was in the captured memory.
async function showMemHives() {
  const token = Symbol();
  pvToken = token;
  const title = txt('ui.mem.hives');
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  dirSet(title, '', `${back}<p class="empty">${esc(txt('ui.mem.hives_reading'))}</p>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  const t = await api.post('memory/hives', {});
  const r = await awaitTask(t, txt('ui.mem.hives_reading'));
  if (pvToken !== token || !r) return;
  const hs = r.hives || [];
  const notes = [...(r.findings || [])];
  if (r.unavailable) notes.push(r.unavailable);
  // Where the hives' contents were read: newer Windows maps them in the
  // Registry process, not the kernel.
  const where = r.registry_pid != null
    ? `<p class="hint">${esc(txt('ui.mem.hives_in_registry', { pid: r.registry_pid }))}</p>` : '';
  const kib = n => n == null ? '—' : Math.round(n / 1024).toLocaleString() + ' KiB';
  const rows = hs.map(h => `
    <tr${h.reached === 'backward' ? ` title="${esc(txt('ui.mem.reached_backward'))}"` : ''}${h.signature_ok ? ` class="mem-hive" data-hive="${esc(h.cmhive)}" data-name="${esc(h.name ?? h.cmhive)}"` : ''}>
      <td class="nm">${esc(h.name ?? txt('ui.mem.hive_unnamed'))}${h.reached === 'backward' ? ' ↺' : ''}</td>
      <td class="dt">${fmt.time(h.base_block?.written)}</td>
      <td class="num">${kib(h.stable_size)}</td>
      <td class="num">${h.pages_total ? esc(txt('ui.mem.hive_pages', { present: h.pages_present.toLocaleString(), total: h.pages_total.toLocaleString() })) : '—'}</td>
      <td class="ty2">${esc(h.cmhive)}</td>
    </tr>`).join('');
  dirSet(title, txt('ui.mem.hives_count', { n: hs.length.toLocaleString() }),
         `${back}${where}${notes.length ? `<div class="notice bad">${notes.map(esc).join('<br>')}</div>` : ''}
          <table class="dv-list"><thead><tr><th>${txt('ui.mem.name')}</th>
            <th>${txt('ui.mem.hive_written')}</th><th>${txt('ui.mem.size')}</th>
            <th>${txt('ui.mem.hive_in_memory')}</th><th>${txt('ui.mem.object')}</th></tr></thead>
          <tbody>${rows}</tbody></table>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  // A hive opens in the registry viewer, read from the captured memory.
  document.querySelectorAll('tr.mem-hive').forEach(tr => {
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => openRegistry(
      { name: tr.dataset.name.split('\\').pop() || tr.dataset.name,
        memory_hive: tr.dataset.hive }, { offset: 0 }));
  });
}

// AES keys whose schedules are in the captured memory. They stay in this
// session only; a locked BitLocker or LUKS volume in the case offers to
// try them, and its own check decides.
async function showMemKeys() {
  const token = Symbol();
  pvToken = token;
  const title = txt('ui.mem.keys');
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  dirSet(title, '', `${back}<p class="empty">${esc(txt('ui.mem.keys_reading'))}</p>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  const t = await api.post('memory/keys', {});
  const r = await awaitTask(t, txt('ui.mem.keys_reading'));
  if (pvToken !== token || !r) return;
  const ks = r.keys || [];
  const rows = ks.map(k => `<tr><td class="num">${esc(String(k.bits))}</td>
      <td class="num">${esc(k.offset)}</td>
      <td class="ty2">${esc(txt(k.byte_order === 'words' ? 'ui.mem.key_words' : 'ui.mem.key_bytes'))}</td>
      <td class="ty2"><code>${esc(k.fingerprint)}</code></td></tr>`).join('');
  dirSet(title, txt('ui.mem.keys_count', { n: ks.length.toLocaleString() }),
         `${back}<div class="notice">${esc(txt('ui.mem.keys_about'))}</div>
          ${ks.length ? `<table class="dv-list"><thead><tr><th>${txt('ui.mem.key_bits')}</th>
            <th>${txt('ui.mem.key_offset')}</th><th>${txt('ui.mem.key_order')}</th>
            <th>${txt('ui.mem.key_fingerprint')}</th></tr></thead>
          <tbody>${rows}</tbody></table>` : `<p class="empty">${esc(txt('ui.mem.keys_none'))}</p>`}`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
}

// TCP connections and TCP/UDP sockets. tcpip.sys's structures are not in
// Microsoft's public symbols, so they are read with Strata's own table for
// the exact tcpip.sys build, and the view says so.
async function showMemNetwork() {
  const token = Symbol();
  pvToken = token;
  const title = txt('ui.mem.network');
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  dirSet(title, '', `${back}<p class="empty">${esc(txt('ui.mem.network_reading'))}</p>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  const t = await api.post('memory/network', {});
  const r = await awaitTask(t, txt('ui.mem.network_reading'));
  if (pvToken !== token || !r) return;
  const cs = r.connections || [];
  const notes = [...(r.findings || [])];
  if (r.unavailable) notes.push(r.unavailable);
  const end = (a, p) => a == null && p == null ? '—'
    : `${esc(a ?? '?')}${p != null ? ':' + p : ''}`;
  const rows = cs.map(c => `<tr${c.freed ? ` title="${esc(txt('ui.mem.net_freed'))}"` : ''}>
      <td class="ty2">${esc(c.protocol)}${c.freed ? ' ✝' : ''}</td>
      <td class="nm">${end(c.local_address, c.local_port)}</td>
      <td class="nm">${end(c.remote_address, c.remote_port)}</td>
      <td class="ty2">${esc(c.state || '')}</td>
      <td class="num">${esc(String(c.pid ?? ''))}</td>
      <td class="nm">${esc(c.process || '')}</td>
      <td class="dt">${fmt.time(c.created)}</td>
      <td class="ty2">${esc(c.physical)}</td></tr>`).join('');
  const build = r.tcpip?.key ? `<p class="hint">tcpip.sys: <code>${esc(r.tcpip.key)}</code></p>` : '';
  dirSet(title, txt('ui.mem.network_count', { n: cs.length.toLocaleString() }),
         `${back}${r.label ? `<div class="notice">${esc(r.label)}</div>` : ''}${build}
          ${notes.length ? `<div class="notice bad">${notes.map(esc).join('<br>')}</div>` : ''}
          ${cs.length ? `<table class="dv-list"><thead><tr><th>${txt('ui.mem.net_proto')}</th>
            <th>${txt('ui.mem.net_local')}</th><th>${txt('ui.mem.net_remote')}</th>
            <th>${txt('ui.mem.net_state')}</th><th>${txt('ui.mem.pid')}</th>
            <th>${txt('ui.mem.name')}</th><th>${txt('ui.mem.created')}</th>
            <th>${txt('ui.mem.object')}</th></tr></thead>
          <tbody>${rows}</tbody></table>` : ''}`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
}

// The machine's page file, from another exhibit of this case: once in
// use, every view of this memory image reads pages that went to it.
async function showMemPagefile(use) {
  const token = Symbol();
  pvToken = token;
  const title = txt('ui.mem.pagefile');
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  dirSet(title, '', `${back}<p class="empty">${esc(txt('ui.mem.pagefile_reading'))}</p>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  const t = await api.post('memory/pagefile', use ? { use } : {});
  const r = await awaitTask(t, txt('ui.mem.pagefile_reading'));
  if (pvToken !== token || !r) return;
  if (r.error) toast(r.error);
  const cs = r.candidates || [];
  const used = r.used || [];
  const isUsed = c => used.some(u => u.evidence_id === c.evidence_id && u.part === c.part);
  const rows = cs.map((c, i) => `<tr>
      <td class="nm">${esc(c.exhibit || '')}</td>
      <td class="nm">${esc(c.path)}</td>
      <td class="num">${fmt.bytes(c.size)}</td>
      <td><input type="number" min="0" max="15" value="${esc(String(used.find(u => u.evidence_id === c.evidence_id && u.part === c.part)?.number ?? c.number ?? 0))}" class="mem-pf-num" data-i="${i}" style="width:4em"></td>
      <td>${isUsed(c) ? '✓' : `<button class="ghost mem-pf-use" data-i="${i}">${esc(txt('ui.mem.pagefile_use'))}</button>`}</td></tr>`).join('');
  const state = used.length
    ? txt('ui.mem.pagefile_used', { files: used.map(u => `${u.exhibit} ${u.path} (${u.number})`).join(', ') })
    : txt('ui.mem.pagefile_not_used');
  dirSet(title, '', `${back}<p class="hint">${esc(txt('ui.mem.pagefile_intro'))}</p>
    ${r.unavailable ? `<div class="notice bad">${esc(r.unavailable)}</div>` : ''}
    <div class="notice">${esc(state)}</div>
    ${used.length ? `<p><button class="ghost" id="mem-pf-stop">${esc(txt('ui.mem.pagefile_stop'))}</button></p>` : ''}
    ${cs.length ? `<table class="dv-list"><thead><tr><th>${txt('ui.mem.pagefile_exhibit')}</th>
      <th>${txt('ui.mem.pagefile_path')}</th><th>${txt('ui.mem.size')}</th>
      <th>${txt('ui.mem.pagefile_number')}</th><th></th></tr></thead>
      <tbody>${rows}</tbody></table>`
      : `<p class="empty">${esc(txt('ui.mem.pagefile_none'))}</p>`}`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  $('#mem-pf-stop')?.addEventListener('click', () => showMemPagefile([]));
  document.querySelectorAll('button.mem-pf-use').forEach(b => b.addEventListener('click', () => {
    const c = cs[+b.dataset.i];
    const n = +document.querySelector(`input.mem-pf-num[data-i="${b.dataset.i}"]`).value || 0;
    const keep = used.filter(u => u.number !== n && !(u.evidence_id === c.evidence_id && u.part === c.part))
      .map(u => ({ evidence_id: u.evidence_id, part: u.part, number: u.number }));
    showMemPagefile([...keep, { evidence_id: c.evidence_id, part: c.part, number: n }]);
  }));
}

// Files the processes held open or had mapped, with how many of each
// section's pages were in memory. A section exports to the case's
// exports folder with zeros for the pages that were not.
async function showMemFiles() {
  const token = Symbol();
  pvToken = token;
  const title = txt('ui.mem.files');
  const back = `<p><button class="ghost" id="mem-back">${esc(txt('ui.mem.back_to_processes'))}</button></p>`;
  dirSet(title, '', `${back}<p class="empty">${esc(txt('ui.mem.files_reading'))}</p>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  const t = await api.post('memory/files', {});
  const r = await awaitTask(t, txt('ui.mem.files_reading'));
  if (pvToken !== token || !r) return;
  const fs = r.files || [];
  const notes = [...(r.findings || [])];
  if (r.unavailable) notes.push(r.unavailable);
  const kib = n => n == null ? '—' : Math.round(n / 1024).toLocaleString() + ' KiB';
  const rows = fs.flatMap(f => f.sections.map(x => `
    <tr title="${esc(f.reached.join('\n'))}">
      <td class="nm">${esc(f.name || '—')}</td>
      <td class="ty2">${esc(txt(x.kind === 'image' ? 'ui.mem.file_image' : x.kind === 'cache' ? 'ui.mem.file_cache' : 'ui.mem.file_data'))}</td>
      <td class="num">${kib(x.size)}</td>
      <td class="num">${esc(txt('ui.mem.file_pages', { present: x.pages_in_memory.toLocaleString(), not: x.pages_not.toLocaleString() }))}</td>
      <td class="ty2">${esc(f.file_object)}</td>
      <td><button class="ghost mem-file-export" data-fo="${esc(f.file_object)}" data-kind="${esc(x.kind)}">${esc(txt('ui.mem.file_export'))}</button></td>
    </tr>`)).join('');
  dirSet(title, txt('ui.mem.files_count', { n: fs.length.toLocaleString() }),
         `${back}${notes.length ? `<div class="notice">${notes.map(esc).join('<br>')}</div>` : ''}
          <table class="dv-list"><thead><tr><th>${txt('ui.mem.name')}</th>
            <th>${txt('ui.mem.file_section')}</th><th>${txt('ui.mem.size')}</th>
            <th>${txt('ui.mem.file_in_memory')}</th><th>${txt('ui.mem.object')}</th><th></th></tr></thead>
          <tbody>${rows}</tbody></table>`);
  $('#mem-back')?.addEventListener('click', () => showMemProcesses());
  document.querySelectorAll('button.mem-file-export').forEach(b => {
    b.addEventListener('click', async () => {
      const x = await api.post('memory/files/export',
                               { file_object: b.dataset.fo, kind: b.dataset.kind })
        .catch(() => ({ error: txt('messages.engine_did_answer') }));
      if (x.error) return toast(x.error);
      toast(txt('ui.mem.file_exported', { path: x.path }));
    });
  });
}

function showMemModules() {
  return showMemModuleList(txt('ui.mem.modules'), 'memory/modules', {},
                           'modules', 'ui.mem.modules_count');
}

function showMemDlls(eprocess, name, pid) {
  return showMemModuleList(txt('ui.mem.dlls_of', { name, pid }), 'memory/dlls',
                           { eprocess }, 'dlls', 'ui.mem.dlls_count');
}

// A build that isn't in Strata's table: the examiner can give the PDB of
// that exact build, which the engine reads locally and refuses unless its
// GUID and age match the kernel.
function bindMemPdb(key) {
  const input = $('#mem-pdb');
  if (!input) return;
  $('#mem-pdb-browse')?.addEventListener('click', async () => {
    const p = await pickPath({ kind: 'any', title: txt('ui.mem.pdb_browse') });
    if (p) input.value = p;
  });
  $('#mem-pdb-use')?.addEventListener('click', async () => {
    const path = input.value.trim();
    if (!path) return input.focus();
    const r = await api.post('memory/pdb', { path })
      .catch(() => ({ error: txt('messages.engine_did_answer') }));
    if (r.error) return toast(r.error + (r.advice ? ' ' + r.advice : ''));
    S.memIdent[key] = r;
    toast(txt('ui.mem.pdb_used'));
    if ($('#dir-name')?.textContent === txt('ui.mem.processes')) {
      showMemProcesses();
    }
    const el = $('#mem-ident');
    if (el && String(S.activeId ?? 'single') === key) {
      el.innerHTML = memIdentRows(r);
      bindMemPdb(key);
    }
  });
}

function memIdentRows(r) {
  const k = r.kernel;
  const rows = [
    [txt('ui.mem.os_found'), r.os || txt('ui.mem.not_identified')],
    r.windows_version && [txt('ui.mem.windows_version'), r.windows_version],
    k && [txt('ui.mem.kernel'), k.pdb],
    k && [txt('ui.mem.symbols'), `${k.guid}${Number(k.age).toString(16).toUpperCase()}`],
    k && [txt('ui.mem.kernel_base'), k.base],
    r.linux && [txt('ui.mem.linux_release'), r.linux.release],
    r.linux?.build_id && [txt('ui.mem.linux_build'), r.linux.build_id],
    r.mode_text && [txt('ui.mem.paging'), r.mode_text],
    r.dtb && [txt('ui.mem.dtb'), `${r.dtb} (${r.dtb_source})`],
    r.linux?.types && [txt('ui.mem.layout'), txt('ui.mem.linux_layout',
      { types: r.linux.types.toLocaleString(), symbols: r.linux.symbols.toLocaleString() })],
    r.layout?.available && [txt('ui.mem.layout'), r.layout.file
      ? txt('ui.mem.layout_examiner', { file: r.layout.file })
      : txt('ui.mem.layout_shipped')],
  ];
  const notes = [...(r.findings || [])];
  if (r.dtb_note) notes.push(r.dtb_note);
  if (r.layout?.error) notes.push(r.layout.error);
  const pdb = k && r.layout && !r.layout.available ? `
    <div class="notice">${esc(txt('ui.mem.layout_missing'))}</div>
    <label class="field">
      <span>${esc(txt('ui.mem.pdb_label'))}</span>
      <input type="text" id="mem-pdb" autocomplete="off" spellcheck="false">
    </label>
    <p class="hint" style="overflow-wrap:anywhere">${esc(txt('ui.mem.pdb_where', { key: k.symbol_key }))}</p>
    <div class="actions">
      <button class="ghost" id="mem-pdb-browse">${txt('ui.mem.pdb_browse')}</button>
      <button id="mem-pdb-use">${txt('ui.mem.pdb_use')}</button>
    </div>` : '';
  return `<h3>${txt('ui.mem.os')}</h3>${kv(rows)}
    ${notes.length ? `<div class="notice">${notes.map(esc).join('<br>')}</div>` : ''}${pdb}`;
}

// What the image says of how it was made, beyond the fields named above.
const ACQ_SHOWN = new Set(['case_number', 'evidence_number', 'examiner',
  'acquisition_date', 'acquiry_software', 'parent', 'parent found by']);

function acquisitionRest(a) {
  return Object.entries(a)
    .filter(([k, v]) => !ACQ_SHOWN.has(k) && v != null && v !== ''
      && typeof v !== 'object')
    .map(([k, v]) => [k.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()),
                      String(v)]);
}

// The last verification of an exhibit: what was read, and what it came to.
function verificationRows(ev) {
  const verdict = verdictOf(ev);
  if (!verdict) return '';
  const v = ev.verification || {};
  return `<h3>${txt('ui.verification')}</h3>
    ${kv([
      [txt('ui.kv.result'), txt('ui.verdict.' + verdict)],
      [txt('ui.kv.computed_md5'), ev.verified_md5 || '—'],
      [txt('ui.kv.computed_sha_1'), ev.verified_sha1 || '—'],
      [txt('ui.kv.computed'), fmt.time(ev.verified_at)],
      v.note && [txt('ui.kv.note'), v.note],
    ])}`;
}

function showPartition(p) {
  const i = $('#inspect');
  if (p === S.image || p.format) {
    const a = S.image.acquisition || {};
    i.innerHTML = `
      <div class="title">${esc(S.image.segments[0])}</div>
      <div class="subtitle">${esc(S.image.format)}</div>
      ${kv([
        [txt('ui.kv.size'), fmt.bytes(S.image.size), true],
        [txt('ui.kv.sectors'), (S.image.sector_count || Math.floor(
          S.image.size / (S.image.bytes_per_sector || 512))).toLocaleString()],
        [txt('ui.kv.sector_size'), (S.image.bytes_per_sector || 512) + ' B'],
        S.image.chunk_count && [txt('ui.kv.chunks'), S.image.chunk_count.toLocaleString()],
        S.image.segments.length > 1 && [txt('ui.kv.segments'), S.image.segments.length],
      ])}
      <h3>${txt('ui.show_partition.acquisition')}</h3>
      ${kv([
        a.case_number && [txt('ui.kv.case'), a.case_number],
        a.evidence_number && [txt('ui.kv.evidence'), a.evidence_number],
        a.examiner && [txt('ui.kv.examiner'), a.examiner],
        a.acquisition_date && [txt('ui.kv.acquired'), a.acquisition_date],
        a.acquiry_software && [txt('ui.kv.tool'), a.acquiry_software],
        a.parent && [txt('ui.kv.parent_disk'), a.parent],
        a.parent && a['parent found by']
          && [txt('ui.kv.parent_found_by'), a['parent found by']],
        ...(S.image.raid ? raidRows(a) : acquisitionRest(a)),
      ])}
      ${snapshotRows(S.image)}
      ${S.image.memory ? memoryRows(S.image) + '<div id="mem-ident"></div>' : ''}
      <h3>${txt('ui.stored_hashes')}</h3>
      ${kv([
        [txt('ui.kv.md5'), S.image.stored_md5 || 'not stored'],
        [txt('ui.kv.sha_1'), S.image.stored_sha1 || 'not stored'],
      ])}
      ${(S.image.findings || []).length ? `<div class="notice bad">
        <strong>${S.image.findings.length} structural finding(s)</strong><br>
        ${S.image.findings.slice(0, 200).map(esc).join('<br>')}${
          S.image.findings.length > 200 ? '<br>' + esc(txt('ui.cut.list', {
            shown: 200, total: fmt.count(S.image.findings.length) })) : ''}</div>` : ''}
      ${verificationRows(S.caseInfo?.evidence?.find(e => e.id === S.activeId))}
      <div class="actions">
        <button class="ghost" id="btn-verify">${txt('ui.verify_hashes')}</button>
      </div>`;
    $('#btn-verify')?.addEventListener('click', runVerify);
    const img = S.image;
    const file = S.exhibits.find(x => x.evidence_id === S.activeId)?.path;
    $$('#inspect [data-inner]').forEach(b => b.addEventListener('click',
      () => openInnerSnapshot(img, img.snapshots[+b.dataset.inner], file)));
    if (S.image.memory) loadMemIdent();
    return;
  }
  i.innerHTML = `
    <div class="title">${esc(partName(p))}</div>
    <div class="subtitle">${esc(p.detected || p.type || '')} · ${p.slot}${
      p.name ? ' · ' + esc(p.name) : ''}</div>
    ${kv([
                                                                     
                                                                         
                                                                        
                              
      [txt('ui.kv.volume_name'), p.label ? p.label : 'none'],
      [txt('ui.kv.offset'), `0x${fmt.hex(p.offset, 10)}`, true],
      [txt('ui.kv.size'), fmt.bytes(p.size), true],
      [txt('ui.kv.start_sector'), (p.start_sector || 0).toLocaleString()],
      [txt('ui.kv.sectors'), (p.sector_count || 0).toLocaleString()],
      [txt('ui.kv.table_type'), p.type_id],
    ])}
    ${p.note ? `<div class="notice">${esc(p.note)}</div>` : ''}
    ${p.allocated === false ? `<div class="notice">Not claimed by any
      partition. Unpartitioned space is not visible to the operating system
      and is worth carving.</div>` : ''}
    ${searchable(p) ? `<div class="notice">${txt('help.search_lost_volumes')}
      <button id="btn-lost-volumes">${txt('ui.search_lost_volumes')}</button>
      </div>` : ''}`;
  $('#btn-lost-volumes')?.addEventListener('click', runLostVolumes);
}

// Space where a volume that no partition table names can be.
const searchable = p => (p.allocated === false && /(^|: )Gap$/.test(p.slot))
  || (p.slot === 'Whole image' && !p.detected && !p.memory);

async function runLostVolumes() {
  const evidence = S.activeId;
  const r = await awaitTask(await api.post('volumes/search', { evidence }),
    txt('ui.searching_lost_volumes'), {
      modal: { title: txt('ui.searching_lost_volumes'),
               detail: txt('help.search_lost_volumes_reading') },
    });
  if (!r) return;
  if (r.error) return toast(r.error);
  toast(txt('messages.lost_volumes.found', { count: r.found,
                                             size: fmt.bytes(r.searched) }));
  if (S.activeId === r.evidence_id && layoutChanged(r.volumes)) renderTree();
}

function entryOffset(st) {
  const base = st.partition_offset || 0;
  const first = (st.runs || []).find(r => !r.sparse && r.offset != null);
  // As counted from the volume's start, which is not always the place on the
  // disk: a logical volume can be in pieces.
  if (first) return first.offset + base;
  for (const k of ['record_offset', 'inode_offset']) {
    if (st[k] != null) return st[k] + base;
  }
  if (st.slack?.offset != null) return st.slack.offset + base;
  return null;
}

function runExtents(st, part) {
  const runs = st && st.runs;
  if (!runs || !runs.length) return null;
  if (st.runs_compressed) return null;
  // Of a shadow copy, what was at a place may have been moved since.
  if (part && typeof part.snap === 'number') return null;
  const base = st.partition_offset != null
    ? st.partition_offset : partOffset(part);
  const out = [];
  let at = 0;
  for (const r of runs) {
    const len = r.length || 0;
    if (!len) continue;
    const media = (r.sparse || r.offset == null || r.unplaced) ? null
      : (r.absolute != null ? r.absolute : r.offset + base);
    out.push({ at, media, length: len });
    at += len;
  }
  return out.length ? out : null;
}

function gotoEntry(st, part = null, entry = null, stream = null) {
  const abs = entryOffset(st);
  if (entry && !entry.source) {
    const bytes = stream ? stream.size
      : (st.size != null ? st.size
         : (entry.size != null ? entry.size : null));
    if (bytes) {
      const chunkMap = st.chunk_map && st.chunk_map.length
        ? { size: st.chunk_size, offsets: st.chunk_map,
            truncated: !!st.chunk_map_truncated } : null;
      setFileScope(entry, part, bytes,
                   `${entry.name}${stream ? ':' + stream.name : ''}`
                   + ` \u00b7 file offsets`,
                   stream ? stream.name : null,
                   runExtents(st, part), chunkMap);
      revealViewer();
      return true;
    }
  }
  if (entry && entry.source) {
    setEmptyScope(entry.name || 'source', part);
    return true;
  }

  if (abs == null) return false;
  const want = part && part.offset != null ? part.offset : S.scope.part;
  if (!viewing(want)) {
    const p = S.volumes?.partitions?.find(x => x.offset === want);
    setScope(want, p ? p.size : S.image.size,
             p ? partLabel(p, S.volumes?.partitions) : txt('ui.whole_image'), null);
  }
  const rel = abs - (S.scope.part || 0);
  if (rel < 0 || rel >= S.scope.size) return false;
  revealViewer();
  S.cursor = hex.clamp(rel);
  S.selection = null;
  hex.reveal(S.cursor);
  updateStatus();
  return true;
}

let inspecting = { entry: null, part: null, from: null };

async function useOwner(part) {
  const id = part && part.ev_id;
  if (id == null) return true;
  const ev = S.exhibits.find(x => x.evidence_id === id);
  return ev ? useExhibit(ev) : true;
}

function scopeLabel(part) {
  if (!part || part === S.image) return (S.image.segments || [''])[0];
  if (logicalRegion(part)) {
    const ev = S.exhibits.find(x => x.evidence_id === part.ev_id);
    return (ev && (ev.label || ev.path)) || (S.image.segments || [''])[0];
  }
  return partLabel(part, S.volumes?.partitions);
}

// Whether NTFS keeps this content in the file's own record.
function residentIn(e, streams, name) {
  const s = (streams || []).find(x => (x.default ? '' : x.name) === (name || ''));
  return s ? !!s.resident : e.mft !== undefined && !!e.resident;
}

async function showEntry(e, part, from = null, stream = null) {
  const pick = S.lastPick = { kind: 'entry', e, part, from, stream };
  if (!await useOwner(part) || S.lastPick !== pick) return;

  if (part && !scopedTo(part)) {
    setScope(partOffset(part), part.size ?? S.image.size, scopeLabel(part),
             part);
  }

  S.lastEntry = e;
  inspecting = { entry: e, part, from, stream };
  previewEntry(e, part, from, stream);
  const i = $('#inspect');
  i.innerHTML = `<div class="title">${esc(e.name)}</div>
    <div class="subtitle">${txt('ui.show_entry.reading')}</div>`;
  const reading = i.firstElementChild;
  const st = await api.get('stat', { part: partOffset(part),
                                    entry: JSON.stringify(e),
                                    stream: stream ? stream.name : undefined,
                                    snap: snapParam(part) }, ownerOf(part));
  // Something else was opened meanwhile, and is not to be replaced by this.
  if (!reading.isConnected) return;

  if (!st || st.error) {
    i.innerHTML = `<div class="title">${esc(e.name)}</div>
      <div class="subtitle">${esc(e.path || '')}</div>
      <div class="notice bad">${esc((st && st.error)
        || 'The record could not be read.')}</div>
      <p class="hint">${txt('help.nothing_shown_below_because_nothing_returned_empty')}</p>`;
    return;
  }

  const fileBytes = stream ? stream.size
    : (st.size != null ? st.size : (e.size != null ? e.size : null));

  const runs = (st.runs || []).map((r, n) => r.sparse
    ? `<div class="runbar sparse"><span>${txt('ui.show_entry.sparse')}</span>
        <span class="len">${fmt.bytes(r.length)}</span></div>`
    : r.initialised === false
    ? `<div class="runbar slack" data-off="${r.offset}" data-len="${r.length}">
        <span>run ${n + 1} · uninitialised · 0x${fmt.hex(r.offset, 10)}</span>
        <span class="len">${fmt.bytes(r.length)}</span></div>`
    : `<div class="runbar" data-off="${r.offset}" data-len="${r.length}">
        <span>run ${n + 1} · 0x${fmt.hex(r.offset, 10)}</span>
        <span class="len">${fmt.bytes(r.length)}</span></div>`).join('');

  const jr = st.journal_recovery ? `<h3>${txt('ui.recovered_journal')}</h3>
    <div class="notice">${esc(st.recovery || '')}</div>
    ${kv([
      [txt('ui.kv.transaction'), jr_seq(st)],
      [txt('ui.kv.committed'), st.journal_recovery.committed ? 'yes' : 'no'],
      [txt('ui.kv.size_then'), fmt.bytes(st.journal_recovery.size)],
      [txt('ui.kv.modified_then'), fmt.time(st.journal_recovery.modified)],
      [txt('ui.kv.images_in_journal'), st.journal_recovery.versions_found],
    ])}` : '';

  const slack = st.slack ? `<h3>${txt('ui.show_entry.slack')}</h3>
    <div class="runbar slack" data-off="${st.slack.offset}" data-len="${st.slack.length}">
      <span>0x${fmt.hex(st.slack.offset, 10)}</span>
      <span class="len">${st.slack.length} B</span></div>
    <p class="hint">${txt('help.bytes_after_end_file_inside_final_cluster')}</p>` : '';

  const stList = st.streams || (e.streams || []).map(x => ({ ...x }));
  const here = stream ? stream.name : '';
  const streams = !stList.length ? '' : `<h3>${txt('ui.data_streams')}</h3>
    ${stList.map(x => `
      <div class="runbar stream${x.name === here ? ' is-on' : ''}"
           data-stream="${esc(x.name)}">
        <span>${x.default ? '(unnamed \u2014 the file itself)' : esc(x.name)}${
          x.resident ? ' \u00b7 resident' : ''}${
          x.compressed ? ' \u00b7 compressed' : ''}${
          x.encrypted ? ' \u00b7 encrypted' : ''}</span>
        <span class="len">${fmt.bytes(x.size)}</span>
      </div>`).join('')}
    ${stList.length > 1 ? `<p class="hint">Named streams do not appear in a
      directory listing and are not counted in the file's size. Select one to
      read it.</p>` : ''}`;

  const xattrList = st.xattrs || [];
  const xattrDecoded = d => {
    if (Array.isArray(d)) {
      return `<ul class="xattr-urls">${d.map(u => `<li class="mono">${esc(u)}</li>`).join('')}</ul>`;
    }
    return kv([
      d.flags != null && [txt('ui.xattr.flags'), d.flags],
      d.agent != null && [txt('ui.xattr.agent'), d.agent],
      d.bundle_id != null && [txt('ui.xattr.bundle_id'), d.bundle_id],
      [txt('ui.xattr.quarantined_at'), d.quarantined_at != null
        ? fmt.time(d.quarantined_at) : txt('ui.xattr.no_quarantine_time')],
      d.event_id != null && [txt('ui.xattr.event_id'), d.event_id],
    ]);
  };
  const xattrs = !xattrList.length ? '' : `<h3>${txt('ui.extended_attributes')}</h3>
    ${xattrList.map(a => {
      const header = `<div class="runbar">
          <span>${esc(a.name)}${a.truncated ? ' · truncated' : ''}</span>
          <span class="len">${fmt.bytes(a.size)}</span>
        </div>`;
      if (a.value == null) {
        return `${header}<p class="hint">${txt('ui.xattr.value_not_captured')}</p>`;
      }
      const bytes = Uint8Array.from(atob(a.value), c => c.charCodeAt(0));
      if (a.decoded != null) {
        return `${header}${a.name === 'com.apple.metadata:kMDItemWhereFroms'
          ? `<p class="hint">${txt('ui.xattr.origin_urls')}</p>${xattrDecoded(a.decoded)}`
          : xattrDecoded(a.decoded)}`;
      }
      const preview = looksTextual(bytes)
        ? esc(decodeText(bytes).slice(0, 200))
        : Array.from(bytes.slice(0, 32))
            .map(b => b.toString(16).padStart(2, '0')).join(' ')
          + (bytes.length > 32 ? '…' : '');
      return `${header}<div class="hint mono">${preview}</div>`;
    }).join('')}`;

  const access = !(st.access || []).length ? '' : `<h3>${txt('ui.access_list')}</h3>
    <p class="hint">${txt('ui.access.order')}</p>
    ${st.access.map(a => `<div class="runbar">
        <span>${esc(a.who)}</span>
        <span class="len">${esc(a.type)}</span>
      </div>
      <div class="hint">${esc(a.rights)}${a.applies ? ' (' + esc(a.applies) + ')' : ''}</div>`).join('')}`;

  const ent = st.entropy && st.entropy.entropy !== null ? `<h3>${txt('ui.show_entry.entropy')}</h3>
    ${kv([
      [txt('ui.kv.bits_per_byte'), `${st.entropy.entropy.toFixed(3)} / 8`, true],
      [txt('ui.kv.reads_as'), st.entropy.band],
      [txt('ui.kv.measured_over'), fmt.bytes(st.entropy.bytes)
        + (st.entropy.sampled ? ' (sample)' : ' (whole file)')],
    ])}
    <p class="hint">${esc(st.entropy.note)}</p>` : '';

  const hb = st.hashes;
  const hashRows = !hb ? '' : kv([
    [txt('ui.kv.md5'), markup(`<span class="mono">${esc(hb.md5 || '')}</span>`)],
    [txt('ui.kv.sha_1'), markup(`<span class="mono">${esc(hb.sha1 || '')}</span>`)],
    [txt('ui.kv.sha_256'), markup(`<span class="mono">${esc(hb.sha256 || '')}</span>`)],
    [txt('ui.kv.computed'), fmt.time(hb.computed_at)],
    hb.partial && [txt('ui.hashed_over'), `${fmt.bytes(hb.read_bytes)} of ${
      fmt.bytes(hb.claimed_size)}`],
  ].filter(Boolean));

  const partialNote = !hb ? ''
    : hb.partial ? `<div class="notice bad">${txt('help.only_read_bytes_claimed_size_could_read', { read_bytes: fmt.bytes(hb.read_bytes), claimed_size: fmt.bytes(hb.claimed_size) })}</div>`
    : hb.read_unknown ? `<div class="notice">${txt('help.hash_recorded_before_tool_stored_how_much')}</div>`
    : '';

  const hits = (hb && hb.matches || []);
  const matchNote = !hits.length ? '' : `<div class="notice ${
    hits.some(m => m.kind === 'known_bad') ? 'bad' : ''}">${
    hits.map(m => `In <strong>${esc(m.set)}</strong> (${
      esc((m.kind || '').replace('_', ' '))})${
      m.label ? ` — ${esc(m.label)}` : ''}`).join('<br>')}</div>`;

  const hashBlock = stream ? '' : `<h3>${txt('ui.show_entry.hashes')}</h3>${hb
    ? hashRows + partialNote + matchNote
    : `<p class="hint">Not hashed. Nothing here has been read for a digest
       yet — this is an absence of work, not a property of the file.</p>`}`;

  const x = st.exif;
  const gps = x && x.coordinates;
  const exifBlock = !x ? '' : `<h3>${txt('ui.camera_metadata')}</h3>
    ${kv([
      x.summary.device && [txt('ui.kv.device'), x.summary.device, true],
      x.summary.serial && [txt('ui.kv.body_serial'), x.summary.serial],
      x.summary.owner && [txt('ui.kv.owner'), x.summary.owner],
      x.summary.lens && [txt('ui.kv.lens'), x.summary.lens],
      x.summary.software && [txt('ui.kv.software'), x.summary.software],
      x.summary.taken && [txt('ui.kv.taken'), x.summary.taken],
      [txt('ui.kv.byte_order'), x.byte_order],
    ].filter(Boolean))}
    <p class="hint">${esc(x.summary.note)}</p>
    ${!gps ? '' : gps.decoded ? `<h3>Location</h3>
      ${kv([
        [txt('ui.kv.latitude'), gps.latitude.toFixed(6), true],
        [txt('ui.kv.longitude'), gps.longitude.toFixed(6), true],
        gps.altitude_m !== undefined && [txt('ui.kv.altitude'), `${gps.altitude_m} m`],
        gps.fix_utc && [txt('ui.kv.gps_fix_utc'), gps.fix_utc],
      ].filter(Boolean))}
      ${gps.note ? `<div class="notice">${esc(gps.note)}</div>` : ''}
      ${gps.fix_note ? `<p class="hint">${esc(gps.fix_note)}</p>` : ''}`
      : `<div class="notice bad">${esc(gps.note)}</div>`}
    ${(x.thumbnail && Object.keys(x.thumbnail).length && x.thumbnail.DateTime
       && x.thumbnail.DateTime !== (x.image || {}).DateTime)
      ? `<div class="notice">The embedded thumbnail carries a different
          timestamp (${esc(x.thumbnail.DateTime)}) from the image itself.
          Thumbnails are not always rewritten when an image is edited.</div>`
      : ''}`;

  const missing = st.stream_missing ? `<div class="notice bad">${txt('help.record_stream_named_here_may_been_renamed', { here: esc(here) })}</div>` : '';

  i.innerHTML = `
    <div class="title">${esc(e.name)}${stream
      ? `<span class="stream-name">:${esc(stream.name)}</span>` : ''}</div>
    <div class="subtitle">${esc(e.path || '')}</div>
    ${missing}
    ${e.deleted && !st.journal_recovery
      ? `<div class="notice">${esc(st.recovery || 'Entry is marked deleted.')}</div>`
      : ''}
    ${kv([
      e.name_only ? !e.is_dir && e.size_was != null && [txt('ui.kv.size_then'), fmt.bytes(e.size_was)]
        : [txt('ui.kv.size'), fmt.bytes(stream ? stream.size : e.size), true],
      stream && [txt('ui.kv.file_size'), fmt.bytes(e.size)],
      st.came_from && [txt('ui.kv.came_from'), st.came_from],
      e.short_name && [txt('ui.kv.short_name'), e.short_name],
      e.mft !== undefined && (!e.name_only || e.number != null)
        && [txt('ui.kv.mft_record'), e.name_only ? e.number : e.mft],
      e.inode !== undefined && (!e.name_only || e.number != null)
        && [txt('ui.kv.inode'), e.number ?? e.inode],
      e.oid !== undefined && [txt('ui.kv.object_id'), e.oid],
      e.mode && [txt('ui.kv.mode'), e.mode],
      (e.uid !== undefined && e.uid !== null) && [txt('ui.kv.owner'), e.uid + ':' + e.gid],
      e.contiguous !== undefined && [txt('ui.kv.allocation'),
        e.contiguous ? 'contiguous (no FAT chain)' : 'FAT chain'],
      (e.valid_size !== undefined && e.valid_size !== e.size)
        && [txt('ui.kv.valid_data'), fmt.bytes(e.valid_size)],
      st.sequence !== undefined && [txt('ui.kv.sequence'), st.sequence],
      [txt('ui.kv.created'), fmt.time(e.created)],
      [txt('ui.kv.modified'), fmt.time(e.modified)],
      [txt('ui.kv.accessed'), fmt.time(e.accessed)],
      e.mft_modified && [txt('ui.kv.mft_changed'), fmt.time(e.mft_modified)],
      ...['changed', 'attr_modified', 'deleted_at', 'added', 'backed_up']
        .map(k => (e[k] || st[k]) && [txt('ui.kv.time_' + k),
                                      fmt.time(e[k] || st[k])]),
      ...['fn_created', 'fn_modified', 'fn_accessed', 'fn_mft_modified']
        .map(k => e[k] && !e.name_only
          && [txt('ui.kv.time_' + k), fmt.time(e[k])]),
    ])}
    ${streams}
    ${access}
    ${xattrs}
    ${exifBlock}
    ${ent}
    ${hashBlock}
    ${(st.damage || []).map(t =>
      `<div class="notice bad">${esc(t)}</div>`).join('')}
    ${st.note ? `<div class="notice">${esc(st.note)}</div>` : ''}
    ${st.not_kept ? `<div class="notice bad">${esc(txt('ui.snaps.not_kept',
      { size: fmt.bytes(st.not_kept) }))}</div>` : ''}
    ${runs ? `<h3>Data runs</h3>${typeof snapParam(part) === 'number'
      ? `<p class="hint">${esc(txt('ui.snaps.places'))}</p>` : ''}${runs}`
      : (st.filesystem === 'AD1' || !e.size) ? ''
                                                                             
                                                                              
                                                                            
                                                                            
                                                                          
                                                                  
      : `<div class="notice">${e.inline || st.mapping === 'inline'
        ? 'Content is inline — stored inside the inode, with no blocks allocated.'
        : residentIn(e, stList, here)
          ? 'Content is resident — stored inside the MFT record itself, with no '
            + 'clusters allocated.'
          : esc(txt('ui.show_entry.no_runs'))}</div>`}
    ${jr}
    ${slack}
    <div class="actions">
      ${                                                                 
                                                                              
                                                                            
                        ''}
      <button class="ghost" id="btn-goto-file"${
        entryOffset(st) == null && !fileBytes ? ' disabled' : ''
      }>${txt('ui.show_bytes')}</button>
      ${                                                                
                                                                       
                           ''}
      <button class="ghost" id="btn-export"${S.readOnly ? ' disabled' : ''}>${txt('ui.show_entry.export')}</button>
      <button class="ghost" id="btn-tag">${txt('ui.show_entry.tag')}</button>
      ${stream ? '' : `<button class="ghost" id="btn-hash-one">${
        hb ? 'Rehash' : 'Hash'}</button>`}
    </div>
    <div id="tag-strip" class="tag-strip"></div>`;

  $$('.runbar[data-stream]', i).forEach(el => el.addEventListener('click', () => {
    const name = el.dataset.stream;
    const want = stList.find(x => x.name === name) || null;
    showEntry(e, part, from, want && want.name ? want : null);
  }));

  // A place in the volume, and the bytes on screen are the file's own.
  $$('.runbar[data-off]', i).forEach(el => el.addEventListener('click', () =>
    jumpTo(partOffset(part), +el.dataset.off, +el.dataset.len || 1,
           part && part.ev_id)));
  $('#btn-goto-file')?.addEventListener('click',
    () => gotoEntry(st, part, e, stream));

  gotoEntry(st, part, e, stream);
  $('#btn-tag')?.addEventListener('click', () => tagDialog(e, part));
  renderTagStrip(e);
  $('#btn-export')?.addEventListener('click',
    () => exportEntryAs(e, part, stream ? stream.name : ''));
  $('#btn-hash-one')?.addEventListener('click',
    () => hashScope(part, 'item', e, e.name));
}

async function exportEntryAs(e, part, stream = '', { addExhibit = false } = {}) {
  if (e.is_dir) {
    return toast(txt('messages.toast.folder_file_export_export_items'));
  }
  const label = stream ? `${e.name}:${stream}` : (e.name || 'file');
  const suggested = stream
    ? `${e.name || 'file'}.stream-${stream.replace(/[^\w.-]/g, '_')}`
    : (e.name || '');
  const dest = await pickPath({ mode: 'save', title: 'Export ' + label,
                                file: suggested });
  if (dest === null) {
    return exportEntry(e, part, null, stream, { addExhibit });
  }
  if (dest === '') return;
  return exportEntry(e, part, dest, stream, { addExhibit });
}

async function exportEntry(e, part, dest = null, stream = '',
                           { addExhibit = false } = {}) {
  if (e.is_dir) {
    return toast(txt('messages.toast.folder_file_export_export_items'));
  }
  const r = await api.post('export/file', {
    part: partOffset(part), entry: e,
    node: nodeValue(e),
    name: e.name, path: e.path, size: e.size, dest, stream,
    add_exhibit: addExhibit,
    snap: snapParam(part) }, ownerOf(part));
  if (r.error) return toast(r.error);
  if (r.exhibit) {
    if (r.exhibit.added) {
      adoptOpened(r.exhibit.state);
      renderCases();
      const kind = r.exhibit.as === 'image'
        ? txt('ui.exhibit_kind.image') : txt('ui.exhibit_kind.logical');
      return toast(txt('messages.export.added_as_exhibit',
                       { name: e.name, path: r.path, kind }));
    }
    return toast(txt('messages.export.exhibit_not_added',
                     { name: e.name, path: r.path, error: r.exhibit.error }));
  }
  toast(`Exported ${stream ? `${e.name}:${stream}` : e.name} to ${r.path} · `
      + `SHA-256 ${r.sha256.slice(0, 16)}…`);
}

const COPY_MAX = 1 << 20;

async function rangeBytes(start, length) {
  const snap = S.scope.snap;
  const r = S.scope.entry
    ? await api.get('hex', { offset: start, length, part: S.scope.part,
                             entry: JSON.stringify(S.scope.entry),
                             stream: S.scope.stream || undefined,
                             snap: snap ?? undefined }, shownExhibit())
    : await api.get('hex', { offset: start, length, part: S.scope.part,
                             snap: snap ?? undefined }, shownExhibit());
  if (r.error) throw new Error(r.error);
  return b64ToBytes(r.data);
}

const hexOf = bytes => [...bytes]
  .map(b => b.toString(16).toUpperCase().padStart(2, '0')).join(' ');

const textOf = bytes => [...bytes]
  .map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');

async function toClipboard(text, what) {
  if (await writeClipboard(text)) {
    toast(txt('messages.toast.copied_characters', { what: what, characters: text.length.toLocaleString() }), 'action');
  } else {
    showCopyFallback(text, what);
  }
}

async function writeClipboard(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {                                                    }

  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-1000px';
  document.body.appendChild(ta);
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch { ok = false; }
  ta.remove();
  return ok;
}

function showCopyFallback(text, what) {
  let dlg = $('#dlg-copy');
  if (!dlg) {
    dlg = document.createElement('dialog');
    dlg.id = 'dlg-copy';
    dlg.innerHTML = `
      <form method="dialog" class="dlg">
        <h2 id="copy-what">${txt('ui.show_copy_fallback.copy')}</h2>
        <p class="hint">${txt('help.browser_would_write_clipboard_own_usually_needs')}</p>
        <textarea id="copy-text" rows="6" readonly
                  style="width:100%;font-family:var(--mono, monospace);
                         font-size:12px"></textarea>
        <menu><button value="ok" class="solid">${txt('ui.show_copy_fallback.done')}</button></menu>
      </form>`;
    document.body.appendChild(dlg);
  }
  $('#copy-what', dlg).textContent = what;
  const ta = $('#copy-text', dlg);
  ta.value = text;
  dlg.showModal();
  ta.focus();
  ta.select();
}

async function copyRange(start, length, as) {
  if (length > COPY_MAX) {
    return toast(txt('help.selection_value_copying_limited_copy_max_export', { value: fmt.bytes(length), COPY_MAX: fmt.bytes(COPY_MAX) }));
  }
  let bytes;
  try {
    bytes = await rangeBytes(start, length);
  } catch (e) {
    return toast(txt('messages.toast.could_read_those_bytes_message', { message: e.message }));
  }
  if (bytes.length < length) {
    toast(txt('messages.only_value_value2_could_read_copying', { value: fmt.bytes(bytes.length), value2: fmt.bytes(length) }));
  }
  return toClipboard(as === 'hex' ? hexOf(bytes) : textOf(bytes),
                     as === 'hex' ? 'Hex' : 'Text');
}

function hexMenu(ev) {
  const b = hex.c.getBoundingClientRect();
  const clicked = hex.hitTest(ev.clientX - b.left, ev.clientY - b.top);

  let sel = S.selection;
  const inSel = sel && sel.length > 0 && clicked !== null
             && clicked >= sel.start && clicked < sel.start + sel.length;
  if (!inSel && clicked !== null) {
    sel = { start: clicked, length: 1 };
    S.cursor = clicked;
    S.selection = sel;
    hex.draw();
    updateStatus();
  }
  const has = sel && sel.length > 0;
  const why = txt('help.click_did_land_byte_right_click_values');

  openMenu(ev.clientX, ev.clientY, [
    { label: txt('ui.copy_selection_hex'),
      hint: has ? fmt.bytes(sel.length) : '',
      disabled: !has,
      why,
      action: () => copyRange(sel.start, sel.length, 'hex') },
    { label: txt('ui.copy_selection_text'),
      hint: has ? fmt.bytes(sel.length) : '',
      disabled: !has,
      why,
      action: () => copyRange(sel.start, sel.length, 'text') },
  ]);
}

const PV_MAX = 1 << 20;

const STRINGS_SHOWN = 200;

function stringsNote(strs, bytes, size) {
  return `<p class="hint">${esc(strs.length >= STRINGS_SHOWN
    ? txt('ui.cut.strings', { shown: strs.length })
    : txt(size > bytes.length ? 'ui.cut.strings_part' : 'ui.cut.strings_all',
          { read: fmt.bytes(bytes.length), size: fmt.bytes(size) }))}</p>`;
}

// Runs of printable ASCII, stored one byte or two (UTF-16, as Windows
// writes much of its text) to the character.
function printableRuns(bytes, min = 4, cap = STRINGS_SHOWN) {
  const out = [];
  const ok = c => c >= 32 && c < 127;
  for (let i = 0; i < bytes.length && out.length < cap;) {
    if (!ok(bytes[i])) { i++; continue; }
    let end = i;
    while (ok(bytes[end])) end++;
    let step = 1;
    if (end - i < min) {
      step = 2;
      end = i;
      while (ok(bytes[end]) && bytes[end + 1] === 0) end += 2;
    }
    if ((end - i) / step < min) { i++; continue; }
    let run = '';
    for (; i < end; i += step) run += String.fromCharCode(bytes[i]);
    out.push(run);
  }
  return out;
}

const ascii = s => [...s].map(c => c.charCodeAt(0));

const MAGIC = [
  { ext: 'png',  mime: 'image/png',  raster: true, kind: 'image', sig: [0x89, 0x50, 0x4E, 0x47] },
  { ext: 'jpeg', mime: 'image/jpeg', raster: true, kind: 'image', sig: [0xFF, 0xD8, 0xFF] },
  { ext: 'gif',  mime: 'image/gif',  raster: true, kind: 'image', sig: [0x47, 0x49, 0x46, 0x38] },
  { ext: 'bmp',  mime: 'image/bmp',  raster: true, kind: 'image', sig: [0x42, 0x4D] },
  { ext: 'ico',  mime: 'image/x-icon', raster: true, kind: 'image', sig: [0x00, 0x00, 0x01, 0x00] },
  { ext: 'tiff', mime: 'image/tiff', kind: 'image', sig: [0x49, 0x49, 0x2A, 0x00] },
  { ext: 'tiff', mime: 'image/tiff', kind: 'image', sig: [0x4D, 0x4D, 0x00, 0x2A] },
  { ext: 'psd',  kind: 'image', sig: ascii('8BPS') },

  { ext: 'pdf',  mime: 'application/pdf', kind: 'doc', sig: ascii('%PDF') },
  { ext: 'rtf',  kind: 'doc', sig: ascii('{\\rtf') },

  { ext: 'ole2', kind: 'office', label: 'Office (OLE2) document',
    sig: [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] },

  { ext: 'sqlite', kind: 'db', label: txt('ui.sqlite_database'),
    sig: ascii(txt('ui.sqlite_format_3')) },
  { ext: 'esedb', kind: 'db', label: txt('ui.ese_database'), at: 4,
    sig: [0xEF, 0xCD, 0xAB, 0x89] },
  { ext: 'regf', kind: 'registry', label: txt('ui.windows_registry_hive'), sig: ascii('regf') },
  { ext: 'evtx', kind: 'log', label: txt('ui.windows_event_log'), sig: ascii('ElfFile') },
  { ext: 'lnk',  kind: 'meta', label: txt('ui.windows_shortcut'),
    sig: [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00] },
  { ext: 'pf',   kind: 'meta', label: 'Prefetch (compressed)', sig: ascii('MAM\x04') },

  { ext: 'zip',  kind: 'archive', sig: [0x50, 0x4B, 0x03, 0x04] },
  { ext: 'gzip', kind: 'archive', sig: [0x1F, 0x8B] },
  { ext: 'rar',  kind: 'archive', sig: ascii('Rar!') },
  { ext: '7z',   kind: 'archive', sig: [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] },
  { ext: 'cab',  kind: 'archive', sig: ascii('MSCF') },
  { ext: 'xz',   kind: 'archive', sig: [0xFD, 0x37, 0x7A, 0x58, 0x5A] },

  { ext: 'exe',  kind: 'exec', label: txt('ui.windows_executable'), sig: [0x4D, 0x5A] },
  { ext: 'elf',  kind: 'exec', label: 'ELF binary', sig: [0x7F, 0x45, 0x4C, 0x46] },

  { ext: 'mp3',  kind: 'audio', sig: ascii('ID3') },
  { ext: 'flac', kind: 'audio', sig: ascii('fLaC') },
  { ext: 'ogg',  kind: 'audio', sig: ascii('OggS') },
  { ext: 'mkv',  mime: 'video/webm', kind: 'video', sig: [0x1A, 0x45, 0xDF, 0xA3] },
];

const OOXML = [
  [/^word\//, txt('ui.word_document_docx')],
  [/^ppt\//, txt('ui.powerpoint_presentation_pptx')],
  [/^xl\//, txt('ui.excel_workbook_xlsx')],
  [/^mimetypeapplication\/vnd\.oasis/, txt('ui.opendocument_file')],
];

function sniffZip(b) {
  if (b.length < 32) return null;
  const n = b[26] | (b[27] << 8);
  const name = String.fromCharCode(...b.slice(30, Math.min(30 + n, b.length)));
  const probe = name + String.fromCharCode(...b.slice(30, 120)).replace(/[^\x20-\x7e]/g, '');
  for (const [re, label] of OOXML) {
    if (re.test(name) || re.test(probe)) {
      return { ext: 'ooxml', kind: 'office', label };
    }
  }
  // Word, Excel and PowerPoint write [Content_Types].xml first, so the first
  // entry says nothing. The entries after it are named in their own local
  // headers, which the bytes in hand usually reach.
  const seen = new TextDecoder('latin1').decode(b);
  for (const [re, label] of OOXML_PARTS) {
    if (re.test(seen)) return { ext: 'ooxml', kind: 'office', label };
  }
  return null;
}

const OOXML_PARTS = [
  [/PK[^]{26}word\//, txt('ui.word_document_docx')],
  [/PK[^]{26}ppt\//, txt('ui.powerpoint_presentation_pptx')],
  [/PK[^]{26}xl\//, txt('ui.excel_workbook_xlsx')],
];

// A large first entry can push the rest past the bytes read, so the name is
// the last word: these are the Office extensions that are zips inside.
const OFFICE_ZIP_EXT = /\.(docx|docm|dotx|dotm|xlsx|xlsm|xltx|xltm|xlsb|pptx|pptm|ppsx|potx|odt|ods|odp|ott|ots|otp)$/i;

function sniffIsoBmff(b) {
  if (b.length < 12 || String.fromCharCode(...b.slice(4, 8)) !== 'ftyp') return null;
  const brand = String.fromCharCode(...b.slice(8, 12)).trim();
  const heic = ['heic', 'heix', 'hevc', 'mif1'].includes(brand);
  return {
    ext: brand.toLowerCase(),
    kind: heic ? 'image' : 'video',
    mime: heic ? 'image/heic' : (brand === 'qt' ? 'video/quicktime' : 'video/mp4'),
    label: heic ? 'HEIF/HEIC image'
         : brand.startsWith('qt') ? txt('ui.quicktime_video_mov')
         : txt('ui.mp4_family_video_brand') + brand + '")',
  };
}

function sniff(b) {
  const iso = sniffIsoBmff(b);
  if (iso) return iso;
  if (b.length >= 12 && String.fromCharCode(...b.slice(0, 4)) === 'RIFF') {
    const form = String.fromCharCode(...b.slice(8, 12));
    if (form === 'WEBP') return { ext: 'webp', mime: 'image/webp', raster: true, kind: 'image' };
    if (form === 'AVI ') return { ext: 'avi', kind: 'video', label: 'AVI video' };
    if (form === 'WAVE') return { ext: 'wav', kind: 'audio', label: 'WAV audio' };
  }
  for (const m of MAGIC) {
    const at = m.at || 0;
    if (b.length >= at + m.sig.length &&
        m.sig.every((v, i) => b[at + i] === v)) {
      return (m.ext === 'zip' && sniffZip(b)) || m;
    }
  }
  return null;
}

// 'utf-16le' or 'utf-16be' where that is what `b` is written in: it says so,
// or nearly every other byte is the zero beside a plain letter.
function wideText(b) {
  if (b.length < 2) return null;
  if (b[0] === 0xFF && b[1] === 0xFE) return 'utf-16le';
  if (b[0] === 0xFE && b[1] === 0xFF) return 'utf-16be';
  const n = Math.min(b.length, 4096) >> 1;
  const plain = c => (c >= 32 && c < 127) || c === 9 || c === 10 || c === 13;
  let le = 0;
  let be = 0;
  for (let i = 0; i < n; i++) {
    if (plain(b[2 * i]) && b[2 * i + 1] === 0) le++;
    if (b[2 * i] === 0 && plain(b[2 * i + 1])) be++;
  }
  if (n >= 4 && le / n > 0.9) return 'utf-16le';
  return n >= 4 && be / n > 0.9 ? 'utf-16be' : null;
}

function looksTextual(b) {
  const n = Math.min(b.length, 4096);
  if (!n) return false;
  const wide = wideText(b);
  let odd = 0;
  let of = 0;
  const count = c => {
    of++;
    if (c < 32 && c !== 9 && c !== 10 && c !== 13) odd++;
  };
  if (wide) {
    const [lo, hi] = wide === 'utf-16le' ? [0, 1] : [1, 0];
    for (let i = 0; i + 1 < n; i += 2) count(b[i + lo] | b[i + hi] << 8);
  } else {
    for (let i = 0; i < n; i++) count(b[i]);
  }
  return odd / of < 0.05;
}

function decodeText(b) {
  // A byte order mark is not part of the text; the decoder takes it off.
  return new TextDecoder(wideText(b) || 'utf-8').decode(b);
}

function b64ToBytes(s) {
  const bin = atob(s || '');
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}

const KIND_GLYPH = {
  image: '▤', video: '▶', audio: '♪', doc: '▦', office: '▦', archive: '▩',
  exec: '⚙', db: '▤', registry: '▨', log: '≡', meta: '◈', binary: '▪',
};

const KIND_WHY = {
  doc: txt('messages.rendering_would_need_pdf_engine_tool_embed'),
  office: txt('messages.container_format_text_lives_compressed_parts_inside'),
  archive: txt('messages.contents_compressed_nothing_readable_sits_top_level'),
  video: txt('messages.browser_could_decode_container_codec'),
  audio: txt('messages.browser_could_decode_container_codec'),
  exec: txt('messages.nothing_meaningful_render_binary'),
  db: txt('messages.structured_storage_tables_inside_surface'),
  registry: txt('messages.open_registry_tab_browse_keys_values'),
  log: txt('messages.structured_binary_log_records_plain_text'),
  meta: txt('messages.small_binary_metadata_record'),
};

function typedCard(kind, e, truncated) {
  const label = kind.label
    || (kind.ext ? kind.ext.toUpperCase() + ' file' : txt('ui.unrecognised_binary'));
  const glyph = KIND_GLYPH[kind.kind] || KIND_GLYPH.binary;
  const why = truncated
    ? txt('messages.only_first_pv_max_read_cannot_rendered', { PV_MAX: fmt.bytes(PV_MAX) })
    : (KIND_WHY[kind.kind] || txt('messages.inline_viewer_format'));
  return `<div class="pv-card">
    <span class="pv-glyph">${glyph}</span>
    <div>
      <strong>${esc(label)}</strong>
      <span class="pv-meta">${fmt.bytes(e.size)}${
        kind.ext ? ' · ' + esc(kind.ext) : ''}</span>
      <p class="hint">${txt('help.why_bytes_intact_shown_below_export_writes', { why: esc(why) })}</p>
    </div>
  </div>`;
}

// A picture or a page is asked for by address alone, so that names it too.
function nameExhibit(q, part) {
  const id = (part && part.ev_id) ?? S.activeId;
  if (id != null) q.set('exhibit', String(id));
}

function fileURL(entry, part) {
  const q = new URLSearchParams({ part: part.offset, entry: JSON.stringify(entry) });
  nameExhibit(q, part);
  const snap = snapParam(part);
  if (snap != null) q.set('snap', String(snap));
  return `/api/file?${q}`;
}

function thumbnailURL(entry, part) {
  const q = new URLSearchParams({ part: part.offset, entry: JSON.stringify(entry) });
  nameExhibit(q, part);
  const snap = snapParam(part);
  if (snap != null) q.set('snap', String(snap));
  return `/api/thumbnail?${q}`;
}

function dirSet(name, meta, html, part = null) {
  $('#dir-name').textContent = name;
  $('#dir-meta').textContent = meta || '';
  $('#dirlist').innerHTML = html;
  snapBanner(part);
}

// Said above every list of a snapshot's files, and gone with it.
function snapBanner(part) {
  $$('.snap-banner').forEach(el => el.remove());
  if (snapParam(part) == null) return;
  $('#dirlist').insertAdjacentHTML('beforebegin',
    `<div class="notice snap-banner">${esc(
      txt('ui.snaps.viewing', { name: snapNamed(part) }))}
      <button class="ghost btn-snap-close">${esc(txt('ui.snaps.close'))}</button></div>`);
  $('.btn-snap-close').addEventListener('click', () => {
    const live = partIn(part.ev_id ?? S.activeId, partOffset(part));
    if (live) previewRoot(live);
  });
}

function pvSet(title, kind, html) {
  $('#preview-title').textContent = title;
  $('#preview-kind').textContent = kind || '';
  $('#preview-body').innerHTML = html;
}

function setViewerPane(name) {
  const v = $('#viewer');
  if (!v || (name !== 'hex' && name !== 'preview')) return;
  v.dataset.pane = name;
  $$('.viewer-tabs .tab').forEach(t => {
    const on = t.dataset.pane === name;
    t.classList.toggle('is-on', on);
    t.setAttribute('aria-selected', String(on));
  });
  if (name === 'hex') hex.resize();
}

const GLYPH = { dir: '▣', img: '▤', txt: '≡', bin: '▪' };

const IMG_RE = /\.(png|jpe?g|gif|bmp|webp|ico|tiff?|heic|avif)$/i;

let hashMap = { ev: null, part: null, snap: undefined, map: {} };

async function loadHashMap(on, force = false) {
  const part = partOffset(on), snap = snapParam(on);
  if (!force && hashMap.part === part && hashMap.ev === S.activeId
      && hashMap.snap === snap) return;
  // The case keeps hashes of the volume as it is now, none of a snapshot.
  const r = snap != null ? null
    : await api.get('hashmap', { part }).catch(() => null);
  hashMap = { ev: S.activeId, part, snap, map: (r && r.map) || {} };
}

// The handle a filesystem reader gives an entry: the MFT record (NTFS), inode
// (ext), object ID (APFS, logical evidence), catalog node ID (HFS+) or first
// cluster (FAT, exFAT). Kept in step with engine/nodes.py.
const NODE_KEYS = ['mft', 'inode', 'oid', 'cnid', 'start_cluster'];
function nodeValue(e) {
  for (const k of NODE_KEYS) if (e[k] != null) return e[k];
  return undefined;
}

const nodeOf = e => String(nodeValue(e) ?? '');

// The key tags and hashes are kept under. A first cluster is a place, not a
// file: a deleted file and the one there now share it, so the entry's own
// place is in the key too.
function nodeKey(e) {
  const v = nodeValue(e);
  return e.id != null && v != null && NODE_KEYS.every(
    k => k === 'start_cluster' || e[k] == null) ? `${v}@${e.id}` : String(v);
}

const handleOf = key => String(key).split('@')[0];

// Whether something kept under a key is about this entry (kept_for in
// engine/nodes.py). Where one of the two has only the handle, as in older
// cases, the path has to fit too.
function keptFor(key, row, e) {
  const own = nodeKey(e);
  return key === own || (own.includes('@') !== key.includes('@')
    && handleOf(key) === handleOf(own)
    && row.path === e.path && !!row.deleted === !!e.deleted);
}

function hashRow(e) {
  const own = nodeKey(e), map = hashMap.map;
  if (map[own]) return map[own];
  const key = own.includes('@') ? handleOf(own)
    : e.start_cluster == null ? own
      : Object.keys(map).find(k => keptFor(k, map[k], e));
  return map[key] && keptFor(key, map[key], e) ? map[key] : null;
}

const PAGE_ROWS = 400;

const PAGE_AHEAD = 600;

function folderOf(e) {
  const p = e.path || '';
  const cut = p.lastIndexOf('/');
  const dir = cut > 0 ? p.slice(0, cut) : (cut === 0 ? '/' : '');
  const root = dirView.rootPath;
  if (!root || root === '/') return dir;
  if (dir === root) return '/';
  return dir.startsWith(root + '/') ? dir.slice(root.length) : dir;
}

const dirView = {
  mode: 'list',
  sort: 'name',
  desc: false,
  filter: '',
  recursive: false,
  shown: PAGE_ROWS,
  rootPath: null,
  truncated: false,
  budget: 0,
  entries: [], name: '', part: null, id: undefined,
  self: null,
  trail: [],
  columnsOpen: false,
};

function resetDirView() {
  dirView.mode = 'list';
  dirView.sort = 'name';
  dirView.desc = false;
  dirView.filter = '';
  dirView.shown = PAGE_ROWS;
  dirView.entries = [];
  dirView.name = '';
  dirView.part = null;
  dirView.id = undefined;
  dirView.self = null;
  dirView.trail = [];
  dirView.columnsOpen = false;
  dirView.recursive = false;
  dirView.rootPath = null;
  dirView.truncated = false;
  dirView.budget = 0;
  lastPulse = null;
  walkCache.clear();
  markListScope();
}

function enterCase(next) {
  if ((next || null) === (S.casePath || null)) return;
  resetDirView();
}

function hashOf(e, which = 'sha256') {
  const h = hashRow(e);
  return h ? h[which] : null;
}

function matchOf(e) {
  const h = hashRow(e);
  return h ? h.match_kind : null;
}

function glyphFor(e) {
  return e.is_dir ? GLYPH.dir
    : IMG_RE.test(e.name) ? GLYPH.img
    : /\.(txt|log|csv|xml|json|ini|cfg|md)$/i.test(e.name) ? GLYPH.txt
    : GLYPH.bin;
}

function sortEntries(list) {
  const k = dirView.sort;
  const val = e => k === 'name' ? (e.name || '').toLowerCase()
    : k === 'size' ? (e.size || 0)
    : (e[k] || '');
  const dir = dirView.desc ? -1 : 1;
  return [...list].sort((a, b) => {
    if (!dirView.recursive && !!a.is_dir !== !!b.is_dir) {
      return a.is_dir ? -1 : 1;
    }
    const x = val(a), y = val(b);
    return (x < y ? -1 : x > y ? 1 : 0) * dir;
  });
}

function navEntries() {
  if (dirView.recursive) return [];
  const out = [];
  if (dirView.self) {
    out.push({ ...dirView.self, name: '.', _nav: 'self',
               _label: dirView.self.name || txt('ui.folder') });
  }
  if (dirView.self || (dirView.trail || []).length) {
    const up = (dirView.trail || []).at(-1);
    out.push({ is_dir: true, name: '..', _nav: 'up',
               _label: up ? (up.name || 'up') : txt('ui.volume_root') });
  }
  return out;
}

function visibleEntries() {
  const q = dirView.filter.trim().toLowerCase();
  const base = q ? dirView.entries.filter(e =>
    (e.name || '').toLowerCase().includes(q)) : dirView.entries;
  const all = sortEntries(base);
  return all.filter(e => !e.deleted).concat(all.filter(e => e.deleted));
}

async function previewDir(entries, name, part, id = undefined, self = null,
                          parent = null, scope = null) {
  if (part) await loadHashMap(part);
  if (scope) {
    dirView.trail = [];
  } else if (!parent) {
    dirView.trail = [];
  } else if (sameVolume(part, dirView.part)
             && parent.id === dirView.id && dirView.id !== id) {
    dirView.trail = [...(dirView.trail || []),
                     { id: dirView.id, name: dirView.name, self: dirView.self }];
  } else if (parent.id !== id) {
    dirView.trail = [{ id: parent.id, name: parent.name,
                       self: parent.self || null }];
  }
  dirView.entries = entries;
  dirView.name = name;
  dirView.part = part;
  dirView.id = id;
  dirView.self = self;
  dirView.shown = PAGE_ROWS;
  dirView.recursive = !!(scope && scope.recursive);
  dirView.rootPath = scope ? scope.rootPath : null;
  dirView.truncated = !!(scope && scope.truncated);
  dirView.budget = scope ? scope.budget || 0 : 0;
  renderDirView();
  markListScope();
  revealInTree(part, id);
}

async function dirUp() {
  const part = dirView.part;
  const trail = dirView.trail || [];
  if (!trail.length) {
    const p = snapParam(part) != null ? part
      : (S.volumes?.partitions || [])
        .find(x => x.offset === partOffset(part)) || part;
    return previewRoot(p);
  }
  const back = trail[trail.length - 1];
  dirView.trail = trail.slice(0, -1);
  const r = await fetchDir(partOffset(part), back.id, back.self?.path || "/",
                           part.ev_id, snapParam(part));
  if (r.error) return toast(r.error);
  dirView.entries = r.entries;
  dirView.name = back.name;
  dirView.id = back.id;
  dirView.self = back.self;
  await loadHashMap(part);
  renderDirView();
  revealInTree(part, back.id);
}

async function listAllBelow(part, e = null) {
  if (!await useOwner(part)) return;
  const node = e ? nodeValue(e) : null;
  const root = e ? (e.path || '/') : '/';
  const label = e ? (e.name || root) : txt('ui.dir.at_root');
  const scopeName = txt('ui.dir.scope_below', { name: label });

  const key = walkKey(part, node);
  const kept = walkCache.get(key);
  if (kept) {
    return previewDir(kept.entries, scopeName, part, node, e, null,
                      { recursive: true, rootPath: kept.root_path,
                        truncated: kept.truncated, budget: kept.budget });
  }

  const ask = () => api.post('dir/recurse', {
    part: partOffset(part), ev: part.ev_id ?? undefined,
    node: node ?? undefined, path: root, name: label,
    snap: snapParam(part) });

  let t = await ask();
  if (t.building) {
    const done = await awaitTask(t.task, 'Indexing MFT', { anyExhibit: true,
      modal: { title: txt('ui.indexing_master_file_table'),
               detail: txt('help.strata_reads_directory_tree_file_name_parent') },
    });
    if (!done) return toast(txt('messages.indexing_interrupted'));
    t = await ask();
  }
  if (t.error) return toast(t.error);

  const r = await awaitTask(t, scopeName, {
    indeterminate: true,
    modal: { title: scopeName, detail: t.detail },
  });
  if (!r) return;
  if (r.error) return toast(r.error);
  walkCache.set(key, r);

  await previewDir(r.entries, scopeName, part, node, e, null,
                   { recursive: true, rootPath: r.root_path,
                     truncated: r.truncated, budget: r.budget });
}

// The columns of the folder listing, after the name. The case decides which
// are shown and in what order (see loadCasePrefs); "path" only has a place in
// a listing of everything below a folder.
const FOLDER_COL_IDS = ['path', 'size', 'extension', 'signature', 'created',
                        'modified', 'accessed', 'md5', 'sha'];

const FOLDER_COLS = {
  path: {
    label: () => txt('ui.col.path'),
    head: th => th('path', txt('ui.col.path'), 'c-path', txt('ui.dir.title_path')),
    cell: e => `<td class="c-path" title="${esc(e.path || '')}">${
      esc(folderOf(e))}</td>`,
  },
  size: {
    label: () => txt('ui.kv.size'),
    head: th => th('size', txt('ui.kv.size')),
    cell: e => `<td class="sz">${e.is_dir ? '—' : fmt.bytes(e.size_was ?? e.size)}</td>`,
  },
  extension: {
    label: () => txt('ui.render_dir_view.extension'),
    head: () => `<th class="c-ty" title="${txt('ui.dir.title_extension')}">${
      txt('ui.render_dir_view.extension')}</th>`,
    cell: (e, t) => `<td class="ty2 c-ty">${
      esc(t ? (t.extension_says || '—') : '')}</td>`,
  },
  signature: {
    label: () => txt('ui.render_dir_view.signature'),
    head: () => `<th class="c-ty" title="${txt('ui.dir.title_signature')}">${
      txt('ui.render_dir_view.signature')}</th>`,
    cell: (e, t, bad) => `<td class="ty2 c-ty${bad ? ' bad' : ''}">${
      esc(t ? (t.content_is
        || (t.verdict === 'no signature' ? 'no signature' : '—')) : '')}</td>`,
  },
  created: {
    label: () => txt('ui.kv.created'),
    head: th => th('created', txt('ui.kv.created')),
    cell: e => `<td class="dt">${fmt.time(e.created)}</td>`,
  },
  modified: {
    label: () => txt('ui.kv.modified'),
    head: th => th('modified', txt('ui.kv.modified')),
    cell: e => `<td class="dt">${fmt.time(e.modified)}</td>`,
  },
  accessed: {
    label: () => txt('ui.kv.accessed'),
    head: th => th('accessed', txt('ui.kv.accessed')),
    cell: e => `<td class="dt">${fmt.time(e.accessed)}</td>`,
  },
  md5: {
    label: () => txt('ui.render_dir_view.md5'),
    head: () => `<th class="c-hash" title="${txt('ui.dir.title_md5')}">${
      txt('ui.render_dir_view.md5')}</th>`,
    cell: e => `<td class="ty2 mono c-hash" title="${esc(hashOf(e, 'md5') || '')}">${
      e.is_dir ? '' : (hashOf(e, 'md5')
        ? esc(hashOf(e, 'md5').slice(0, 12)) + '…' : '')}</td>`,
  },
  sha: {
    label: () => txt('ui.render_dir_view.sha'),
    head: () => `<th class="c-hash" title="${txt('ui.dir.title_sha256')}">${
      txt('ui.render_dir_view.sha')}</th>`,
    cell: e => `<td class="ty2 mono c-hash" title="${esc(hashOf(e) || '')}">${
      e.is_dir ? '' : (hashOf(e) ? esc(hashOf(e).slice(0, 12)) + '…' : '')}</td>`,
  },
};

// Which columns are drawn, in order. null means the case has not chosen.
function folderColumnList() {
  const chosen = S.folderColumns
    || S.folderColumnsDefault
    || FOLDER_COL_IDS;
  return chosen.filter(c => FOLDER_COLS[c]);
}

function folderColumns() {
  return folderColumnList().filter(c => c !== 'path' || dirView.recursive);
}

async function loadCasePrefs() {
  S.folderColumns = null;
  S.folderColumnsDefault = null;
  if (!S.casePath) return;
  const r = await api.get('case/prefs').catch(() => null);
  if (!r || r.error) return;
  S.folderColumns = Array.isArray(r.folder_columns) ? r.folder_columns : null;
  S.folderColumnsDefault = Array.isArray(r.folder_columns_default)
    ? r.folder_columns_default : null;
  if (dirView.id !== undefined && $('#dirlist .dv-list')) renderDirView();
}

async function saveFolderColumns(list) {
  S.folderColumns = list;
  if (!S.casePath) return;
  const r = await api.post('case/prefs', {
    case: S.casePath, folder_columns: list,
  }).catch(() => null);
  if (!r || r.error) toast(r?.error || txt('messages.columns_not_saved'));
}

function columnsMenuHTML() {
  const shown = folderColumnList();
  const rest = FOLDER_COL_IDS.filter(c => !shown.includes(c));
  const row = (c, on, i) => `
    <div class="col-row" data-col="${c}"${c === 'path'
      ? ` title="${esc(txt('ui.dir.columns_path_note'))}"` : ''}>
      <label class="check"><input type="checkbox" data-on ${on ? 'checked' : ''}>
        <span>${esc(FOLDER_COLS[c].label())}</span></label>
      <span class="col-move">
        <button class="ghost" data-up ${on && i > 0 ? '' : 'disabled'}
          title="${esc(txt('ui.dir.columns_up'))}">↑</button>
        <button class="ghost" data-down ${on && i < shown.length - 1 ? '' : 'disabled'}
          title="${esc(txt('ui.dir.columns_down'))}">↓</button>
      </span>
    </div>`;
  return `
    <div class="col-menu" id="col-menu" role="dialog"
         aria-label="${esc(txt('ui.dir.columns'))}">
      <div class="col-row is-fixed"><span>${esc(txt('ui.col.name'))}</span>
        <span class="dim">${esc(txt('ui.dir.columns_always'))}</span></div>
      ${shown.map((c, i) => row(c, true, i)).join('')}
      ${rest.map(c => row(c, false, -1)).join('')}
      <div class="col-foot">
        <span class="dim">${esc(S.casePath
          ? txt('ui.dir.columns_saved_in_case')
          : txt('ui.dir.columns_session_only'))}</span>
        <button class="ghost" id="col-reset">${esc(txt('ui.dir.columns_reset'))}</button>
      </div>
    </div>`;
}

function renderDirView() {
  const { name, part } = dirView;
  snapBanner(part);
  const nav = navEntries();
  const matched = visibleEntries();
  const entries = nav.concat(matched);
  const dirs = dirView.entries.filter(e => e.is_dir).length;
  const del = dirView.entries.filter(e => e.deleted).length;
  const imgs = dirView.entries.filter(e => !e.is_dir && IMG_RE.test(e.name));

  const bar = `
    <div class="dv-bar">
      <div class="dv-modes">
        ${['list', 'gallery'].map(m =>
          `<button class="dv-mode ${dirView.mode === m ? 'is-on' : ''}"
             data-mode="${m}">${m}</button>`).join('')}
      </div>
      <input type="text" class="dv-filter" id="dv-filter" placeholder="${txt('ui.filter_placeholder')}"
             value="${esc(dirView.filter)}">
      <span class="dv-count">${fmt.count(matched.length)}/${
        fmt.count(dirView.entries.length)}</span>
      ${dirView.mode === 'gallery' ? '' : `<span class="col-wrap">
        <button class="ghost" id="dv-columns" aria-haspopup="dialog"
          aria-expanded="${dirView.columnsOpen ? 'true' : 'false'}"
          title="${esc(txt('ui.dir.columns_title'))}">${esc(txt('ui.dir.columns'))}</button>
        ${dirView.columnsOpen ? columnsMenuHTML() : ''}</span>`}
    </div>`;

  const wide = dirView.recursive;
  const cols = folderColumns();

  const gone = matched.filter(e => e.deleted).length;
  const goneHead = n => esc(txt('ui.apart.gone', { gone: fmt.count(n) }));
  const rowsHTML = (from, to) => entries.slice(from, to).map((e, n) => {
    const i = from + n;
    const head = !e.deleted || entries[i - 1]?.deleted ? '' : `
        <tr class="is-apart"><td colspan="${cols.length + 1}">${
      goneHead(gone)}</td></tr>`;
    const t = e.type_check;
    const bad = t && t.mismatch;
    const mk = matchOf(e);
    return `${head}
        <tr data-i="${i}" class="${e._nav ? 'is-nav ' : ''}${
      e.deleted ? 'is-del' : ''}${bad ? ' is-typemis' : ''}${
      mk ? ' is-match-' + mk : ''}">
          <td class="nm"><span class="g">${e._nav ? '▲' : glyphFor(e)}</span>${
      esc(e.name)}${e._nav ? ` <span class="mis">${esc(e._label)}</span>` : ''}${
      bad ? ` <span class="mis" title="${esc(t.why)}">renamed?</span>` : ''}${
      mk ? ` <span class="hash-flag ${esc(mk)}">${esc(mk.replace('_', ' '))}</span>` : ''}</td>
          ${cols.map(c => FOLDER_COLS[c].cell(e, t, bad)).join('')}
        </tr>`;
  }).join('');

  const shots = entries.map((e, i) => [e, i])
                       .filter(([e]) => !e.is_dir && IMG_RE.test(e.name));
  const goneShots = shots.filter(([e]) => e.deleted).length;
  const shotsHTML = (from, to) => shots.slice(from, to).map(([e, i], n) => `${
    !e.deleted || shots[from + n - 1]?.[0].deleted ? ''
      : `<div class="is-apart">${goneHead(goneShots)}</div>`}
        <figure class="dv-shot" data-i="${i}">
          <img loading="lazy" alt="" src="${thumbnailURL(e, part)}"
               data-full="${esc(fileURL(e, part))}">
          <figcaption class="${e.deleted ? 'is-del' : ''}"
            title="${esc(e.name)}">${esc(e.name)}</figcaption>
        </figure>`).join('');

  const total = dirView.mode === 'gallery' ? shots.length : entries.length;
  const shown = Math.min(dirView.shown || PAGE_ROWS, total);

  let body;
  if (!entries.length) {
    body = `<p class="empty">${txt('messages.empty_directory')}</p>`;
  } else if (dirView.mode === 'gallery') {
    body = shots.length
      ? `<div class="dv-gallery">${shotsHTML(0, shown)}</div>`
      : `<p class="empty">${txt('ui.images_folder')}</p>`;
  } else {
    const th = (k, label, cls = '', title = '') =>
      `<th data-sort="${k}" class="${cls ? cls + ' ' : ''}${
        dirView.sort === k ? 'is-on ' + (dirView.desc ? 'desc' : 'asc') : ''
      }"${title ? ` title="${esc(title)}"` : ''}>${label}</th>`;
    body = `<table class="dv-list${wide ? ' is-flat' : ''}">
      <thead><tr>${th('name', txt('ui.col.name'))}${
        cols.map(c => FOLDER_COLS[c].head(th)).join('')}</tr></thead>
      <tbody>${rowsHTML(0, shown)}</tbody></table>`;
    if (!dirView.entries.length) {
      body += `<p class="empty">${txt('messages.empty_directory')}</p>`;
    }
  }

  let note = part ? damageHTML([damageOf(part)]) : '';
  if (dirView.truncated) {
    note += `<p class="dv-note is-warn">${txt('messages.recurse_truncated',
      { budget: fmt.count(dirView.budget) })}</p>`;
  }

  $('#dir-name').textContent = name;
  $('#dir-meta').textContent = `${fmt.count(dirView.entries.length)} items · ${
    fmt.count(dirs)} folders${del ? ` · ${fmt.count(del)} deleted` : ''}${
    imgs.length ? ` · ${fmt.count(imgs.length)} images` : ''}`;
  const tail = shown < total
    ? `<p class="dv-more">${txt('messages.list_showing_some',
        { shown: fmt.count(shown), total: fmt.count(total) })}</p>`
    : '';

  $('#dirlist').innerHTML =
    `<div class="pv-dir">${bar}${note}<div class="dv-body">${body}${tail}</div></div>`;

  const open = i => {
    const e = entries[i];
    if (!e) return;
    if (e._nav === 'up') return dirUp();
    showEntry(e, part, { entries: dirView.entries, name: dirView.name,
                         id: dirView.id, self: dirView.self });
  };
  const menu = (el, ev) => {
    ev.preventDefault();
    const e = entries[+el.dataset.i];
    if (!e || e._nav === 'up') return;
    openMenu(ev.clientX, ev.clientY, entryMenu(e, part), el);
  };
  const bodyEl = $('#dirlist .dv-body');
  const rowUnder = t => t.closest?.('tr[data-i], .dv-shot[data-i]') || null;
  bodyEl?.addEventListener('click', ev => {
    const el = rowUnder(ev.target);
    if (el) open(+el.dataset.i);
  });
  bodyEl?.addEventListener('contextmenu', ev => {
    const el = rowUnder(ev.target);
    if (el) menu(el, ev);
  });
  // Thumbnails try the (much cheaper) embedded EXIF thumbnail first; img
  // error events don't bubble, so this listens on the capture phase to
  // catch them from any <img> under bodyEl, including ones grow() adds
  // later. data-retried guards against looping if the full image 404s too.
  bodyEl?.addEventListener('error', ev => {
    const img = ev.target;
    if (img.tagName === 'IMG' && img.dataset.full && !img.dataset.retried) {
      img.dataset.retried = '1';
      img.src = img.dataset.full;
    }
  }, true);

  if (bodyEl && shown < total) {
    let drawn = shown;
    let adding = false;
    const grow = () => {
      if (adding || drawn >= total) return;
      if (bodyEl.scrollTop + bodyEl.clientHeight
          < bodyEl.scrollHeight - PAGE_AHEAD) return;
      adding = true;
      const next = Math.min(drawn + PAGE_ROWS, total);
      const holder = dirView.mode === 'gallery'
        ? $('#dirlist .dv-gallery') : $('#dirlist .dv-list tbody');
      holder?.insertAdjacentHTML('beforeend',
        dirView.mode === 'gallery' ? shotsHTML(drawn, next)
                                   : rowsHTML(drawn, next));
      drawn = next;
      dirView.shown = drawn;
      const more = $('#dirlist .dv-more');
      if (drawn >= total) more?.remove();
      else if (more) {
        more.textContent = txt('messages.list_showing_some',
          { shown: fmt.count(drawn), total: fmt.count(total) });
      }
      adding = false;
      grow();
    };
    bodyEl.addEventListener('scroll', grow, { passive: true });
    grow();
  }
  $$('#dirlist .dv-mode').forEach(el => el.addEventListener('click', () => {
    dirView.mode = el.dataset.mode;
    dirView.shown = PAGE_ROWS;
    renderDirView();
  }));
  $$('#dirlist .dv-list th[data-sort]').forEach(el =>
    el.addEventListener('click', () => {
      const k = el.dataset.sort;
      dirView.desc = dirView.sort === k ? !dirView.desc : false;
      dirView.sort = k;
      dirView.shown = PAGE_ROWS;
      renderDirView();
    }));
  wireColumnsMenu();
  const f = $('#dv-filter');
  if (f) {
    f.addEventListener('input', () => {
      dirView.filter = f.value;
      dirView.shown = PAGE_ROWS;
      const at = f.selectionStart;
      renderDirView();
      const nf = $('#dv-filter');
      nf.focus();
      nf.setSelectionRange(at, at);
    });
  }
}

function wireColumnsMenu() {
  $('#dv-columns')?.addEventListener('click', ev => {
    ev.stopPropagation();
    dirView.columnsOpen = !dirView.columnsOpen;
    renderDirView();
    $(dirView.columnsOpen ? '#col-menu input' : '#dv-columns')?.focus();
  });
  const menu = $('#col-menu');
  if (!menu) return;
  // Fixed, from the button's own position: the listing pane is short and
  // clips anything drawn inside it.
  const at = $('#dv-columns').getBoundingClientRect();
  menu.style.top = Math.round(at.bottom + 4) + 'px';
  menu.style.right = Math.max(8, Math.round(window.innerWidth - at.right)) + 'px';
  menu.style.maxHeight = Math.max(160, window.innerHeight - at.bottom - 24) + 'px';
  menu.addEventListener('click', ev => ev.stopPropagation());
  const change = async list => {
    await saveFolderColumns(list);
    renderDirView();
  };
  $$('#col-menu .col-row[data-col]').forEach(row => {
    const c = row.dataset.col;
    row.querySelector('[data-on]').addEventListener('change', ev => {
      const now = folderColumnList().filter(x => x !== c);
      change(ev.target.checked ? [...now, c] : now);
    });
    const move = by => {
      const list = folderColumnList();
      const i = list.indexOf(c);
      const j = i + by;
      if (i < 0 || j < 0 || j >= list.length) return;
      [list[i], list[j]] = [list[j], list[i]];
      change(list);
    };
    row.querySelector('[data-up]')?.addEventListener('click', () => move(-1));
    row.querySelector('[data-down]')?.addEventListener('click', () => move(1));
  });
  $('#col-reset')?.addEventListener('click', async () => {
    await saveFolderColumns(null);
    renderDirView();
  });
}

function closeColumnsMenu() {
  if (!dirView.columnsOpen) return;
  dirView.columnsOpen = false;
  if ($('#col-menu')) renderDirView();
}
document.addEventListener('click', closeColumnsMenu);
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape' && dirView.columnsOpen) {
    closeColumnsMenu();
    $('#dv-columns')?.focus();
  }
});

let pvToken = null;

async function previewEntry(e, part, from = null, stream = null) {
  if ($('#panel-hex-off')) return;
  const token = Symbol();
  pvToken = token;

  if (from && !e.is_dir && dirView.id !== from.id) {
    previewDir(from.entries, from.name, part, from.id, from.self || null);
  }

  if (e.is_dir) {
    pvSet(e.name || txt('ui.preview.preview_title'), '',
          `<p class="empty">${txt('messages.folder_has_a_listing_not_a_preview')}</p>`);
    const nodeId = nodeValue(e);
    if (!dirCache.has(dirKey(part.offset, nodeId, part.ev_id,
                       part.snap))) {
      dirSet(e.name, 'reading…', `<p class="empty">${txt('ui.reading_directory')}</p>`,
             part);
    }
    const r = await fetchDir(part.offset, nodeId, e.path, part.ev_id,
                             part.snap);
    if (pvToken !== token) return;
    if (r.error) return dirSet(e.name, 'error',
                               `<p class="empty">${esc(r.error)}</p>`, part);
    return previewDir(r.entries, e.name, part, nodeId, e, from);
  }

  const label = stream ? `${e.name}:${stream.name}` : e.name;
  const size = stream ? stream.size : e.size;

  if (!size) {
    return pvSet(label, 'empty', stream
      ? `<p class="pv-note">${txt('help.stream_present_record_holds_bytes_empty_stream')}</p>`
      : `<p class="pv-note">${txt('ui.file_content')}</p>`);
  }

  pvSet(label, 'reading…', `<p class="empty">${txt('ui.preview_entry.reading')}</p>`);
  const want = Math.min(size, PV_MAX);
  const r = await api.get('preview', { part: part.offset,
                                       entry: JSON.stringify(e), length: want,
                                       stream: stream ? stream.name : undefined,
                                       snap: snapParam(part) });
  if (pvToken !== token) return;
  if (r.error) return pvSet(label, 'error', `<p class="empty">${esc(r.error)}</p>`);

  const bytes = b64ToBytes(r.data);
  if (!bytes.length) {
    return pvSet(label, 'no data',
      `<p class="pv-note">${txt('help.readable_content_clusters_may_unallocated_overwritten')}</p>`);
  }
  const truncated = size > bytes.length;
  const kind = sniff(bytes);

  if (stream) {
    const head = kind ? `${kind.ext} · ` : '';
    if (looksTextual(bytes)) {
      return pvSet(label, `${head}stream${truncated ? ' · truncated' : ''}`,
        textHTML(decodeText(bytes), 'pv-text', truncated));
    }
    const strs = printableRuns(bytes);
    return pvSet(label, `${head}stream · strings`,
      (strs.length ? stringsNote(strs, bytes, size)
        + `<pre class="pv-text">${escText(strs.join('\n'))}</pre>` : '')
      + `<p class="pv-note">${strs.length
          ? txt('ui.stream.note', { size: fmt.bytes(size) })
          : txt('ui.stream.note_no_strings', { size: fmt.bytes(size) })}</p>`);
  }

  if (kind?.ext === 'regf') return openRegistry(e, part);
  if (kind?.ext === 'evtx') return openEventLog(e, part);
  if (kind?.ext === 'sqlite') return openSqlite(e, part);
  if (kind?.ext === 'esedb') return openEse(e, part);
  if (/\.(ldb|sst)$/i.test(e.name) ||
      (/\.log$/i.test(e.name) &&
       /(Local|Session) Storage|IndexedDB|Sync Data|leveldb/i.test(e.path || ''))) {
    return openLevelDb(e, part);
  }

  const streamURL = fileURL(e, part);

  if (kind?.raster || (kind?.kind === 'image' && kind.mime)) {
    return pvSet(e.name, kind.ext,
      `<div class="pv-image"><img alt="" src="${streamURL}"></div>`);
  }

  if (kind?.kind === 'office') return openDocument(e, part);
  if (kind?.ext === 'zip' && OFFICE_ZIP_EXT.test(e.name || '')) {
    return openDocument(e, part);
  }
  if (kind?.ext === 'zip' || (kind?.kind === 'archive' && kind.ext === 'zip')) {
    return openArchive(e, part);
  }
  if (kind?.ext === 'pdf') return openPdf(e, part);
  const markup = markupKind(bytes, e.name);
  if (markup) return openMarkup(e, part, markup);

  if (kind?.kind === 'video' || kind?.kind === 'audio') {
    const tag = kind.kind === 'video' ? 'video' : 'audio';
    return pvSet(e.name, kind.ext, `
      <div class="pv-media">
        <${tag} controls preload="metadata" src="${streamURL}"></${tag}>
        <p class="hint">${txt('help.ext_size_decoded_browser_play_codec_inside', { ext: esc(kind.label || kind.ext.toUpperCase()), size: fmt.bytes(e.size) })}</p>
      </div>`);
  }

  if (kind && !looksTextual(bytes)) {
    return pvSet(e.name, kind.ext, typedCard(kind, e, truncated));
  }

  if (looksTextual(bytes)) {
    return pvSet(e.name, [kind?.ext, 'text', truncated && 'truncated']
      .filter(Boolean).join(' · '),
      textHTML(decodeText(bytes), 'pv-text', truncated));
  }

  const strs = printableRuns(bytes);
  pvSet(e.name, 'binary · strings',
    strs.length ? stringsNote(strs, bytes, size) + `<pre class="pv-text">${escText(strs.join('\n'))}</pre>`
      : `<p class="pv-note">${txt('ui.binary_size_printable_strings_first_value', { size: fmt.bytes(e.size), value: fmt.bytes(bytes.length) })}</p>`);
}

const COLS_KEY = 'strata.columns';
let colWidths = {};
try { colWidths = JSON.parse(localStorage.getItem(COLS_KEY) || '{}'); } catch {}

function tableKey(t) {
  if (t.dataset.rzKey) return t.dataset.rzKey;
  const heads = [...t.querySelectorAll(txt('ui.thead_th'))]
    .map(th => th.textContent.trim().slice(0, 12)).join('|');
  return `${t.className.trim().split(/\s+/).join('.')}#${heads}`;
}

function makeResizable(t) {
  if (t.dataset.rz) return;
  const ths = [...t.querySelectorAll(txt('ui.thead_th'))];
  if (ths.length < 2) return;
  t.dataset.rz = '1';
  const key = tableKey(t);
  const saved = colWidths[key] || {};

  const measured = ths.map(th => Math.round(th.getBoundingClientRect().width));
  ths.forEach((th, i) => {
    const w = saved[i] || measured[i];
    if (w) th.style.width = w + 'px';
    th.classList.add('rz-th');
    if (i === ths.length - 1) return;
    const grip = document.createElement('span');
    grip.className = 'colgrip';
    grip.title = txt('ui.drag_resize_double_click_reset');
    th.appendChild(grip);
    grip.addEventListener('mousedown', ev => beginResize(ev, t, th, i, key));
    grip.addEventListener('dblclick', ev => {
      ev.preventDefault();
      ev.stopPropagation();
      th.style.width = '';
      delete (colWidths[key] || {})[i];
      saveCols();
    });
  });
  t.classList.add('is-rz');
}

function beginResize(ev, table, th, index, key) {
  ev.preventDefault();
  ev.stopPropagation();
  const startX = ev.clientX;
  const startW = th.getBoundingClientRect().width;
  document.body.classList.add('is-colresize');

  const move = e => {
    const w = Math.max(32, Math.round(startW + (e.clientX - startX)));
    th.style.width = w + 'px';
  };
  const up = () => {
    window.removeEventListener('mousemove', move);
    window.removeEventListener('mouseup', up);
    document.body.classList.remove('is-colresize');
    colWidths[key] = colWidths[key] || {};
    colWidths[key][index] = Math.round(th.getBoundingClientRect().width);
    saveCols();
  };
  window.addEventListener('mousemove', move);
  window.addEventListener('mouseup', up);
}

function saveCols() {
  try { localStorage.setItem(COLS_KEY, JSON.stringify(colWidths)); } catch {}
}

function scanForTables(root = document) {
  root.querySelectorAll?.('table:not([data-rz])').forEach(t => {
    if (t.querySelector(txt('ui.thead_th'))) makeResizable(t);
  });
}

function initColumnResize() {
  scanForTables();
  let pending = null;
  const obs = new MutationObserver(() => {
    clearTimeout(pending);
    pending = setTimeout(() => scanForTables(), 30);
  });
  obs.observe(document.body, { childList: true, subtree: true });
}

let triageHigh = null;

async function loadTriage() {
  const box = $('#triage-results');
  box.hidden = false;
  $('#art-results').hidden = true;
  artPick = null;
  renderArtTree();
  box.innerHTML = `<p class="empty">${txt('ui.load_triage.gathering')}</p>`;
  let r;
  try { r = await api.get('triage'); } catch { r = null; }
  if (!r || r.error) {
    box.innerHTML = `<p class="empty">${esc(r?.error || 'Nothing to show.')}</p>`;
    return;
  }
  const f = r.findings || [];
  triageHigh = f.filter(x => x.severity === 'high').length;
  if (!artPick) tabCount('triage', triageHigh);
  if (!f.length) {
    box.innerHTML = `<p class="empty">${txt('ui.nothing_flag')}</p>`;
    return;
  }
  box.innerHTML = f.map((x, i) => `
    <div class="tri tri-${x.severity}${x.not_run ? ' is-unrun' : ''}" data-i="${i}">
      <div class="tri-head">
        <span class="tri-dot"></span>
        <span class="tri-title">${esc(x.title)}</span>
        ${x.not_run ? '<span class="tri-unrun">not looked for</span>' : ''}
      </div>
      <div class="tri-detail">${esc(x.detail)}</div>
      ${x.items && x.items.length ? `<div class="tri-items">${
        x.items.slice(0, 40).map(it => triageItem(x.kind, it)).join('')}${
        x.items.length > 40 ? `<div class="tri-more">and ${
          fmt.count((x.items_total ?? x.items.length) - 40)} more</div>` : ''}</div>` : ''}
      ${x.action ? `<button class="linkish" data-act="${x.action}"${
        x.part === undefined || x.part === null ? '' : ` data-part="${x.part}"`}${
        x.evidence == null ? '' : ` data-ev="${x.evidence}"`}
        >${actionLabel(x.action, x.not_run)}</button>` : ''}
    </div>`).join('') +
    `<p class="hint">${esc(r.note)}</p>`;

  $$('#triage-results [data-act]').forEach(el =>
    el.addEventListener('click', () => triageAction(
      el.dataset.act,
      el.dataset.part === undefined ? undefined : +el.dataset.part,
      el.dataset.ev)));
  $$('#triage-results .tri-item[data-path]').forEach(el =>
    el.addEventListener('click', () => openTriageItem(el.dataset)));
}

function triageItem(kind, it) {
  if (kind === 'encrypted') {
    return `<div class="tri-item"><b>${esc(it.exhibit)}</b> ${esc(it.slot)} ·
      ${esc(it.type)} <span class="${it.unlocked ? 'ok' : 'warn'}">${
      it.unlocked ? 'unlocked' : 'locked'}</span></div>`;
  }
  if (kind === 'unreadable') {
    return `<div class="tri-item"><b>${esc(it.exhibit)}</b> ${esc(it.slot)}
      <span class="tri-note">${esc((it.note || '').slice(0, 120))}</span></div>`;
  }
  if (kind === 'unread') {
    return `<div class="tri-item">
      <span class="tri-name">${esc(it.what)}</span>
      <span class="tri-says">${esc(it.exhibit)} ${esc(it.slot)} · <b>${
        it.count}</b></span>
      <span class="tri-path">${esc(it.paths.join('; '))}</span></div>`;
  }
  if (kind === 'registry') {
    return `<div class="tri-item">
      <span class="tri-name">${esc(it.section)}</span>
      <span class="tri-says">${esc(it.hive || '')}${
        it.exhibit ? ' · ' + esc(it.exhibit) : ''} — <b>${it.count}</b></span>
      ${it.path || it.deleted ? `<span class="tri-path">${esc(it.path || '')}${
        it.deleted ? ' · ' + txt('ui.timeline.deleted_flag') : ''}</span>` : ''}
      ${it.note ? `<span class="tri-path">${esc(it.note)}</span>` : ''}
      </div>`;
  }
  if (kind === 'filetype') {
    return `<div class="tri-item ${it.severity === 'high' ? 'is-high' : ''}"
        data-path="${esc(it.path || '')}" data-part="${it.part ?? ''}"
        data-node="${esc(String(it.node ?? ''))}" data-name="${esc(it.name || '')}"
        data-size="${it.size ?? 0}" data-deleted="${it.deleted ? 1 : 0}"
        data-evidence="${it.evidence_id ?? ''}">
      <span class="tri-name">${esc(it.name)}</span>
      <span class="tri-says">.${esc(it.extension || '')} says ${
        esc(it.extension_says || '?')} → <b>${esc(it.content_is || '?')}</b></span>
      <span class="tri-path">${nameIfSeveral(it.evidence_id)
        ? esc(it.exhibit || '') + ' · ' : ''}${esc(it.path || '')}${
        goneMark(it.deleted)}</span></div>`;
  }
  return '';
}

function actionLabel(act, unrun) {
  return { filetypes: unrun ? txt('ui.verify_file_types_now') : txt('ui.re_verify_file_types'),
           registry: unrun ? txt('ui.read_registry_now') : txt('ui.re_read_registry'),
           usn: unrun ? txt('ui.read_change_journal') : txt('ui.show_change_journal'),
           unlock: txt('ui.go_volume'), index: txt('ui.build_index'),
           hashes: txt('ui.import_hash_set'), tags: txt('ui.show_tagged_items') }[act] || act;
}

async function triageAction(act, part, ev) {
  if (act === 'filetypes') return runFileTypes();
  if (act === 'registry') return runRegistry();
  if (act === 'usn') {
    if (ev && !await useExhibit({ evidence_id: +ev })) return;
    $('.tab[data-view="triage"]')?.click();
    const sel = $('#art-scope');
    if (sel && part !== undefined && part !== null) sel.value = String(part);
    artMode = 'usn';
    if (pluginPick) { pluginPick = null; renderPluginList(); }
    $$('.dv-mode[data-art]').forEach(b =>
      b.classList.toggle('is-on', b.dataset.art === 'usn'));
    return doArtifacts();
  }
  if (act === 'index' || act === 'hashes') {
    $(`.tab[data-view="${act === 'index' ? 'find' : 'hash'}"]`)?.click();
    return;
  }
  if (act === 'tags') return $('.tab[data-view="tags"]')?.click();
  if (act === 'unlock') return $('.tab[data-view="sources"]')?.click();
}

// The entry that something kept in the case is about: the server finds it by
// its path and handle, and knows which handle each file system uses.
async function entryOf(kept, part) {
  if (!await useOwner(part)) return null;
  const r = await api.get('entry', { part: partOffset(part),
                                     kept: JSON.stringify(kept),
                                     snap: snapParam(part) }).catch(() => null);
  if (r && r.entry) return r.entry;
  toast((r && r.error) || txt('messages.mark_file_not_readable'));
  return null;
}

async function openTriageItem(d) {
  const part = d.part === '' ? S.scope.part : +d.part;
  const p = partIn(d.evidence, part);
  if (!p) return toast(txt('messages.toast.partition_open_exhibit'));
  const entry = await entryOf({ name: d.name, path: d.path, size: +d.size,
                                is_dir: false, deleted: d.deleted === '1',
                                node: d.node }, p);
  if (entry) showEntry(entry, p);
}

async function runFileTypes() {
  const all = $('#ft-all')?.checked;
  const t = await api.post('filetypes/scan', { all_evidence: !!all });
  const r = await awaitTask(t, txt('ui.verifying_file_types'), { anyExhibit: true,
    modal: { title: txt('ui.verifying_file_types'),
             detail: txt('help.reading_first_few_hundred_bytes_every_file') },
  });
  if (!r) return;
  if (r.error) return toast(r.error);
  const checked = (r.scans || []).reduce((n, x) => n + (x.checked || 0), 0);
  const mis = (r.scans || []).reduce((n, x) => n + (x.mismatches || 0), 0);
  const high = (r.scans || []).reduce((n, x) => n + (x.high || 0), 0);
  toast(txt('messages.filetypes.checked',
          { checked: checked.toLocaleString(), count: mis, high }));
  dirCache.clear();
  walkCache.clear();
  loadTriage();
}

async function runRegistry() {
  const all = $('#ft-all')?.checked;
  const t = await api.post('registry/report', { all_evidence: !!all });
  const r = await awaitTask(t, txt('ui.reading_registry'), { anyExhibit: true,
    modal: { title: txt('ui.reading_well_known_registry_keys'),
             detail: txt('help.machine_identity_usb_storage_attached_networks_joined') },
  });
  if (!r) return;
  if (r.error) return toast(r.error);
  S.registry = r.hives || [];
  const blank = S.registry.filter(h => h.unreadable && h.empty).length;
  const bad = S.registry.filter(h => h.unreadable && h.cause === 'damaged').length;
  const other = S.registry.filter(h => h.unreadable && !h.empty
    && h.cause !== 'damaged').length;
  const ok = S.registry.length - blank - bad - other;
  toast(txt('messages.registry.read_hives', { count: ok })
      + (bad ? txt('messages.registry.would_not_parse', { count: bad })
             : '')
      + (other ? txt('messages.registry.not_read', { count: other }) : '')
      + (blank ? txt('messages.registry.never_written', { count: blank })
               : '') + '.');
  loadTriage();
  renderRegistryReport();
}

function renderRegistryReport() {
  const hives = S.registry || [];
  if (!hives.length) return;
  const owner = h => {
    if (h.kind !== 'NTUSER' && h.kind !== 'USRCLASS') return h.kind;
    const parts = (h.hive || '').replace(/\\/g, '/').split('/').filter(Boolean);
    const i = parts.findIndex(p => ['users', 'serviceprofiles',
                                   txt('ui.documents_settings')]
                                   .includes(p.toLowerCase()));
    return i >= 0 && parts[i + 1] ? `${h.kind} (${parts[i + 1]})` : h.kind;
  };
  const body = hives.map(h => `
    <div class="regrep">
      <div class="regrep-head">${esc(owner(h)
        || (h.empty ? 'never written' : h.cause === 'damaged' ? 'would not parse'
          : 'not read'))}
        <span class="regrep-src">${esc(h.exhibit || '')} · ${esc(h.hive || '')}${
          h.deleted ? ' · ' + txt('ui.timeline.deleted_flag') : ''}</span></div>
      ${h.unreadable
        ? `<p class="hint${h.empty ? '' : ' warn'}">${esc(h.note)}</p>` : ''}
      ${(h.sections || []).map(sec => `
        <details class="regsec"${sec.count ? ' open' : ''}>
          <summary>${esc(sec.title)} <span class="dq">${sec.count || 0}</span></summary>
          ${sec.error ? `<p class="hint warn">${esc(sec.error)}</p>` : ''}
          ${sec.damage ? `<p class="hint warn">${esc(sec.damage)}</p>` : ''}
          ${sec.note ? `<p class="hint">${esc(sec.note)}</p>` : ''}
          ${sec.rows && sec.rows.length ? rowsTable(sec.rows) : ''}
        </details>`).join('')}
    </div>`).join('');
  pvSet(txt('ui.registry_well_known_keys'),
        txt('ui.count.hives', { count: hives.length }), body);
}

// A row as text: times read like any other, lists on one line.
const plainRow = row => Object.fromEntries(Object.entries(row)
  .filter(([, v]) => v != null && v !== '')
  .map(([k, v]) => [k, typeof v === 'string' && hasZone(v) && /^\d{4}-\d\d-\d\dT/.test(v)
    ? fmt.time(v) : typeof v === 'object' ? JSON.stringify(v) : v]));

// Rows that do not all have the same fields, each value under its own heading.
function rowsTable(rows) {
  const cols = [...new Set(rows.flatMap(row => Object.keys(row)))];
  return `<table class="reg-vals"><thead><tr>${
    cols.map(k => `<th>${esc(k)}</th>`).join('')
  }</tr></thead><tbody>${rows.map(row => `<tr>${
    cols.map(k => `<td class="dv">${esc(row[k] ?? '')}</td>`).join('')
  }</tr>`).join('')}</tbody></table>`;
}

function switchTo(state, { keepTree = false } = {}) {
  dirCache.clear();
  walkCache.clear();
  artCache.clear();
  S.fileHits = [];
  if (S.timeline?.scope !== 'tagged') clearTimelinePanel();
  S.findHits = [];
  const staleFind = $('#find-results');
  if (staleFind) staleFind.innerHTML = '';
  $('#find-actions').hidden = true;
  tabCount('find', null);
  S.carveHits = [];
  $('#carve-results').innerHTML = '';
  tabCount('carve', null);
  S.hashRows = [];
  $('#hash-results').innerHTML = '';
  tabCount('hash', null);
  S.structures = [];
  S.lastEntry = null;
  clearLists();
  S.tags = [];
  attackState.pick = null;
  applyOpened(state, { tree: !keepTree });
  if (!state.open) return;
  if (keepTree) {
    // What is on show is of the exhibit chosen, or there is nothing. Opening
    // a folder of another exhibit in the tree also chooses it.
    if (S.scope.ev !== S.activeId) clearViewer();
    markActiveExhibit();
    S.marks = [];
    fieldIndex = [];
    S.focusField = null;
    loadMarks();
    loadOfExhibit();
    refreshIndexState();
    renderStructures();
    core.draw();
    hex.draw();
    return;
  }
  previewNone(txt('messages.select_partition_file'));
  loadMarks();
  loadOfExhibit();
  loadNotes();
  loadTemplates();
  refreshIndexState();
  loadTimezone(false);
  const now = (state.evidence || [])
    .find(e => e.evidence_id === state.active_id);
  if (now) toast(txt('messages.toast.now_showing_label', { label: now.label }));
}

// The artefact list on show is of the exhibit before this one: its rows open,
// export and report by record number, which here is some other file. What
// Triage says of the case as a whole stays.
function clearLists() {
  listView = null;
  artPick = null;
  $('#art-results').innerHTML = '';
  $('#art-results').hidden = true;
  $('#art-tree').innerHTML = '';
  $('#triage-results').hidden = false;
  tabCount('triage', triageHigh);
  for (const id of ['#tag-results', '#mark-results', '#attack-results',
                    '#attack-tactics']) $(id).innerHTML = '';
}

// What a tab shows of one exhibit, read again for the one now chosen.
function loadOfExhibit() {
  loadTags();
  showAttack();
  loadSavedArtefacts();
}

async function writeReport() {
  const r = await api.post('report/write', {});
  if (r.error) return toast(r.error);
  toast(txt('help.report_written_path_r_open_browser_print', { path: r.path, r: fmt.bytes(r.bytes) }));
}

function tzLabel(mins) {
  const s = mins < 0 ? '-' : '+';
  return `${s}${String(Math.floor(Math.abs(mins) / 60)).padStart(2, '0')}:${
    String(Math.abs(mins) % 60).padStart(2, '0')}`;
}

// The zone already applied to the case, if any. Loading it never starts a
// detection, so a page reload can restore it cheaply.
async function loadAppliedTimezone() {
  let r;
  try { r = await api.get('timezone'); } catch { return null; }
  if (r.applied) {
    S.tz = { ...r.applied, label: tzLabel(r.applied.offset_minutes) };
  }
  S.tzCandidates = r.candidates || [];
  renderTzStat();
  return r;
}

async function loadTimezone(prompt = false) {
  const r = await loadAppliedTimezone();
  if (!r || r.applied) return;

  if (!r.detected) {
    const t = await api.post('timezone/detect', {});
    const got = await awaitTask(t, txt('ui.tz.time_zone'));
    if (!got) return;
    S.tzCandidates = got.candidates || [];
    renderTzStat();
  }
  if (prompt && S.tzCandidates.length) tzDialog();
}

function renderTzStat() {
  renderNotes();
  const el = $('#stat-tz');
  if (!el) return;
  if (!S.tz) {
    el.textContent = S.tzCandidates?.length
      ? txt('ui.utc_tzcandidates_zone_found', { tzCandidates: S.tzCandidates.length }) : 'UTC';
    el.classList.remove('is-on');
  } else {
    el.textContent = `${S.tz.name || 'offset'} ${S.tz.label}`;
    el.classList.add('is-on');
  }
  el.title = S.tz
    ? txt('help.dates_show_local_time_utc_click_change')
    : txt('help.dates_show_utc_click_apply_local_offset');
}

function tzDialog() {
  const dlg = $('#dlg-tz');
  const cands = S.tzCandidates || [];
  const opts = [];
  cands.forEach((c, i) => {
    const choices = c.resolves_transitions
      ? [{ m: c.offset_minutes,
           why: c.observes_dst
             ? txt('ui.daylight_saving_resolved_per_timestamp')
             : txt('ui.zone_observe_daylight_saving') }]
      : [
        c.standard_offset_minutes != null
          ? { m: c.standard_offset_minutes, why: txt('ui.standard_time') } : null,
        c.daylight_offset_minutes != null
         && c.daylight_offset_minutes !== c.standard_offset_minutes
          ? { m: c.daylight_offset_minutes, why: txt('ui.daylight_saving') } : null,
        c.active_offset_minutes != null
          ? { m: c.active_offset_minutes, why: txt('ui.force_machine_last_wrote') }
          : null,
      ].filter(Boolean);
    const seen = new Set();
    opts.push(`<div class="tzc">
      <div class="tzc-head">${esc(c.name || 'Unnamed zone')}
        <span class="tzc-src">${esc(c.partition || '')} · ${esc(c.filesystem || '')}</span></div>
      <div class="tzc-from">${esc(c.source || '')}</div>
      ${c.transition_note ? `<div class="tzc-note">${esc(c.transition_note)}</div>` : ''}
      <div class="tzc-opts">${choices.filter(x => {
        if (seen.has(x.m)) return false; seen.add(x.m); return true;
      }).map(x => `<label class="tzc-opt">
        <input type="radio" name="tzpick" value="${x.m}"
          data-name="${esc(c.name || '')}" data-source="${esc(c.source || '')}"
          data-confidence="${esc(c.confidence || '')}"
          data-transitions="${c.dst_transitions
            ? esc(JSON.stringify(c.dst_transitions)) : ''}">
        <b>${tzLabel(x.m)}</b> <span>${esc(x.why)}</span></label>`).join('')}</div>
    </div>`);
  });

  $('#tz-list').innerHTML = opts.join('') ||
    `<p class="empty">${txt('help.nothing_image_states_time_zone_set_hand')}</p>`;
  $('#tz-manual').value = '';
  $('#tz-note').textContent =
    txt('help.fat_exfat_volumes_record_local_time_already');
  dlg.returnValue = '';
  dlg.showModal();

  dlg.addEventListener('close', async function done() {
    dlg.removeEventListener('close', done);
    if (dlg.returnValue !== 'ok') return;
    const picked = $('#tz-list input[name="tzpick"]:checked');
    const manual = $('#tz-manual').value.trim();
    let tz = null;
    if (manual !== '' && !isNaN(+manual)) {
      tz = { offset_minutes: +manual, name: `manual ${tzLabel(+manual)}`,
             source: txt('ui.set_examiner'), confidence: 'manual' };
    } else if (picked) {
      tz = { offset_minutes: +picked.value, name: picked.dataset.name,
             source: picked.dataset.source,
             confidence: picked.dataset.confidence };
      if (picked.dataset.transitions) {
        try { tz.dst_transitions = JSON.parse(picked.dataset.transitions); }
        catch {                                                          }
      }
    }
    if (!tz) return;
    const r = await api.post('timezone/apply', { timezone: tz });
    if (r.error) return toast(r.error);
    S.tz = { ...tz, label: tzLabel(tz.offset_minutes) };
    renderTzStat();
    redrawDates();
    toast(tz.dst_transitions
      ? txt('messages.dates_now_show_name_alongside_utc_daylight', { name: tz.name })
      : txt('messages.dates_now_show_name_label_alongside_utc', { name: tz.name, label: S.tz.label }));
  }, { once: false });
}

function redrawDates() {
  if (inspecting.entry) {
    showEntry(inspecting.entry, inspecting.part, inspecting.from,
              inspecting.stream);
  }
  if (dirView.entries.length) renderDirView();
  if (S.timeline) redrawTimelineRows();
  if (S.fileHits?.length && fileHitsShown) {
    renderFileHits(S.fileHits, fileHitsShown.part, fileHitsShown.headline,
                   fileHitsShown.prefix);
  }
  if (S.marks.length) renderMarks();
  renderTags?.();
  if (!$('#art-results').hidden) artRedraw();
}

// The start of a long text, and that it is only that.
const TEXT_SHOWN = 20000;
function textHTML(text, cls = 'pv-text', more = false) {
  const cut = text.length > TEXT_SHOWN;
  return (cut || more ? `<p class="hint">${esc(cut
    ? txt(more ? 'ui.cut.text_of_more' : 'ui.cut.text',
          { shown: fmt.count(TEXT_SHOWN), total: fmt.count(text.length) })
    : txt('ui.cut.part_read'))}</p>` : '')
    + `<pre class="${cls}">${escText(cut ? text.slice(0, TEXT_SHOWN) : text)}</pre>`;
}

// Said above a list that has more than it shows.
// Rows with the deleted and recovered ones after the others, each part under
// how many there are. `row(x, i)` gets the place of x in `items`, so that a
// row still leads to its own item. At most `most` rows are drawn.
function rowsApart(items, gone, row, { most = Infinity, words = 'ui.apart',
                                       wrap = x => x } = {}) {
  const live = [], was = [];
  items.forEach((x, i) => (gone(x) ? was : live).push(i));
  const draw = list => list.map(i => row(items[i], i)).join('');
  if (!was.length) return draw(live.slice(0, most));
  const n = { live: fmt.count(live.length), gone: fmt.count(was.length) };
  const left = Math.max(0, most - live.length);
  return wrap(`<div class="results-head is-live">${esc(txt(`${words}.live`, n))}</div>`)
    + draw(live.slice(0, most))
    + wrap(`<div class="results-head is-gone">${esc(txt(`${words}.gone`, n))}${
      left ? '' : ` · ${esc(txt('ui.apart.not_drawn'))}`}</div>`)
    + draw(was.slice(0, left));
}

// Whether the file that a row was read from is a deleted one.
const fromGone = r => !!(r.deleted_entry || r.entry?.deleted || r.store_entry?.deleted);

const goneMark = gone => (gone ? ` · ${esc(txt('ui.apart.source'))}` : '');

const listCut = (shown, total) => (total > shown
  ? `<p class="hint">${esc(txt('ui.cut.list',
      { shown: fmt.count(shown), total: fmt.count(total) }))}</p>` : '');

async function openArchive(e, part) {
  const r = await api.get('archive', { part: partOffset(part),
                                       entry: JSON.stringify(e),
                                       snap: snapParam(part) });
  if (r.error) {
    return pvSet(e.name, 'archive',
      `<p class="empty">${esc(r.error)}</p>` +
      (r.findings || []).map(f => `<p class="hint">${esc(f)}</p>`).join(''));
  }
  S.archive = { part, entry: e, info: r };

  const head = [
    r.container || 'ZIP archive',
    txt('ui.count.files', { count: r.files }),
    fmt.bytes(r.total_size),
    r.encrypted_entries ? `${r.encrypted_entries} encrypted` : null,
    r.read_by === txt('ui.local_header_scan') ? txt('ui.recovered_scan') : null,
  ].filter(Boolean).join(' · ');

  const notes = (r.findings || []).map(f =>
    `<p class="hint${/discrepanc|truncated|overwritten/.test(f) ? ' warn' : ''}">
       ${esc(f)}</p>`).join('');

  const rows = r.items.filter(x => !x.is_dir).map((x, i) => `
    <div class="zrow" data-i="${i}">
      <span class="zname">${esc(x.name)}</span>
      <span class="zsize">${fmt.bytes(x.size)}</span>
      <span class="zmeta">${esc(x.method)}${x.encrypted ? ' · locked' : ''}${
        x.modified ? ' · ' + esc(x.modified.replace('T', ' ')) : ''}</span>
      ${x.findings.length ? `<span class="zwarn">${x.findings.map(esc).join('<br>')}</span>` : ''}
    </div>`).join('');

  pvSet(e.name, head, `
    ${notes}
    <p class="hint">${txt('ui.entry_times_archive_s_own')} <b>${txt('ui.local_time_zone_recorded')}</b> ${txt('help.utc_cannot_converted_without_knowing_where_archive')}</p>
    <div class="ziplist">${rows || '<p class="empty">No files inside.</p>'}</div>`);

  $$('#preview .zrow').forEach(el => el.addEventListener('click', () =>
    openArchiveEntry(+el.dataset.i)));
}

async function openArchiveEntry(i) {
  const a = S.archive;
  if (!a) return;
  const item = a.info.items.filter(x => !x.is_dir)[i];
  if (!item) return;
  const r = await api.get('archive', {
    part: partOffset(a.part), entry: JSON.stringify(a.entry),
    inner: item.name, at: item.offset ?? undefined,
    snap: snapParam(a.part) });
  if (r.error) return toast(r.error);
  const bytes = Uint8Array.from(atob(r.preview || ''), c => c.charCodeAt(0));
  const notes = (r.notes || []).map(n =>
    `<p class="hint warn">${esc(n)}</p>`).join('');
  const back = `<p class="hint"><button class="linkish" id="zip-back">${txt('ui.back_name', { name: esc(a.entry.name) })}</button></p>`;

  const show = (body) => {
    pvSet(`${a.entry.name} › ${item.name}`, `${item.method} · ${fmt.bytes(item.size)}`,
          back + notes + body);
    $('#zip-back')?.addEventListener('click', () => openArchive(a.entry, a.part));
  };

  if (!bytes.length) return show(`<p class="empty">${txt('ui.content_show')}</p>`);
  const kind = sniff(bytes);
  if (kind?.raster || (kind?.kind === 'image' && kind.mime)) {
    const b64 = r.preview;
    return show(`<div class="pv-image"><img alt="" src="data:${
      kind.mime};base64,${b64}"></div>`);
  }
  if (looksTextual(bytes)) {
    return show(textHTML(decodeText(bytes), 'pv-text', !!r.truncated));
  }
  show(`<p class="pv-note">${txt('help.binary_size_inline_viewer_type_inside_archive', { Binary: esc(kind?.label || kind?.ext || 'Binary'), size: fmt.bytes(item.size) })}</p>`);
}

function markupKind(bytes, name = '') {
  const head = new TextDecoder('latin1')
    .decode(bytes.slice(0, 1024)).trim().toLowerCase();
  if (head.includes('<svg')) return 'svg';
  if (/\.svg$/i.test(name) && head.includes('<')) return 'svg';
  if (head.startsWith(txt('ui.doctype_html')) || head.startsWith('<html')
      || head.includes('<html') || head.includes('<body')) return 'html';
  if (/\.x?html?$/i.test(name) && head.includes('<')) return 'html';
  return null;
}

const partOffset = p => ((p && typeof p === "object" ? p.offset : p) ?? 0);

const partObj = p => (p && typeof p === "object") ? p
  : (S.volumes?.partitions || []).find(x => x.offset === (p ?? 0)) || null;

const stampExhibit = h =>
  (h && h.evidence == null ? { ...h, evidence: S.activeId } : h);

const sameVolume = (a, b) =>
  partOffset(a) === partOffset(b) && snapParam(a) === snapParam(b) &&
  (a && a.ev_id) === (b && b.ev_id);

function partIn(evId, offset) {
  const id = evId == null || evId === '' ? null : Number(evId);
  const ev = Number.isFinite(id)
    ? S.exhibits.find(x => x.evidence_id === id) : null;
  const parts = ev ? partsOf(ev) : (S.volumes?.partitions || []);
  return parts.find(x => x.offset === offset) || null;
}

function renderURL(e, part, as) {
  const q = new URLSearchParams({ part: String(partOffset(part)),
                                  entry: JSON.stringify(e) });
  nameExhibit(q, part);
  if (as) q.set('as', as);
  const snap = snapParam(part);
  if (snap != null) q.set('snap', String(snap));
  return `/api/render?${q}`;
}

function sanitisedNote(findings, what) {
  if (!findings || !findings.length) {
    return `<p class="hint">${txt('help.nothing_active_found_still_rendered_sanitised_copy', { what: what })}</p>`;
  }
  return `<details class="stripped" open>
      <summary>${txt('ui.things_removed_before_rendering',
                     { count: findings.length })}</summary>
      <ul>${findings.map(f => `<li>${esc(f)}</li>`).join('')}</ul>
      <p class="hint">${txt('help.these_reported_because_evidence_about_file_rendering')}</p>
    </details>`;
}

async function openPdf(e, part) {
  const info = await api.get('render', { part: partOffset(part),
                                         entry: JSON.stringify(e),
                                         snap: snapParam(part) });
  if (info.error) return pvSet(e.name, 'pdf', `<p class="empty">${esc(info.error)}</p>`);

  const meta = [
    info.pages ? txt('ui.count.pages', { count: info.pages }) : null,
    info.version ? `PDF ${info.version}` : null,
    info.title, info.author, info.producer,
  ].filter(Boolean).map(esc).join(' · ');

  const active = (info.active_content || []).map(a =>
    `<li><code>${esc(a.key)}</code> — ${esc(a.what)}${a.count > 1
      ? ` (x${a.count})` : ''}
      <span class="${a.neutralised ? 'ok' : 'warn'}">${a.neutralised
        ? 'removed' : (a.location === 'object stream'
          ? 'could not be removed' : 'left in place, inert')}</span></li>`).join('');

  const findings = (info.findings || []).map(f =>
    `<p class="hint warn">${esc(f)}</p>`).join('');

  const body = info.renderable
    ? `<iframe class="pv-frame" referrerpolicy="no-referrer"
         src="${renderURL(e, part, 'bytes')}"></iframe>`
    : `<p class="pv-note">${info.encrypted
        ? txt('ui.pdf.not_rendered_encrypted')
        : txt('ui.pdf.not_rendered_active')}</p>
       ${info.text ? textHTML(info.text)
         : '<p class="hint">No extractable text either.</p>'}`;

  pvSet(e.name, `pdf · ${meta}`, `
    ${findings}
    ${active ? `<details class="stripped"><summary>Active content
      (${info.active_content.length})</summary><ul>${active}</ul></details>` : ''}
    ${body}`);
}
async function openMarkup(e, part, kind) {
  const info = await api.get('render', { part: partOffset(part),
                                         entry: JSON.stringify(e),
                                         snap: snapParam(part) });
  if (info.error) return pvSet(e.name, kind, `<p class="empty">${esc(info.error)}</p>`);
  if (!info.renderable) {
    return pvSet(e.name, kind,
      `<p class="pv-note">${txt('ui.could_parsed_safely')}</p>
       ${(info.findings || []).map(f => `<p class="hint">${esc(f)}</p>`).join('')}`);
  }
  pvSet(e.name, `${kind} · sanitised`, `
    ${sanitisedNote(info.findings, kind === 'svg' ? 'graphic' : 'page')}
    <iframe class="pv-frame" sandbox referrerpolicy="no-referrer"
      src="${renderURL(e, part, 'bytes')}"></iframe>`);
}

const reg = { part: null, entry: null, path: '', deleted: false };

function regValueText(v) {
  if (v.reused) return txt('ui.render_registry.reused');
  if (v.unread) return txt('ui.render_registry.unread');
  if (v.truncated) return `<${fmt.bytes(v.size)} — too large to inline>`;
  const d = v.value;
  if (d === null || d === undefined) return '';
  if (Array.isArray(d)) return d.join(' · ');
  return String(d);
}

async function openRegistry(entry, part, path = '') {
  const token = Symbol();
  pvToken = token;
  reg.part = part; reg.entry = entry; reg.path = path;
  pvSet(entry.name, txt('ui.registry_hive'), `<p class="empty">${txt('ui.reading_hive')}</p>`);
  const r = await api.get('registry', {
    part: part.offset, entry: JSON.stringify(entry), key: path,
    snap: snapParam(part) });
  if (pvToken !== token) return;
  if (r.error) return pvSet(entry.name, 'registry', `<p class="empty">${esc(r.error)}</p>`);
  renderRegistry(r);
}

function renderRegistry(r) {
  const crumbs = reg.path ? reg.path.split('\\').filter(Boolean) : [];
  const trail = crumbs.map((c, i) =>
    `<button class="crumb" data-p="${esc(crumbs.slice(0, i + 1).join('\\'))}">${
      esc(c)}</button>`).join('<span class="sep">\\</span>');

  const keys = r.subkeys.map(k => `
    <div class="reg-key ${k.deleted ? 'is-del' : ''}" data-k="${esc(k.name)}">
      <span class="nm">${esc(k.name)}</span>
      <span class="cnt">${k.subkey_count || ''}</span>
      <span class="ts">${k.modified ? fmt.time(k.modified) : ''}</span>
    </div>`).join('') || `<p class="empty">${txt('ui.render_registry.no_subkeys')}</p>`;

  const vals = r.values.length ? `
    <table class="reg-vals">
      <thead><tr><th>${txt('ui.render_registry.name')}</th><th>${txt('ui.render_registry.type')}</th><th>${txt('ui.render_registry.data')}</th></tr></thead>
      <tbody>${r.values.map(v => `<tr class="${v.deleted ? 'is-del' : ''}">
        <td class="nm">${esc(v.name)}</td>
        <td class="ty">${esc(v.type)}</td>
        <td class="dv"${v.truncated ? '' : ` title="${esc(regValueText(v))}"`}>${
          v.truncated
            ? `<button class="linkish reg-load-value" data-offset="${v.offset}">${
                esc(regValueText(v))} — load</button>`
            : esc(regValueText(v))}</td>
      </tr>`).join('')}</tbody>
    </table>` : `<p class="empty">${txt('ui.values_key')}</p>`;

  const info = r.info;
  const rp = info.replay;
  const state = !rp ? (info.dirty ? ' · dirty' : '')
    : rp.recovered ? txt('ui.recovered_log')
    : txt('ui.dirty_recoverable');
  pvSet(reg.entry.name,
    `${info.version}${state} · ${r.subkeys.length} keys · ${
      r.values.length} values`, `
    <div class="pv-reg">
      <div class="reg-bar">
        <button class="crumb root" data-p="">${esc(info.embedded_name
          || 'ROOT')}</button>
        ${trail ? '<span class="sep">\\</span>' + trail : ''}
        <button class="ghost reg-del" id="reg-del">${txt('ui.render_registry.deleted')}</button>
      </div>
      ${rp ? `<div class="notice${rp.recovered ? ' ok' : ''}">${
        esc(rp.summary || '')}${(rp.findings || [])
          .map(f => '<br>' + esc(f)).join('')}</div>`
        : info.dirty ? `<div class="notice">${(info.findings || []).map(esc).join('<br>')}</div>`
        : reg.entry.memory_hive && (info.findings || []).length
          ? `<div class="notice">${info.findings.map(esc).join('<br>')}</div>` : ''}
      ${info.lost ? `<div class="notice bad">${esc(info.lost)}</div>` : ''}
      ${r.key?.modified ? `<div class="reg-meta">Key last written
        <strong>${fmt.time(r.key.modified)}</strong> — the registry's only
        timestamp, and it belongs to the key, not to any single value.</div>` : ''}
      <div class="reg-split">
        <div class="reg-keys">${keys}</div>
        <div class="reg-body">${vals}</div>
      </div>
    </div>`);

  $$('#preview-body .reg-key').forEach(el => el.addEventListener('click', () => {
    const next = (reg.path ? reg.path + '\\' : '') + el.dataset.k;
    openRegistry(reg.entry, reg.part, next);
  }));
  $$('#preview-body .crumb').forEach(el => el.addEventListener('click', () =>
    openRegistry(reg.entry, reg.part, el.dataset.p)));
  $('#reg-del')?.addEventListener('click', showRegistryDeleted);
  $$('#preview-body .reg-load-value').forEach(el =>
    el.addEventListener('click', () => loadRegistryValue(el)));
}

async function loadRegistryValue(el) {
  const td = el.closest('td');
  const offset = +el.dataset.offset;
  td.textContent = txt('ui.render_registry.loading_value');
  const v = await api.get('registry/value', {
    part: reg.part.offset, entry: JSON.stringify(reg.entry), offset,
    snap: snapParam(reg.part) });
  if (v.error) { td.textContent = v.error; return; }
  const text = regValueText(v);
  td.textContent = text;
  td.title = text;
}

async function showRegistryDeleted() {
  const token = Symbol();
  pvToken = token;
  pvSet(reg.entry.name, 'registry · deleted',
        `<p class="empty">${txt('ui.sweeping_free_cells')}</p>`);
  const r = await api.get('registry/deleted', {
    part: reg.part.offset, entry: JSON.stringify(reg.entry),
    snap: snapParam(reg.part) });
  if (pvToken !== token) return;
  if (r.error) return pvSet(reg.entry.name, 'registry',
                            `<p class="empty">${esc(r.error)}</p>`);
  const keys = r.keys.map(k => `<tr><td class="nm">${esc(k.name)}</td>
    <td class="ty">${txt('ui.show_registry_deleted.key')}</td><td class="dv">${k.modified ? fmt.time(k.modified) : ''}</td></tr>`);
  const vals = r.values.map(v => `<tr><td class="nm">${esc(v.name)}</td>
    <td class="ty">${esc(v.type)}</td><td class="dv">${esc(regValueText(v))}</td></tr>`);
  pvSet(reg.entry.name, `deleted · ${r.keys.length} keys · ${r.values.length} values`, `
    <div class="pv-reg">
      <div class="reg-bar">
        <button class="crumb root" id="reg-back">${txt('ui.back_tree')}</button>
      </div>
      <div class="reg-meta">${txt('help.recovered_free_cells_windows_marks_deleted_key')}</div>
      ${r.more ? `<div class="notice">${txt('ui.show_registry_deleted.more',
        { n: (keys.length + vals.length).toLocaleString() })}</div>` : ''}
      <div class="reg-body">
        ${keys.length + vals.length ? `<table class="reg-vals is-del">
          <thead><tr><th>Name</th><th>Type</th><th>Data / last written</th></tr></thead>
          <tbody>${keys.join('')}${vals.join('')}</tbody></table>`
          : '<p class="empty">No recoverable deleted records in this hive.</p>'}
      </div>
    </div>`);
  $('#reg-back')?.addEventListener('click', () =>
    openRegistry(reg.entry, reg.part, reg.path));
}

const EVTX_PAGE = 2000;

async function openEventLog(entry, part, offset = 0) {
  const token = Symbol();
  pvToken = token;
  const t = await api.post('evtx', {
    part: part.offset, entry, limit: EVTX_PAGE, offset,
    snap: snapParam(part) });
  pvSet(entry.name, txt('ui.event_log'),
        `<p class="empty">${txt('ui.decoding_records_progress_task_tray')}</p>`);
  const r = await awaitTask(t, txt('ui.decoding_events'));
  if (pvToken !== token) return;
  if (!r) return pvSet(entry.name, txt('ui.event_log'),
                       `<p class="empty">${txt('ui.decoding_cancelled')}</p>`);
  r._entry = entry;
  r._part = part;
  r._offset = offset;
  if (r.error) return pvSet(entry.name, txt('ui.event_log'),
                            `<p class="empty">${esc(r.error)}</p>`);

  const recs = r.records || [];
  const undecoded = recs.filter(x => x.unsupported).length;
  const damaged = recs.filter(x => x.damaged).length;
  const head = r.header || {};
  const notes = [
    head.dirty ? txt('messages.log_closed_cleanly_dirty_flag_set') : null,
    ...(r.findings || []),
  ].filter(Boolean).map(f => `<div class="notice">${esc(f)}</div>`).join('');

  const rows = recs.map((x, i) => `
    <tr data-i="${i}" class="${x.unsupported ? 'is-del' : ''}">
      <td class="dt">${esc(fmt.time(x.written_at))}</td>
      <td class="sz">${esc(x.event_id ?? '—')}</td>
      <td class="nm">${esc(x.level || '')}</td>
      <td class="nm">${esc(x.provider || '')}</td>
      <td class="nm">${x.damaged ? `<span class="flag warn" title="${esc(
        txt('ui.events.damaged_title'))}">${txt('ui.events.damaged_flag')}</span> `
        : ''}${x.leftover ? `<span class="flag warn" title="${esc(
        x.leftover)}">${txt('ui.events.leftover_flag')}</span> `
        : ''}${esc(x.description || '')}</td>
    </tr>`).join('');

  const total = r.total ?? recs.length;
  const from = offset + 1;
  const to = offset + recs.length;
  const pager = total > recs.length || offset > 0 ? `
    <div class="evtx-pager">
      <button class="ghost" id="evtx-prev" ${offset ? '' : 'disabled'}>${txt('ui.open_event_log.newer')}</button>
      <span>${from.toLocaleString()}–${to.toLocaleString()} of
        ${total.toLocaleString()}</span>
      <button class="ghost" id="evtx-next" ${r.more ? '' : 'disabled'}>${txt('ui.open_event_log.older')}</button>
    </div>` : '';

  pvSet(entry.name,
    `${total.toLocaleString()} records · ${r.chunks} chunks · v${
      head.version || '?'}${undecoded ? ` · ${undecoded} undecoded` : ''}${damaged
        ? ' · ' + esc(txt('ui.open_event_log.damaged', { n: damaged })) : ''}`, `
    <div class="pv-dir">
      ${notes}
      ${pager}
      <div class="dv-body">
        <table class="dv-list evtx">
          <thead><tr><th>${txt('ui.open_event_log.written')}</th><th>${txt('ui.open_event_log.event')}</th><th>${txt('ui.open_event_log.level')}</th>
            <th>${txt('ui.open_event_log.provider')}</th>
            <th title="${esc(txt('help.events.descriptions'))}">${txt('ui.open_event_log.description')}</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <div class="evtx-detail" id="evtx-detail">
        <p class="empty">${txt('ui.open_event_log.select_record')}</p>
      </div>
    </div>`);

  $('#evtx-prev')?.addEventListener('click', () =>
    openEventLog(entry, part, Math.max(0, offset - EVTX_PAGE)));
  $('#evtx-next')?.addEventListener('click', () =>
    openEventLog(entry, part, offset + recs.length));

  $$('#preview-body .dv-list.evtx tbody tr').forEach(el =>
    el.addEventListener('click', () => {
      $$('#preview-body .dv-list.evtx tbody tr').forEach(t =>
        t.classList.remove('is-on'));
      el.classList.add('is-on');
      const x = recs[+el.dataset.i];
      const f = x.fields || {};
      $('#evtx-detail').innerHTML = `
        <div class="reg-meta">Record ${esc(x.record_id)} · ${
          esc(fmt.time(x.written_at))}${x.computer
            ? ' · ' + esc(x.computer) : ''}</div>
        ${x.description ? `<div class="reg-meta">${esc(x.description)}</div>` : ''}
        ${x.damaged ? `<div class="notice">${esc(x.damaged)}</div>` : ''}
        ${x.leftover ? `<div class="notice">${esc(x.leftover)}</div>` : ''}
        ${x.unsupported ? `<div class="notice">${esc(x.unsupported)}</div>` : ''}
        <table class="reg-vals"><tbody>${Object.entries(f).map(([k, v]) => `
          <tr><td class="nm">${esc(k.replace(/^Event\//, ''))}</td>
              <td class="dv">${esc(String(v ?? ''))}</td></tr>`).join('')}
        </tbody></table>`;
    }));
}

const SQLITE_ROWS = 5000;
// No value at all, which an empty text is not.
const NULL_CELL = '<td class="dv"><span class="dim">NULL</span></td>';

const sq = { entry: null, part: null, table: null, info: null, tables: [],
             raw: false, last: null };

async function openSqlite(entry, part, table = null, recover = false) {
  const token = Symbol();
  pvToken = token;
  const t = await api.post('sqlite', {
    part: part.offset, entry, table, recover, limit: SQLITE_ROWS, recover_limit: SQLITE_ROWS,
    snap: snapParam(part) });
  const r = await awaitTask(t, txt('ui.reading_database'));
  if (pvToken !== token) return;
  if (!r) return pvSet(entry.name, 'database',
                       `<p class="empty">${txt('ui.open_sqlite.cancelled')}</p>`);
  if (r.error) return pvSet(entry.name, 'database',
                            `<p class="empty">${esc(r.error)}</p>`);
  sq.entry = entry; sq.part = part; sq.table = table;
  sq.info = r.info; sq.tables = r.tables;
  renderSqlite(r);
}

function renderSqlite(r) {
  sq.last = r;
  const info = r.info || {};
  const notes = (info.findings || []).map(f =>
    `<div class="notice">${esc(f)}</div>`).join('');

  const tabs = (r.tables || []).map(t =>
    `<div class="reg-key ${t.name === sq.table ? 'is-on' : ''}"
       data-t="${esc(t.name)}">
       <span class="nm">${esc(t.name)}</span>
       <span class="cnt">${(t.columns || []).length}</span>
     </div>`).join('') || `<p class="empty">${txt('ui.render_sqlite.no_tables')}</p>`;

  let body;
  if (r.recovered) {
    const recs = r.recovered.records || [];
    const c = r.recovered.counts || {};
    body = `<div class="reg-meta">${txt('help.recovered_free_space_freeblock_deleted_cells_unallocated', { freeblock: c.freeblock || 0, unallocated: c.unallocated || 0, freelist: c.freelist || 0 })}</div>
      ${recs.length >= SQLITE_ROWS ? `<p class="hint">${esc(txt('ui.cut.first',
        { shown: fmt.count(recs.length) }))}</p>` : ''}
      ${recs.length ? `<table class="reg-vals"><thead><tr><th>Page</th>
        <th>Recovered from</th><th>Values</th></tr></thead><tbody>
        ${recs.map(x => `<tr class="is-del">
          <td class="ty">${x.page}</td><td class="ty">${esc(x.source)}${
            x.note ? '; ' + esc(x.note) : ''}</td>
          <td class="dv">${esc(x.values.map(v => v === null ? '∅'
            : String(v)).join(' | '))}</td></tr>`).join('')}
      </tbody></table>` : '<p class="empty">Nothing recoverable.</p>'}`;
  } else if (r.table) {
    const cols = r.table.columns?.length ? r.table.columns
      : Object.keys(r.table.rows[0] || {}).filter(k => k !== '_rowid');
    const dcol = r.table.decoded_columns || {};
    const dec = r.table.decoded || {};
    const anyDecoded = Object.keys(dcol).length > 0;
    const legend = anyDecoded ? `<p class="hint">${
      txt('ui.sqlite.interpreted', { columns: Object.entries(dcol).map(
        ([c, m]) => `<b>${esc(c)}</b> <span class="dq">${
          esc(m.kind || '')}</span>`).join(', ') })}
      <button class="linkish" id="sq-raw">${sq.raw ? 'show decoded'
        : 'show stored values'}</button>.</p>` : '';

    const cut = r.table.truncated ? `<p class="hint">${esc(txt('ui.cut.first',
      { shown: fmt.count(r.table.rows.length) }))}</p>` : '';
    const lost = r.table.note
      ? `<div class="notice bad">${esc(r.table.note)}</div>` : '';

    body = r.table.rows.length ? lost + cut + legend + `<table class="reg-vals">
      <thead><tr>${cols.map(c => `<th>${esc(c)}${
        dcol[c] ? '<span class="dq" title="interpreted for display">*</span>' : ''
        }</th>`).join('')}</tr></thead>
      <tbody>${r.table.rows.map((row, i) => `<tr>${cols.map(c => {
        if (row[c] == null) return NULL_CELL;
        const stored = String(row[c]);
        const d = dec[i] && dec[i][c];
        if (d == null || sq.raw) return `<td class="dv">${esc(stored)}</td>`;
        return `<td class="dv is-dec" title="stored: ${esc(stored)}">${
          esc(String(d))}</td>`;
      }).join('')}</tr>`).join('')}</tbody></table>`
      : lost + `<p class="empty">${txt('ui.table_empty')}</p>`;
  } else {
    body = `<p class="empty">${txt('ui.render_sqlite.pick_table')}</p>`;
  }

  pvSet(sq.entry.name,
    `${(r.tables || []).length} tables · ${info.pages} pages · ${
      info.page_size}B${info.wal_mode ? ' · WAL' : ''}${
      r.kind ? ' · ' + r.kind.replace(/_/g, ' ') : ''}`, `
    <div class="pv-dir">
      ${notes}
      <div class="reg-bar">
        <button class="crumb root" id="sq-tables">${txt('ui.render_sqlite.tables_2')}</button>
        <button class="ghost reg-del" id="sq-recover">${txt('ui.deleted_rows')}</button>
      </div>
      <div class="reg-split">
        <div class="reg-keys">${tabs}</div>
        <div class="reg-body">${body}</div>
      </div>
    </div>`);

  $$('#preview-body .reg-key[data-t]').forEach(el =>
    el.addEventListener('click', () =>
      openSqlite(sq.entry, sq.part, el.dataset.t)));
  $('#sq-tables')?.addEventListener('click', () =>
    openSqlite(sq.entry, sq.part, null));
  $('#sq-raw')?.addEventListener('click', () => {
    sq.raw = !sq.raw;
    if (sq.last) renderSqlite(sq.last);
  });
  $('#sq-recover')?.addEventListener('click', () =>
    openSqlite(sq.entry, sq.part, null, true));
}

const eseView = { entry: null, part: null, table: null };

async function openEse(entry, part, table = null) {
  const token = Symbol();
  pvToken = token;
  const t = await api.post('ese', {
    part: part.offset, entry, table, limit: 2000,
    snap: snapParam(part) });
  const r = await awaitTask(t, txt('ui.reading_database'));
  if (pvToken !== token) return;
  if (!r) return pvSet(entry.name, 'database',
                       `<p class="empty">${txt('ui.open_sqlite.cancelled')}</p>`);
  if (r.error) return pvSet(entry.name, 'database',
                            `<p class="empty">${esc(r.error)}</p>`);
  eseView.entry = entry; eseView.part = part; eseView.table = table;
  renderEse(r);
}

function eseCell(v) {
  if (v === null || v === undefined) return '';
  return typeof v === 'object' ? JSON.stringify(v) : String(v);
}

function renderEse(r) {
  const info = r.info || {};
  const notes = [...(info.findings || []), ...(r.error_table ? [r.error_table] : [])]
    .map(f => `<div class="notice">${esc(f)}</div>`).join('');

  const tabs = (r.tables || []).map(t =>
    `<div class="reg-key ${t.name === eseView.table ? 'is-on' : ''}"
       data-t="${esc(t.name)}">
       <span class="nm">${esc(t.name)}</span>
       <span class="cnt">${t.columns}</span>
     </div>`).join('') || `<p class="empty">${txt('ui.render_sqlite.no_tables')}</p>`;

  const tb = r.table;
  let body;
  if (tb) {
    const counts = [
      txt('ui.ese.rows_read', { read: tb.read }),
      tb.skipped ? txt('ui.ese.rows_skipped', { skipped: tb.skipped }) : null,
      tb.truncated ? txt('ui.ese.rows_truncated', { limit: tb.limit }) : null,
    ].filter(Boolean).join(' · ');
    body = `<div class="reg-meta">${esc(counts)}</div>`
      + (tb.note ? `<p class="hint">${esc(tb.note)}</p>` : '')
      + (tb.rows.length ? `<table class="reg-vals">
        <thead><tr>${tb.columns.map(c =>
          `<th title="${esc(tb.types?.[c] || '')}">${esc(c)}</th>`).join('')}</tr></thead>
        <tbody>${tb.rows.map(row => `<tr>${tb.columns.map(c =>
          (row[c] === null ? NULL_CELL
            : `<td class="dv">${esc(eseCell(row[c]))}</td>`)).join('')}</tr>`).join('')}</tbody>
      </table>` : `<p class="empty">${txt('ui.table_empty')}</p>`);
  } else {
    body = `<p class="empty">${txt('ui.render_sqlite.pick_table')}</p>`;
  }

  pvSet(eseView.entry.name, txt('ui.ese.summary', {
    tables: (r.tables || []).length, pages: info.pages,
    page_size: info.page_size, state: info.state || '' }), `
    <div class="pv-dir">
      ${notes}
      <div class="reg-bar">
        <button class="crumb root" id="ese-tables">${txt('ui.render_sqlite.tables_2')}</button>
      </div>
      <div class="reg-split">
        <div class="reg-keys">${tabs}</div>
        <div class="reg-body">${body}</div>
      </div>
    </div>`);

  $$('#preview-body .reg-key[data-t]').forEach(el =>
    el.addEventListener('click', () =>
      openEse(eseView.entry, eseView.part, el.dataset.t)));
  $('#ese-tables')?.addEventListener('click', () =>
    openEse(eseView.entry, eseView.part, null));
}

const LEVELDB_ROWS = 3000;

function cutValue(value, most) {
  const v = String(value ?? '');
  return esc(v.slice(0, most)) + (v.length > most ? ` <span class="dim">${
    esc(txt('ui.cut.value', { more: fmt.count(v.length - most) }))}</span>` : '');
}

async function openLevelDb(entry, part) {
  const token = Symbol();
  pvToken = token;
  pvSet(entry.name, 'leveldb', `<p class="empty">${txt('ui.decompressing_blocks')}</p>`);
  const t = await api.post('leveldb', {
    part: part.offset, entry,
    snap: snapParam(part) });
  const r = await awaitTask(t, 'Reading LevelDB');
  if (pvToken !== token) return;
  if (!r) return pvSet(entry.name, 'leveldb', `<p class="empty">${txt('ui.open_sqlite.cancelled')}</p>`);
  if (r.error) return pvSet(entry.name, 'leveldb',
                            `<p class="empty">${esc(r.error)}</p>`);
  const ls = r.local_storage || [];
  const rows = ls.length ? ls : (r.rows || []);
  const isLs = ls.length > 0;
  pvSet(entry.name, `${r.count} entries${isLs ? ' · local storage' : ''}`, `
    <div class="pv-dir">
      ${(r.findings || []).map(f => `<div class="notice">${esc(f)}</div>`).join('')}
      ${listCut(LEVELDB_ROWS, rows.length)}
      <div class="dv-body">
        <table class="reg-vals">
          <thead><tr>${isLs ? '<th>Origin</th><th>Key</th>'
            : '<th>Key</th>'}<th>${txt('ui.open_level_db.value')}</th></tr></thead>
          <tbody>${rows.slice(0, LEVELDB_ROWS).map(x => `
            <tr class="${x.deleted ? 'is-del' : ''}">
              ${isLs ? `<td class="nm">${esc(x.origin || '')}</td>` : ''}
              <td class="nm">${esc(x.key || '')}</td>
              <td class="dv">${x.deleted ? '<em>deleted</em>'
                : cutValue(x.value, 2000)}</td>
            </tr>`).join('')}</tbody>
        </table>
      </div>
    </div>`);
}

function previewNone(msg) {
  pvToken = Symbol();
  dirView.entries = [];
  dirView.name = '';
  dirView.id = undefined;
  dirSet('—', '', `<p class="empty">${msg}</p>`);
  pvSet(txt('ui.preview.preview_title'), '', `<p class="empty">${msg}</p>`);
}

// Volumes whose encrypted part was left locked. Each is asked about once,
// and again when its Unlock button is used.
const leftLocked = new Set();

// Unlocking a volume can bring the logical volumes inside it into the layout.
function layoutChanged(volumes) {
  const now = v => JSON.stringify((v?.partitions || []).map(
    p => [p.offset, !!p.displaced, p.note || null]));
  if (!volumes || now(volumes) === now(S.volumes)) {
    return false;
  }
  for (const p of volumes.partitions) p.ev_id = S.activeId;
  S.volumes = volumes;
  const ev = S.exhibits.find(x => x.evidence_id === S.activeId);
  if (ev) ev.volumes = volumes;
  return true;
}

async function maybeUnlock(part, asked = true) {
  let enc;
  try {
    enc = await api.get('encryption', { part: part.offset });
  } catch { return false; }
  if (!enc || !enc.encrypted) return false;
  if (enc.unlocked) {
    if (layoutChanged(enc.volumes)) renderTree();
    return false;
  }
  const leftKey = `${S.evidenceId ?? 0}|${part.offset}`;
  if (enc.optional && !asked && leftLocked.has(leftKey)) return false;

  S.encInfo = enc;
  const dlg = $('#dlg-unlock');
  const kinds = enc.accepts || [];
  const isBde = enc.type === 'bitlocker';

  const isZfs = enc.type === 'zfs';

  $('#unlock-title').textContent = isBde ? txt('ui.bitlocker_volume')
    : isZfs ? txt('ui.unlock.zfs_title')
    : enc.type === 'apfs' ? txt('ui.unlock.apfs_title')
    : enc.type === 'filevault' ? txt('ui.unlock.filevault_title')
    : 'LUKS volume';
  $('#unlock-summary').textContent = [
    part.slot, enc.encryption,
    enc.description || enc.uuid || '', fmt.bytes(part.size),
  ].filter(Boolean).join(' · ');

  $('#unlock-protectors').innerHTML = (enc.protectors || enc.slots || [])
    .map(p => {
      const name = p.type || `Key slot ${p.slot}`;
      const ok = p.usable ?? p.active;
      return `<div class="prot ${ok ? '' : 'is-out'}">
        <span class="dot"></span>
        <span class="pname">${esc(name)}</span>
        <span class="pnote">${esc(p.note || (p.active === false
          ? 'Empty — holds no key.' : ''))}</span></div>`;
    }).join('');

  const canTry = !!enc.recoverable;
  const wantsSecret = kinds.includes('password') || kinds.includes('recovery');
  const wantsKeyfile = kinds.includes('keyfile');
  $('#unlock-field').hidden = !canTry || !wantsSecret;
  $('#unlock-keyfile-field').hidden = !canTry || !wantsKeyfile;
  $('#unlock-go').hidden = !canTry;
  // AES keys found in the case's memory images this session.
  const memKeys = enc.memory_keys || 0;
  $('#unlock-memkeys').hidden = !memKeys;
  $('#unlock-memkeys').textContent = txt('ui.unlock.memory_keys', { n: memKeys.toLocaleString() });
  // A key for this volume on a BitLocker system drive unlocked in the case.
  const autoFrom = enc.auto_unlock || [];
  $('#unlock-auto').hidden = !autoFrom.length;
  $('#unlock-label').textContent = kinds.includes('recovery')
    ? (kinds.includes('password') ? txt('ui.unlock.unlock_label') : txt('ui.recovery_key'))
    : isZfs ? txt('ui.unlock.zfs_label') : 'Password';
  $('#unlock-keyfile-label').textContent = isZfs
    ? txt('ui.unlock.zfs_key_file') : txt('ui.unlock.startup_key_path');
  $('#unlock-secret').placeholder = isZfs ? '' : txt('tooltips.who.password_48_digits_eight_groups');
  $('#unlock-keyfile').placeholder = isZfs ? '' : txt('tooltips.unlock.bek_path');
  $('#unlock-cancel').textContent = canTry ? 'Not now' : 'Close';
  // A clear-key protector's own advice (info()'s findings, via _advice())
  // already says no secret is needed whenever one is present, so there is
  // no separate client-side case to cover here.
  $('#unlock-note').textContent = [
    autoFrom.length ? txt('ui.unlock.auto_unlock_note', { from: autoFrom.join('; ') }) : '',
    ...(enc.findings || [])].filter(Boolean).join(' ')
    || (canTry ? txt('help.key_held_session_only_never_written_case') : '');
  $('#unlock-error').hidden = true;
  $('#unlock-secret').value = '';
  $('#unlock-secret').type = 'password';
  $('#unlock-show').checked = false;
  $('#unlock-keyfile').value = '';

  if (!enc.optional) previewNone(canTry
    ? txt('help.volume_encrypted_unlock_list_contents')
    : txt('messages.volume_encrypted_cannot_opened_image'));

  dlg.returnValue = '';
  dlg.showModal();
  if (canTry && wantsSecret) setTimeout(() => $('#unlock-secret').focus(), 30);

  return await new Promise(resolve => {
    const done = async () => {
      dlg.removeEventListener('close', done);
      if (!['ok', 'memkeys', 'autounlock'].includes(dlg.returnValue)) {
        // What is not encrypted can still be read.
        if (enc.optional) leftLocked.add(leftKey);
        return resolve(!enc.optional || asked);
      }
      const secret = $('#unlock-secret').value;
      const keyfile = $('#unlock-keyfile').value.trim();
      const t = await api.post('unlock', dlg.returnValue === 'memkeys'
        ? { part: part.offset, memory_keys: true }
        : dlg.returnValue === 'autounlock' ? { part: part.offset, auto_unlock: true }
        : { part: part.offset, secret, keyfile });
      const r = await awaitTask(t, 'Unlocking', { anyExhibit: true,
        modal: { title: txt('ui.unlocking_volume'),
                 detail: dlg.returnValue === 'autounlock' ? txt('ui.unlock.auto_unlock_wait') : txt('help.deriving_key_entered_format_specifies_about_million') },
      });
      if (r && r.unlocked) {
        toast(r.from_system ? txt('ui.unlock.auto_unlock_done', { from: r.from_system })
          : r.from ? txt('ui.unlock.memory_keys_done', { from: r.from })
          : `Unlocked with the ${r.protector || 'key slot ' + r.slot}`
            + `${r.verified && !isZfs ? ' — verified against the volume header' : ''}.`);
        if (r.still_locked?.length) {
          leftLocked.add(leftKey);
          toast(txt('ui.unlock.zfs_more', { names: r.still_locked.join(', ') }));
        }
        dirCache.clear();
        walkCache.clear();
        S.encInfo = null;
        if (layoutChanged(r.volumes)) {
          // What there is to say of the file system inside can be new.
          const now = S.volumes.partitions.find(
            x => x.offset === part.offset);
          if (now) showPartition(now);
        }
        renderTree();
        previewRoot(part);
        return resolve(true);
      }
      const why = (r && r.reason) || txt('messages.did_open_volume');
      dlg.addEventListener('close', done);
      $('#unlock-error').textContent = why;
      $('#unlock-error').hidden = false;
      $('#unlock-secret').value = '';
      dlg.returnValue = '';
      dlg.showModal();
      if (wantsSecret) setTimeout(() => $('#unlock-secret').focus(), 30);
    };
    dlg.addEventListener('close', done);
  });
}

$('#unlock-show')?.addEventListener('change', e => {
  $('#unlock-secret').type = e.target.checked ? 'text' : 'password';
});

async function previewRoot(part) {
  const token = Symbol();
  pvToken = token;
  const label = snapNamed(part) || partName(part);
  if (!dirCache.has(dirKey(part.offset, null, part.ev_id, part.snap))) {
    dirSet(label + ' · /', 'reading…',
           `<p class="empty">${txt('ui.reading_root_directory')}</p>`, part);
  }
  const r = await fetchDir(part.offset, null, '/', part.ev_id, part.snap);
  if (pvToken !== token) return;
  if (r.error) {
    return dirSet(label + ' · /', 'error',
                  `<p class="empty">${esc(r.error)}</p>`, part);
  }
  previewDir(r.entries, label + ' · /', part, null, null);
}

function initPreviewPane() {
  const panel = $('.panel-hex');
  const sp = $('#splitter');
  let dragging = false;

  const setH = px => {
    const box = panel.getBoundingClientRect();
    const max = box.height - 150;
    const clamp = v => Math.max(60, Math.min(v, Math.max(60, max)));
    if (panel.classList.contains('mod-mode')) {
      panel.style.setProperty('--viewer-h', clamp(box.bottom - px - 24) + 'px');
    } else {
      panel.style.setProperty('--list-h', clamp(px - box.top) + 'px');
    }
    hex.resize();
  };

  sp.addEventListener('mousedown', e => {
    dragging = true; sp.classList.add('is-dragging');
    e.preventDefault();
  });
  window.addEventListener('mousemove', e => {
    if (!dragging) return;
    setH(e.clientY);
  });
  window.addEventListener('mouseup', () => {
    dragging = false; sp.classList.remove('is-dragging');
  });
  sp.addEventListener('keydown', e => {
    const d = { ArrowUp: -20, ArrowDown: 20 }[e.key];
    if (!d) return;
    e.preventDefault();
    setH($('#splitter').getBoundingClientRect().top + d);
  });

  $$('.viewer-tabs .tab').forEach(t =>
    t.addEventListener('click', () => setViewerPane(t.dataset.pane)));

  $('#btn-maximise').addEventListener('click', () => {
    const on = panel.classList.toggle('full-preview');
    $('#btn-maximise').classList.toggle('is-on', on);
    $('#btn-maximise').setAttribute('aria-pressed', String(on));
    hex.resize();
  });

  setViewerPane('hex');
}

let menuEl = null;

function closeMenu() {
  menuEl?.remove();
  menuEl = null;
  $$('.is-ctx').forEach(el => el.classList.remove('is-ctx'));
}

function markMenuTarget(el) {
  $$('.is-ctx').forEach(n => n.classList.remove('is-ctx'));
  el?.classList.add('is-ctx');
}

function openMenu(x, y, items, anchor = null) {
  closeMenu();
  const live = items.filter(Boolean);
  if (!live.length) return;
  markMenuTarget(anchor);

  const el = document.createElement('div');
  el.className = 'ctx';
  el.setAttribute('role', 'menu');
  for (const it of live) {
    if (it.sep) {
      const hr = document.createElement('div');
      hr.className = 'ctx-sep';
      el.append(hr);
      continue;
    }
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ctx-item' + (it.danger ? ' is-danger' : '');
    b.setAttribute('role', 'menuitem');
    b.textContent = it.label;
    if (it.hint) {
      const k = document.createElement('span');
      k.className = 'ctx-hint';
      k.textContent = it.hint;
      b.append(k);
    }
    if (it.disabled) {
      b.disabled = true;
      if (it.why) b.title = it.why;
    } else {
      b.addEventListener('click', () => { closeMenu(); it.action(); });
    }
    el.append(b);
  }

  el.style.left = '-9999px';
  el.style.top = '0';
  document.body.append(el);
  const r = el.getBoundingClientRect();
  el.style.left = Math.max(4, Math.min(x, innerWidth - r.width - 4)) + 'px';
  el.style.top = Math.max(4, Math.min(y, innerHeight - r.height - 4)) + 'px';
  menuEl = el;
  el.querySelector('.ctx-item:not([disabled])')?.focus();
}

document.addEventListener('mousedown', e => {
  if (menuEl && !menuEl.contains(e.target)) closeMenu();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && menuEl) { e.stopPropagation(); closeMenu(); }
});
window.addEventListener('blur', closeMenu);
window.addEventListener('resize', closeMenu);
document.addEventListener('scroll', closeMenu, true);

function entryMenu(e, part) {
  const dir = !!e.is_dir;
  const items = [
    { label: dir ? 'Open' : txt('ui.show_bytes'), action: () => showEntry(e, part) },
    dir ? null
        : { label: 'Preview',
            action: () => { showEntry(e, part); setViewerPane('preview'); } },
    dir ? (on => ({
            label: on ? txt('ui.list_only_this') : txt('ui.list_all_below'),
            action: () => toggleListAll(!on, part, e),
          }))(isListScope(part, nodeOf(e))) : null,
    { sep: true },
    { label: 'Tag…', action: () => tagDialog(e, part) },
    { label: dir ? txt('ui.hash_everything_here') : 'Hash',
      action: () => hashScope(part, dir ? 'folder' : 'item', e,
                              e.name || (dir ? 'folder' : 'file')) },
    dir ? { label: txt('ui.export_folder'), action: () => exportFolder(e, part), exportOnly: true }
        : { label: 'Export', action: () => exportEntry(e, part), exportOnly: true },
    dir ? null : { label: txt('ui.export'), action: () => exportEntryAs(e, part), exportOnly: true },
    dir ? { label: txt('ui.export_folder_and_add'),
            action: () => exportFolder(e, part, { addExhibit: true }), exportOnly: true }
        : { label: txt('ui.export_and_add'),
            action: () => exportEntryAs(e, part, '', { addExhibit: true }), exportOnly: true },
    { sep: true },
    { label: txt('ui.copy_path'), action: () => copyText(e.path || e.name) },
    { label: txt('ui.copy_name'), action: () => copyText(e.name || '') },
  ];
  return S.readOnly ? items.filter(it => !it || !it.exportOnly) : items;
}

async function exportFolder(e, part, { addExhibit = false } = {}) {
  const dest = await pickPath({ mode: 'dir',
                                title: 'Export ' + (e.name || 'folder') + ' into…' });
  if (dest === '') return;
  const t = await api.post('export/folder', {
    part: partOffset(part), entry: e, dest: dest || null,
    add_exhibit: addExhibit,
    snap: snapParam(part) }, ownerOf(part));
  if (t.error) return toast(t.error);
  const r = await awaitTask(t, 'Exporting ' + (e.name || 'folder'), { anyExhibit: true,
    modal: { title: 'Exporting ' + (e.name || 'folder'),
             detail: txt('messages.every_file_beneath_each_hashed_recorded_manifest') },
  });
  if (!r) return;
  if (r.exhibit && r.exhibit.added) {
    adoptOpened(r.exhibit.state);
    renderCases();
    return toast(txt('messages.export.folder_added_as_exhibit',
                     { files: r.files, dir: r.dir }));
  }
  toast(`Exported ${r.files} file(s)${r.failed ? `, ${r.failed} unreadable` : ''}`
        + (r.noted ? `, ${txt('ui.snaps.noted', { n: r.noted })}` : '')
        + ` to ${r.dir}`);
}

async function pickPath({ mode = 'open', title = '', dir = '', file = '',
                          kind = 'image' } = {}) {
  const r = await api.post('pick', { mode, title, dir, file, kind })
                     .catch(() => ({ unavailable: txt('messages.engine_did_answer') }));
  if (r.unavailable) { toast(r.unavailable); return null; }
  return r.path || '';
}

function rangeMenu({ offset, length, part = null, label = 'range', ext = '',
                     fragments = null, partial = false, evidence = null }) {
  const len = Math.max(1, length || 1);
  const items = [
    { label: txt('ui.show_bytes'), action: () => jumpTo(part, offset, len, evidence) },
    { sep: true },
    { label: 'Mark…',
      action: async () => {
        if (await useOwner({ ev_id: evidence })) {
          markIn(part, offset, len, label, 'result');
        }
      } },
    { label: txt('ui.export_bytes'), exportOnly: true,
      action: () => exportRange({ offset, length: len, part, ext, fragments,
                                    partial, evidence }) },
    { label: txt('ui.export_bytes_2'), exportOnly: true,
      action: () => exportRangeAs({ offset, length: len, part, ext, label,
                                      fragments, partial, evidence }) },
    { sep: true },
    { label: txt('ui.copy_offset'), action: () => copyText('0x' + fmt.hex(offset, 8)) },
  ];
  return S.readOnly ? items.filter(it => !it || !it.exportOnly) : items;
}

async function exportRange({ offset, length, part = null, ext = '', dest = null,
                             fragments = null, partial = false,
                             evidence = null }) {
  const r = await api.post('export', { part: part ?? undefined, offset, length,
                                       ext: ext || undefined, dest, fragments,
                                       partial },
                           evidence ?? S.activeId);
  if (r.error) return toast(r.error);
  toast(txt('messages.toast.exported_with_digest', { size: fmt.bytes(r.bytes), digest: (r.sha256 || '').slice(0, 16) }), 'action');
  if (r.short) {
    toast(txt('messages.export.short', { got: fmt.bytes(r.bytes),
                                         asked: fmt.bytes(r.bytes + r.short) }));
  }
}

async function exportRangeAs(spec) {
  const name = `${spec.label || 'carved'}-0x${fmt.hex(spec.offset, 8)}`
             + (spec.ext ? '.' + spec.ext : '.bin');
  const dest = await pickPath({ mode: 'save', title: txt('ui.export_bytes'), file: name });
  if (dest === null) return exportRange(spec);
  if (dest === '') return;
  return exportRange({ ...spec, dest });
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied.', 'action');
  } catch {
    toast(txt('messages.toast.browser_refused_clipboard_access'));
  }
}

let attackState = { catalogue: null, tags: [], summary: [], pick: null };

async function loadAttack(suggestFor = null) {
  const r = await ofChosen(
    api.get('attack', suggestFor ? { suggest: suggestFor } : {})
       .catch(() => null));
  if (!r || r.error) return null;
  attackState.catalogue = r.catalogue;
  attackState.tags = r.tags || [];
  attackState.summary = r.summary || [];
  return r;
}

function fillAttackPicker(suggested, selId = 'tag-attack', noteId = 'tag-attack-note') {
  const sel = $('#' + selId);
  if (!sel || !attackState.catalogue) return;
  const cat = attackState.catalogue;
  const byTactic = new Map();
  for (const t of cat.techniques) {
    if (!byTactic.has(t.tactic)) byTactic.set(t.tactic, []);
    byTactic.get(t.tactic).push(t);
  }
  const ids = new Set((suggested || []).map(x => x.id));
  let html = `<option value="">${txt('ui.fill_attack_picker.none')}</option>`;
  if (ids.size) {
    html += `<optgroup label="Commonly recorded here — your call">${
      (suggested || []).map(t =>
        `<option value="${esc(t.id)}">${esc(t.id)} · ${esc(t.name)}</option>`)
        .join('')}</optgroup>`;
  }
  for (const [tactic, list] of byTactic) {
    html += `<optgroup label="${esc(list[0].tactic_name || tactic)}">${
      list.map(t => `<option value="${esc(t.id)}">${esc(t.id)} · ${
        esc(t.name)}</option>`).join('')}</optgroup>`;
  }
  sel.innerHTML = html;

  const note = $('#' + noteId);
  if (note) {
    note.hidden = false;
    note.textContent = cat.complete
      ? `Catalogue: MITRE ${cat.version || 'imported'}.`
      : txt('help.catalogue_built_subset_version_techniques_disk_image', { version: cat.version });
  }
}

function renderAttackTactics() {
  const box = $('#attack-tactics');
  if (!box) return;
  const cat = attackState.catalogue;
  $('#attack-cat').textContent = cat
    ? (cat.complete ? `MITRE ${cat.version}` : `subset ${cat.version}`) : '';
  $('#attack-cat-note').textContent = cat ? cat.note : '';

  const rows = [];
  const byTactic = new Map();
  for (const t of attackState.summary) {
    if (!byTactic.has(t.tactic)) byTactic.set(t.tactic, []);
    byTactic.get(t.tactic).push(t);
  }
  const tacticName = k => (cat?.tactics || []).find(x => x.id === k)?.name || k;
  for (const [tactic, list] of byTactic) {
    const a = list.reduce((n, t) => n + t.asserted, 0);
    const p = list.reduce((n, t) => n + t.proposed, 0);
    rows.push(`<div class="at-row at-top" data-tactic="${esc(tactic)}"
      >${esc(tacticName(tactic))}<span class="at-n">${a}${
        p ? ` +${p}?` : ''}</span></div>`);
    for (const t of list) {
      const on = attackState.pick === t.technique;
      rows.push(`<div class="at-row at-leaf ${on ? 'is-on' : ''}"
        data-technique="${esc(t.technique)}"
        title="${esc(t.technique_name || '')}">${esc(t.technique)}<span
        class="at-n">${t.asserted}${t.proposed ? ` +${t.proposed}?` : ''}</span></div>`);
    }
  }
  box.innerHTML = rows.length ? rows.join('')
    : `<p class="empty">${txt('help.nothing_attributed_yet_tag_file_mark_give')}</p>`;
  $$('#attack-tactics .at-row[data-technique]').forEach(el =>
    el.addEventListener('click', () => {
      attackState.pick = el.dataset.technique;
      renderAttackTactics();
      renderAttackList();
    }));
}

function renderAttackList() {
  const box = $('#attack-results');
  if (!box) return;
  const pick = attackState.pick;
  const rows = attackState.tags.filter(t => !pick || t.technique === pick);
  if (!rows.length) {
    box.innerHTML = `<p class="empty">${attackState.tags.length
      ? 'Nothing attributed to that technique.'
      : esc(emptyHere(txt('ui.attack.none'), 'attack'))}</p>`;
    return;
  }
  const asserted = rows.filter(r => r.asserted).length;
  box.innerHTML = alsoElsewhere('attack')
    + `<div class="results-head">${txt('ui.count.attributions',
      { count: rows.length })} · ${txt('ui.attack.asserted',
      { count: asserted })}${rows.length - asserted
        ? txt('ui.attack.proposed', { count: rows.length - asserted })
        : ''}</div>` +
    rows.map(r => `
      <div class="result ${r.asserted ? '' : 'match-notable'}" data-id="${r.id}">
        <div class="top">
          <span class="kind">${esc(r.technique)}</span>
          <span class="off">${esc(r.target_kind)}</span>
        </div>
        <div class="name">${esc(r.technique_name || '')}</div>
        <div class="path">${esc(r.target_label || r.target_ref)}${r.note ? ' · ' + esc(r.note) : ''}</div>
        <div class="meta">${r.asserted
          ? `asserted by ${esc(r.examiner || 'unattributed')}`
          : `proposed by the tool — not confirmed`} · ${fmt.time(r.created_at)}
          <button class="linkish" data-untag="${r.id}">${txt('ui.render_attack_list.withdraw')}</button></div>
      </div>`).join('');
  $$('#attack-results [data-untag]').forEach(el =>
    el.addEventListener('click', async ev => {
      ev.stopPropagation();
      const r = await api.post('attack/untag', { id: +el.dataset.untag });
      if (r.error) return toast(r.error);
      attackState.tags = r.tags || [];
      attackState.summary = r.summary || [];
      renderAttackTactics();
      renderAttackList();
    }));
}

async function showAttack() {
  await Promise.all([loadAttack(), loadElsewhere()]);
  renderAttackTactics();
  renderAttackList();
}

$('#btn-attack-refresh')?.addEventListener('click', showAttack);

$('#btn-attack-import')?.addEventListener('click', async () => {
  const path = $('#attack-path').value.trim();
  if (!path) return toast(txt('messages.toast.point_stix_bundle_mitre'));
  const r = await api.post('attack/import',
                           { path, version: $('#attack-version').value.trim() });
  if (r.error) return toast(r.error);
  attackState.catalogue = r.catalogue;
  renderAttackTactics();
  toast(txt('help.techniques_techniques_imported_attributions_already_made_unchanged', { techniques: r.techniques.toLocaleString() }));
});

// The key of a tagged file in a snapshot ends in the snapshot.
const handleIn = t => (t.snap == null ? t.node
  : t.node.slice(0, -`@snapshot:${t.snap}`.length));

function tagsFor(entry) {
  const snap = snapParam(inspecting && inspecting.part);
  // The same record number is another file on another exhibit.
  const ev = ownerOf(inspecting && inspecting.part);
  return (S.tags || []).filter(t => t.evidence_id === ev
    && (t.snap ?? null) === (snap == null ? null : String(snap))
    && keptFor(handleIn(t), t, entry));
}

function renderTagStrip(entry) {
  const box = $('#tag-strip');
  if (!box) return;
  const mine = tagsFor(entry);
  box.innerHTML = mine.map(t =>
    `<span class="chip" data-id="${t.id}" title="${esc(t.note || '')}">${
      esc(t.tag)}<button class="x" aria-label="${txt('ui.tags.remove_tag')}">×</button></span>`).join('');
  $$('#tag-strip .chip .x').forEach(el => el.addEventListener('click', async ev => {
    ev.stopPropagation();
    const id = +el.parentElement.dataset.id;
    await api.post('tag/remove', { id });
    await loadTags();
  await loadSavedSearches();
  await loadHashSets();
  await refreshIndexState();
  pollTasks();
    renderTagStrip(entry);
  }));
}

async function tagDialog(entry, part) {
  $('#tag-item').textContent = entry.path || entry.name;
  $('#dlg-tag').dataset.entry = JSON.stringify(entry);
  $('#dlg-tag').dataset.part = part?.offset ?? 0;
  $('#dlg-tag').dataset.ev = ownerOf(part) ?? '';
  $('#dlg-tag').dataset.snap = snapParam(part) ?? '';
  $('#dlg-tag').dataset.snapName = snapNamed(part) ?? '';
  const sel = $('#tag-name');
  sel.innerHTML = (S.suggestedTags || []).map(t =>
    `<option value="${esc(t)}">${esc(t)}</option>`).join('');
  $('#tag-custom').value = '';
  $('#tag-note').value = '';
  $('#tag-attack').value = '';
  const r = await loadAttack(artPick ? artPick.mode : null);
  fillAttackPicker(r && r.suggestions);
  $('#dlg-tag').showModal();
}

async function attackArtefactDialog(kind, index, label, part) {
  $('#attack-artefact-item').textContent = label || `${kind} ${index}`;
  const dlg = $('#dlg-attack-artefact');
  dlg.dataset.kind = kind;
  dlg.dataset.index = index;
  dlg.dataset.part = part ?? 0;
  $('#attack-artefact-technique').value = '';
  $('#attack-artefact-text').value = '';
  const r = await loadAttack(kind === 'shimcache' ? 'appcompat' : kind);
  fillAttackPicker(r && r.suggestions, 'attack-artefact-technique',
                   'attack-artefact-note');
  dlg.showModal();
}

$('#dlg-attack-artefact').addEventListener('close', async () => {
  const dlg = $('#dlg-attack-artefact');
  if (dlg.returnValue !== 'ok') return;
  const tech = $('#attack-artefact-technique').value;
  if (!tech) return toast(txt('messages.toast.pick_a_technique'));
  const t = (attackState.catalogue?.techniques || []).find(x => x.id === tech);
  const a = await api.post('attack/tag', {
    part: +dlg.dataset.part,
    target_kind: 'artefact',
    target_ref: `${dlg.dataset.kind}:${dlg.dataset.index}`,
    technique: tech, technique_name: t?.name, tactic: t?.tactic,
    note: $('#attack-artefact-text').value.trim(), asserted: true,
    catalogue: attackState.catalogue?.version,
  });
  if (a.error) return toast(a.error);
  attackState.tags = a.tags || [];
  attackState.summary = a.summary || [];
  renderAttackTactics();
  renderAttackList();
});

// What the case holds of other exhibits than the one on show, so that a list
// of one exhibit is not taken for the whole case.
let elsewhere = {};

async function loadElsewhere() {
  const r = await ofChosen(api.get('elsewhere').catch(() => null));
  if (r && !r.error) elsewhere = r;
}

const alsoElsewhere = what => (elsewhere[what] ? `<p class="hint">${
  esc(txt('ui.elsewhere.more', { exhibit: exhibitName(S.activeId) || '',
                                 n: elsewhere[what].toLocaleString() }))}</p>` : '');

const emptyHere = (none, what) => (elsewhere[what]
  ? txt('ui.elsewhere.none', { exhibit: exhibitName(S.activeId) || '',
                               n: elsewhere[what].toLocaleString() })
  : none);

async function loadTags() {
  const [r] = await Promise.all([ofChosen(api.get('tags')), loadElsewhere()]);
  if (!r || r.error) return;
  S.tags = r.items || [];
  S.tagCounts = r.counts || {};
  S.suggestedTags = [...new Set([...(r.suggested || []),
                                 ...Object.keys(S.tagCounts)])];
  renderTags();
  tabCount('tags', S.tags.length);
  if (inspecting.entry) renderTagStrip(inspecting.entry);
}

const cameFrom = x => (x.came_from ? `<div class="meta">${
  esc(txt('ui.apart.from', { where: x.came_from }))}</div>` : '');

function renderTags() {
  const box = $('#tag-results');
  const filter = $('#tag-filter').value;
  const items = filter ? S.tags.filter(t => t.tag === filter) : S.tags;

  const cur = $('#tag-filter').value;
  $('#tag-filter').innerHTML = `<option value="">${txt('ui.render_tags.all_tags')}</option>` +
    Object.entries(S.tagCounts).map(([t, n]) =>
      `<option value="${esc(t)}">${esc(t)} (${n})</option>`).join('');
  $('#tag-filter').value = cur;

  if (!items.length) {
    box.innerHTML = `<p class="empty">${esc(emptyHere(
      txt('help.nothing_tagged_yet_select_file_use_tag'), 'tags'))}</p>`;
    return;
  }
  box.innerHTML = alsoElsewhere('tags')
    + rowsApart(items, t => t.deleted, (t, i) => `
    <div class="result" data-i="${i}">
      <div class="top"><span class="kind">${esc(t.tag)}</span>
        <span class="off">${t.deleted ? 'deleted' : ''}</span></div>
      <div class="name ${t.deleted ? 'is-del' : ''}">${esc(t.name || '')}</div>
      <div class="path">${esc(t.path || '')}</div>
      ${t.snap_name ? `<div class="sub">${esc(txt('ui.snaps.in',
        { name: t.snap_name }))}</div>` : ''}
      ${t.note ? `<div class="sub">${esc(t.note)}</div>` : ''}
      ${cameFrom(t)}
      <div class="meta">${fmt.bytes(t.size)} · ${esc(t.examiner || '')} ·
        ${fmt.time(t.created_at)}</div>
    </div>`);
  bindResults(box, el => {
    const t = items[+el.dataset.i];
    openTagged(t);
  });
}

async function openTagged(t) {
  const part = inSnapshot(partIn(t.evidence_id, t.part), t);
  if (!part) return toast(txt('messages.toast.partition_evidence'));
  const entry = await entryOf({ name: t.name, path: t.path, size: t.size,
                                is_dir: !!t.is_dir, deleted: !!t.deleted,
                                contiguous: !!t.contiguous,
                                node: handleIn(t),
                                modified: t.modified, accessed: t.accessed,
                                created: t.file_created }, part);
  if (entry) showEntry(entry, part);
}

const tray = { open: false, timer: null, tasks: [] };

async function pollTasks() {
  let running = 0;
  try {
    if (!S.open) {
      tray.tasks = [];
    } else {
      const r = await api.get('tasks');
      tray.tasks = r.tasks || [];
      running = r.running || 0;
    }
    $('#tray-spin').hidden = !running;
    $('#tray-label').textContent = !S.open ? 'No tasks'
      : running ? txt('ui.count.tasks_running', { count: running })
      : (tray.tasks.length ? `${tray.tasks.length} finished` : 'No tasks');
    $('#tray').classList.toggle('is-busy', running > 0);
    if (tray.open) renderTray();
  } catch {
  } finally {
    clearTimeout(tray.timer);
    tray.timer = setTimeout(pollTasks, running ? 700 : (S.open ? 4000 : 10000));
  }
}

function renderTray() {
  const box = $('#tray-list');
  if (!tray.tasks.length) {
    box.innerHTML = `<p class="empty">${S.open ? 'Nothing has run yet.'
      : 'No evidence open.'}</p>`;
    return;
  }
  box.innerHTML = tray.tasks.slice().reverse().map(t => {
    const pct = Math.round((t.progress || 0) * 100);
    return `<div class="tray-task is-${t.state}">
      <div class="tt-top">
        <span class="tt-name">${esc(t.label || t.name)}</span>
        ${t.state === 'running'
          ? `<button class="tt-cancel" data-cancel="${t.id}">Cancel</button>`
          : `<span class="tt-state">${esc(t.state)}</span>`}
      </div>
      ${t.detail ? `<div class="tt-detail">${esc(t.detail)}</div>` : ''}
      <div class="tt-bar"><i style="width:${pct}%"></i></div>
      <div class="tt-meta">${[
        t.state === 'running' ? pct + '%' : null,
        t.elapsed != null ? `${t.elapsed}s` : null,
        t.error ? esc(t.error) : null,
      ].filter(Boolean).join(' · ')}</div>
    </div>`;
  }).join('');
  $$('#tray-list [data-cancel]').forEach(el =>
    el.addEventListener('click', async () => {
      el.disabled = true;
      el.textContent = 'Cancelling…';
      await api.post('task/cancel', { id: el.dataset.cancel });
      pollTasks();
    }));
}

function initTray() {
  $('#tray-toggle').addEventListener('click', () => {
    tray.open = !tray.open;
    $('#tray-panel').hidden = !tray.open;
    $('#tray-toggle').setAttribute('aria-expanded', String(tray.open));
    if (tray.open) {
      renderTray();
      pollTasks();
    }
  });
  $('#tray-clear').addEventListener('click', async () => {
    await api.post('tasks/clear', {});
    pollTasks();
  });
  document.addEventListener('click', e => {
    if (!tray.open) return;
    if (!$('#tray').contains(e.target)) {
      tray.open = false;
      $('#tray-panel').hidden = true;
      $('#tray-toggle').setAttribute('aria-expanded', 'false');
    }
  });
}

const runningTasks = new Map();

function trackTask(id, label, pct) {
  runningTasks.set(id, { label, pct });
  paintTask();
}

function untrackTask(id) {
  runningTasks.delete(id);
  paintTask();
}

function paintTask() {
  const all = [...runningTasks.values()];
  if (!all.length) return setTask('', 0);
  setTask(all.length === 1 ? all[0].label
                          : txt('ui.count.tasks_running',
                                { count: all.length }),
          all.reduce((sum, t) => sum + t.pct, 0) / all.length);
}

function setTask(text, pct) {
  $('#stat-task').innerHTML = text
    ? `${text}<span class="progress"><i style="width:${(pct * 100).toFixed(0)}%">
       </i></span>` : '';
}

const busy = {
  dlg: null,
  taskId: null,
  session: 0,
  open(title, detail, taskId = null) {
    this.dlg = this.dlg || $('#dlg-busy');
    this.taskId = taskId;
    $('#busy-title').textContent = title;
    $('#busy-detail').textContent = detail || '';
    const btn = $('#busy-cancel');
    btn.hidden = !taskId;
    btn.disabled = false;
    btn.textContent = 'Cancel';
    $('#busy-min').title = taskId
      ? txt('messages.minimise_work_keeps_running_watch_task_tray')
      : txt('ui.minimise_work_keeps_running_esc');
    this.set(0);
    if (!this.dlg.open) this.dlg.showModal();
    return ++this.session;
  },
  set(p) {
    $('#busy-fill').classList.remove('is-waiting');
    const pct = Math.max(0, Math.min(1, p || 0));
    $('#busy-fill').style.width = (pct * 100).toFixed(1) + '%';
    $('#busy-pct').textContent = Math.round(pct * 100) + '%';
  },
  waiting(text) {
    $('#busy-fill').classList.add('is-waiting');
    $('#busy-fill').style.width = '35%';
    $('#busy-pct').textContent = text || 'working…';
  },
  close(session = null) {
    if (session !== null && session !== this.session) return;
    this.taskId = null;
    if (this.dlg?.open) this.dlg.close();
  },
};

$('#busy-min').addEventListener('click', () => {
  const tracked = busy.taskId;
  busy.dlg?.close();
  if (tracked) toast(txt('messages.toast.still_running_follow_task_tray'), 'task');
});

$('#busy-cancel').addEventListener('click', async () => {
  if (!busy.taskId) return;
  const btn = $('#busy-cancel');
  btn.disabled = true;
  btn.textContent = 'Cancelling…';
  await api.post('task/cancel', { id: busy.taskId });
  pollTasks();
});

// `anyExhibit` is for work that is not about the exhibit on screen alone. The
// result of any other is dropped once another exhibit is on screen, so that it
// is never shown there as that one's.
// Why the last task waited for came to nothing.
let taskFailure = '';

async function awaitTask(task, label, { modal = null, onPartial = null,
                                        indeterminate = false,
                                        anyExhibit = false } = {}) {
  taskFailure = task.error || '';
  if (task.error) { toast(task.error); return null; }
  const asked = task.asked ?? S.activeId;
  const moved = () => !anyExhibit && asked != null && S.activeId !== asked;
  const mine = modal ? busy.open(modal.title, modal.detail, task.id) : null;
  pollTasks();
  let wait = 30;
  let seen = 0;
  const nameOf = t => (typeof label === 'function' ? label(t) : label);
  try {
    while (true) {
      const t = await api.get('task', onPartial ? { id: task.id, since: seen }
                                                : { id: task.id });
      if (onPartial && t.new && t.new.length) {
        seen += t.new.length;
        if (!moved()) onPartial(t.new, t);
      }
      trackTask(task.id, nameOf(t), t.progress || 0);
      if (modal) {
        if (indeterminate && t.state === 'running') {
          busy.waiting(t.found ? txt('ui.recurse.found',
                                     { n: fmt.count(t.found) })
                               : txt('ui.recurse.working'));
        } else {
          busy.set(t.progress || 0);
        }
      }
      if (t.state !== 'running') noteDamage(t.damage, true);
      if (t.state === 'done' && moved()) {
        saidElsewhere(nameOf(t), asked);
        return null;
      }
      if (t.state === 'done') return t.result;
      if (t.state === 'cancelled') { taskFailure = txt('messages.toast.cancelled'); toast(taskFailure, 'task'); return null; }
      if (t.state === 'error') { taskFailure = t.error; toast(t.error); return null; }
      await new Promise(r => setTimeout(r, wait));
      wait = Math.min(wait * 1.6, 250);
    }
  } finally {
    untrackTask(task.id);
    if (modal) busy.close(mine);
  }
}

const volmapCache = new Map();

const SPAN_COLOURS = {
  boot: '--amber',
  metadata: '--c-struct',
  journal: '--good',
  bitmap: '--c-text',
  table: '--c-struct',
  data: '--dimmer',
};

const profileCache = new Map();
const profileKey = (part, scope = S.scope) => {
  const base = `${S.activeId ?? '?'}:${part ?? 'image'}`;
  if (!scope || !scope.file || !scope.entry) return base;
  const e = scope.entry;
  const node = nodeValue(e) ?? e.path;
  return `${base}:file:${node}${scope.stream ? ':' + scope.stream : ''}${
    scope.snap != null ? `:snap:${scope.snap}` : ''}`;
};
let volmapToken = null;

async function loadVolumeMap() {
  const part = S.scope.part;
  if (!S.open || S.scope.file || part == null) { S.volmap = null; core.draw(); return; }
  const key = `${S.activeId ?? '?'}:${part}`;
  const hit = volmapCache.get(key);
  if (hit) { S.volmap = hit; core.draw(); return; }
  const token = Symbol();
  volmapToken = token;
  S.volmap = null;
  const r = await api.get('volumemap', { part, ev: S.activeId ?? undefined })
    .catch(() => null);
  if (volmapToken !== token) return;
  if (!r || r.error) { S.volmap = null; return; }
  volmapCache.set(key, r);
  S.volmap = r;
  core.draw();
}

// Those being made. The volume is in view for a moment before each file
// opened from it, and one is enough however many are opened meanwhile.
const profiling = new Map();

async function runProfile() {
  if (!S.open) return;
  const key = profileKey(S.scope.part);
  if (!profiling.has(key)) {
    const run = makeProfile().catch(() => null).then(res => {
      // Forgotten meanwhile when another case was opened.
      if (profiling.get(key) !== run) return;
      profiling.delete(key);
      if (res) profileCache.set(key, res);
    });
    profiling.set(key, run);
  }
  await profiling.get(key);
  const res = profileCache.get(key);
  if (!res || key !== profileKey(S.scope.part)) return;
  S.profile = res;
  renderLegend();
  core.draw();
}

async function makeProfile() {
  const buckets = S.scope.file
    ? Math.max(1, Math.min(1200, S.scope.size || 1)) : 1200;
  const t = await api.post('profile', {
    part: S.scope.part, buckets,
    entry: S.scope.entry || undefined,
    stream: S.scope.stream || undefined,
    snap: S.scope.snap ?? undefined }, shownExhibit());
  return awaitTask(t, 'Profiling', { anyExhibit: true });
}

function coverageLabel(p) {
  if (!p || p.coverage == null) return '';
  const pct = p.coverage >= 1 ? null
    : p.coverage < 0.01 ? (100 * p.coverage).toPrecision(2) + '%'
    : (100 * p.coverage).toFixed(1) + '%';
  const short = pct === null ? txt('ui.core.read_all')
    : txt('ui.core.read_part', { pct });
  return `<span class="core-coverage" title="${esc(p.note || '')}">${
    esc(short)}</span>`;
}

function renderLegend() {
  const seen = new Set((S.profile?.buckets || []).map(b => b[0]));
  $('#core-legend').innerHTML = [...seen].sort().map(c =>
    `<span title="${CLASS_LABELS[c]}"><i style="background:var(${
      CLASS_COLOURS[c]})"></i>${CLASS_LABELS[c]}</span>`).join('')
    + coverageLabel(S.profile);
}

// What a verification came to: every stored hash and what the reader found
// wrong with the container, as the engine weighed them.
function verdictOf(ev) {
  if (!ev || !ev.verified_at) return null;
  return (ev.verification && ev.verification.verdict) || 'no_stored_hash';
}

// The hash badge for one exhibit, from what the case has on record: a
// verification outlives the session that ran it.
function showIntegrity(ev) {
  const badge = $('#integrity');
  badge.hidden = false;
  const ran = ev && ev.verified_at;
  const verdict = verdictOf(ev);
  if (!ran) {
    badge.dataset.state = 'unchecked';
    badge.textContent = txt('ui.hashes_unchecked');
  } else if (verdict === 'verified') {
    badge.dataset.state = 'verified';
    badge.textContent = txt('ui.hashes_verified');
  } else if (verdict === 'verified_with_findings') {
    badge.dataset.state = 'failed';
    badge.textContent = txt('ui.hashes_verified_findings');
  } else if (verdict === 'mismatch') {
    badge.dataset.state = 'failed';
    badge.textContent = txt('ui.hash_mismatch');
  } else {
    badge.dataset.state = 'unchecked';
    badge.textContent = txt('ui.stored_hash');
  }
}

async function runVerify() {
  const asked = S.activeId;
  const t = await api.post('verify');
  const r = await awaitTask(t, 'Verifying', { anyExhibit: true });
  if (!r) return;
  const ev = S.caseInfo?.evidence?.find(e => e.id === asked);
  const kept = { verified_at: new Date().toISOString(),
                 verified_md5: r.computed_md5, verified_sha1: r.computed_sha1,
                 stored_md5: r.stored_md5, stored_sha1: r.stored_sha1,
                 verification: r.kept || { verdict: r.verdict,
                                           findings: r.findings || [] } };
  if (ev) {
    Object.assign(ev, kept, {
      stored_md5: ev.stored_md5 || r.stored_md5,
      stored_sha1: ev.stored_sha1 || r.stored_sha1 });
  }
  const here = S.activeId === asked;
  if (here) showIntegrity(ev || kept);
  // The verdict weighs every stored hash and what the reader found wrong
  // with the container; md5_match alone said "match" over a damaged image.
  const nFind = (r.findings || []).length;
  // Damage to a chunk is only seen when it is read, so the full read just
  // done may have found more than opening did; the image panel shows these.
  if (here && r.findings && S.image) S.image.findings = r.findings.slice();
  const verdict = r.verdict || (r.md5_match ? 'verified' : 'no_stored_hash');
  if (verdict === 'verified') {
    toast(txt('messages.acquisition_hashes_match_media'));
  } else if (verdict === 'verified_with_findings') {
    toast(txt('messages.hashes_match_with_findings', { count: nFind }));
  } else if (verdict === 'mismatch') {
    toast(txt('messages.acquisition_hash_mismatch', { md5: r.computed_md5 }));
  } else {
    // Some formats keep checksums in place of a hash; the note says how
    // those came out.
    toast(txt('messages.no_stored_hash_computed', { md5: r.computed_md5 })
          + (r.note ? ' ' + r.note : ''));
  }
  renderTree();
  if (here) showPartition(S.image);
}

function scopeOptions() {
  const opts = [`<option value="">${txt('ui.whole_image')}</option>`];
  const parts = S.volumes?.partitions || [];
  parts.forEach(p => {
    opts.push(`<option value="${p.offset}">${esc(partLabel(p, parts))}</option>`);
  });
  $('#carve-scope').innerHTML = opts.join('');
  $('#find-scope').innerHTML = opts.join('');
  const mountable = parts
    .filter(p => p.allocated !== false && p.detected)
    .map(p => `<option value="${p.offset}">${esc(partLabel(p, parts))}</option>`)
    .join('') || `<option value="">${txt('ui.mountable_filesystem')}</option>`;
  $('#hash-scope').innerHTML = mountable;
  $('#art-scope').innerHTML = mountable;
  const wasTagged = $('#time-scope').value === 'tagged';
  $('#time-scope').innerHTML = mountable
    + `<option value="tagged">${txt('ui.timeline.tagged')}</option>`;
  if (wasTagged) $('#time-scope').value = 'tagged';
  // What is on show may still be a volume of the exhibit before this one, or
  // one that is no longer listed. Setting it would leave these boxes blank.
  const shown = S.scope.ev === S.activeId ? S.scope.part : null;
  const cur = parts.some(p => p.offset === shown) ? shown : '';
  $('#carve-scope').value = cur;
  $('#find-scope').value = cur;
  if (cur !== '') {
    const pick = sel => {
      if ([...sel.options].some(o => o.value === String(cur))) sel.value = cur;
    };
    if ($('#time-scope').value !== 'tagged') pick($('#time-scope'));
    pick($('#hash-scope'));
  }
}

async function doCarve() {
  const partVal = $('#carve-scope').value;
  const part = partVal === '' ? null : +partVal;
  const pick = carveSelection();
  if (pick.extensions && !pick.extensions.length && !pick.custom.length) {
    return toast(txt('messages.carve.nothing_selected'));
  }
  carveRunning = true;
  $('#btn-carve').disabled = true;
  const t = await api.post('carve', {
    part,
    unallocated_only: $('#carve-unalloc').checked,
    alignment: $('#carve-aligned').checked ? 0 : 1,
    partial: $('#carve-partial').checked,
    max_size: +$('#carve-largest').value || null,
    extensions: pick.extensions,
    custom: pick.custom,
  }).catch(() => null);
  if (!t || t.error) {
    carveRunning = false;
    carvePickSummary();
    return toast((t && t.error) || txt('messages.carve.signature_unchecked'));
  }
  S.carveHits = [];
  S.carveUnread = [];
  S.carveStopped = null;
  S.carveLarger = null;
  renderCarve(part);
  const r = await awaitTask(t,
    tk => tk.found ? txt('ui.count.files_located', { count: tk.found })
                   : 'Carving',
    { onPartial: (items) => {
        // Once the list is longer than what is drawn, only its count changes.
        const drawn = S.carveHits.length;
        S.carveHits = S.carveHits.concat(items.map(stampExhibit));
        if (drawn < CARVE_DRAWN) renderCarve(part);
        tabCount('carve', S.carveHits.length);
      } });
  carveRunning = false;
  carvePickSummary();
  if (!r) return;
  S.carveHits = r.hits.map(stampExhibit);
  S.carveUnread = r.volumes_not_checked || [];
  S.carveStopped = r.stopped_at ?? null;
  S.carveLarger = r.max_size ? { most: r.max_size, count: r.larger,
                                 first: r.larger_first || [] } : null;
  renderCarve(part);
  tabCount('carve', r.hits.length);
}

// A carve that ended before all was searched says so first.
function carveStoppedNote() {
  return S.carveStopped == null ? '' : `<div class="notice">${
    txt('help.carve.stopped', { count: S.carveHits.length.toLocaleString(),
      offset: `0x${fmt.hex(S.carveStopped, 8)}` })}</div>`;
}

// What the examiner's own limit on size left out or cut short.
function carveLargerNote() {
  const l = S.carveLarger;
  if (!l) return '';
  const cut = S.carveHits.filter(h => h.length >= l.most
    && (h.partial ? h.partial.reason === 'limit' : h.method === 'limit'))
    .length;
  const most = fmt.bytes(l.most);
  const say = [];
  if (l.count) {
    say.push(txt('help.carve.larger_left_out', { count: l.count, most,
      where: l.first.slice(0, 5).map(f => esc(`${f.ext.toUpperCase()}, ${
        f.length == null ? '' : `${fmt.bytes(f.length)}, `}0x${fmt.hex(f.offset, 8)}`)).join('; ') }));
  }
  if (cut) say.push(txt('help.carve.larger_cut', { count: cut, most }));
  return say.length ? `<div class="notice">${say.join(' ')}</div>` : '';
}

// What the finds are, and where they start, above the list.
function carveSpaceNote() {
  const n = {};
  for (const h of S.carveHits) if (h.space) n[h.space] = (n[h.space] || 0) + 1;
  const where = ['unused', 'outside', 'used', 'unknown'].filter(k => n[k])
    .map(k => txt(`ui.carve.space.count.${k}`, { count: n[k] })).join(', ');
  if (!where) return '';
  const left = S.carveUnread || [];
  return `<div class="notice">${txt('help.carve.space_summary', { where })}${
    left.length ? ' ' + txt('help.carve.space_not_checked',
                            { volumes: esc(left.join(', ')) }) : ''}</div>`;
}

const CARVE_DRAWN = 2000;

function renderCarve(part, shown = CARVE_DRAWN) {
  const box = $('#carve-results');
  if (!S.carveHits.length) {
    box.innerHTML = carveLargerNote() + `<p class="empty">${txt('help.nothing_found_these_settings_try_turning_off')}</p>`;
    return;
  }
  box.innerHTML = carveStoppedNote() + carveLargerNote() + carveSpaceNote() + S.carveHits.slice(0, shown).map((h, i) => `
    <div class="result" data-i="${i}" data-off="${h.offset}" data-part="${
      part ?? ''}">
      <div class="top">
        <span class="kind">${esc(h.ext.toUpperCase())}</span>
        <span>${fmt.bytes(h.length)}</span>
        ${h.partial ? `<span class="flag warn">${txt('ui.carve.partial')}</span>`
          : h.bounded ? '' : `<span class="flag warn">${txt('ui.carve.estimated')}</span>`}
        ${h.content === 'damaged' ? `<span class="flag warn">${txt('ui.carve.damaged')}</span>` : ''}
        ${h.fragments ? `<span class="flag warn">${txt('ui.carve.fragmented')}</span>` : ''}
        ${h.custom ? `<span class="flag">${txt('ui.carve.custom_flag')}</span>` : ''}
        ${h.inside ? `<span class="flag">${txt('ui.carve.inside_flag')}</span>` : ''}
        ${h.space === 'used' || h.space === 'unknown' ? `<span class="flag warn">${
          txt(`ui.carve.space.flag.${h.space}`)}</span>` : ''}
        <span class="off">0x${fmt.hex(h.offset, 8)}</span>
      </div>
      <div class="sub">${esc(h.type)} · ${esc(carveMethod(h.method, h))}${
        carveContent(h) ? ` · ${carveContent(h)}` : ''}${
        h.entropy != null ? ` · ${txt('ui.carve.entropy', { e: h.entropy })}` : ''}</div>
    </div>`).join('') + (S.carveHits.length <= shown ? '' : `
    <p class="empty">${txt('ui.carve.drawn', { shown: shown.toLocaleString(),
      count: S.carveHits.length.toLocaleString() })}
      <button class="ghost" id="btn-carve-more">${txt('ui.carve.more')}</button></p>`);
  $('#btn-carve-more')?.addEventListener('click',
    () => renderCarve(part, shown + 5000));
  const carvePart = el => el.dataset.part === '' ? null : +el.dataset.part;
  bindResults(box, (el) => {
    const h = S.carveHits[+el.dataset.i];
    jumpTo(carvePart(el), h.offset, h.length, h.evidence);
    showCarveHit(h, carvePart(el));
  }, el => {
    const h = S.carveHits[+el.dataset.i];
    return h && rangeMenu({ offset: h.offset, length: h.length,
                            part: carvePart(el), ext: h.ext,
                            fragments: h.fragments, partial: !!h.partial,
                            evidence: h.evidence,
                            label: carveLabel(h) });
  });
  core.draw();
}

function showCarveHit(h, part) {
  const gaps = h.gaps || (h.gap ? [h.gap] : []);
  const gapBytes = fmt.bytes(gaps.reduce((n, g) => n + g.length, 0));
  $('#inspect').innerHTML = `
    <div class="title">${esc(h.type)}</div>
    <div class="subtitle">${txt(`ui.carve.space.${h.space || 'unknown'}`)}</div>
    ${kv([
      [txt('ui.kv.offset'), `0x${fmt.hex(h.offset, 10)}`, true],
      [txt('ui.kv.length'), fmt.bytes(h.length), true],
      [txt('ui.kv.extension'), h.ext],
      [txt('ui.kv.length_from'), carveMethod(h.method, h)],
      carveContent(h) && [txt('ui.kv.content'), carveContent(h)],
      h.entropy != null && [txt('ui.kv.entropy'), h.entropy + ' bits/byte'],
      h.fragments && [txt('ui.kv.fragments'), h.fragments.length],
      gaps.length && [txt('ui.kv.gap'), gapBytes],
      h.verified_by && [txt('ui.kv.rejoin_confirmed_by'),
                        txt(`ui.carve.check.${h.verified_by}`)],
    ])}
    ${h.partial ? `<div class="notice">${txt('help.carve.partial_notice',
      { reason: carvePartialReason(h.partial.reason) })}</div>`
      : !h.bounded ? `<div class="notice">${txt('help.carve.estimated_notice')}</div>`
      : h.content === 'damaged' ? `<div class="notice">${txt('help.carve.damaged_notice')}</div>`
      : h.content || h.verified_by || gaps.length ? ''
      : `<div class="notice">${txt(h.method === 'frames' ? 'help.carve.frames_notice'
          : 'help.carve.unchecked_notice')}</div>`}
    ${h.inside ? `<div class="notice">${txt('help.carve.inside_notice',
      { type: esc(h.inside.ext.toUpperCase()),
        offset: `0x${fmt.hex(h.inside.offset, 10)}` })}</div>` : ''}
    ${gaps.length === 1 ? `<div class="notice">${txt('help.carve.fragmented_notice',
      { bytes: gapBytes })}</div>` : ''}
    ${gaps.length > 1 ? `<div class="notice">${txt('help.carve.fragmented_many_notice',
      { count: h.fragments.length, bytes: gapBytes })}</div>` : ''}
    ${gaps.length && h.split_by === 'jpeg_decode' ? `<div class="notice">${txt('help.carve.rejoin_jpeg_notice')}</div>`
      : gaps.length && !h.verified_by ? `<div class="notice">${txt('help.carve.rejoin_unconfirmed_notice')}</div>` : ''}
    <div class="actions">
      <button class="ghost" id="btn-carve-export"${S.readOnly ? ' disabled' : ''}>${txt('ui.show_entry.export')}</button>
      <button class="ghost" id="btn-carve-mark">${txt('ui.show_carve_hit.mark')}</button>
    </div>`;
  $('#btn-carve-export').addEventListener('click', () =>
    exportRange({ part, offset: h.offset, length: h.length, ext: h.ext,
                  fragments: h.fragments, partial: !!h.partial,
                  evidence: h.evidence }));
  $('#btn-carve-mark').addEventListener('click', async () => {
    if (await useOwner({ ev_id: h.evidence })) {
      markIn(part, h.offset, h.length, carveLabel(h), 'carver',
             h.space ? txt(`ui.carve.space.${h.space}`) : '');
    }
  });
}

const CARVE_CATEGORY = {
  images: 'ui.carve.category.images', documents: 'ui.carve.category.documents',
  archives: 'ui.carve.category.archives', databases: 'ui.carve.category.databases',
  email: 'ui.carve.category.email', media: 'ui.carve.category.media',
  system: 'ui.carve.category.system', executables: 'ui.carve.category.executables',
};
const CARVE_LENGTH = {
  structure: 'ui.carve.length.structure', footer: 'ui.carve.length.footer',
  estimate: 'ui.carve.length.estimate',
};
const CARVE_METHOD = {
  structure: 'ui.carve.method.structure', footer: 'ui.carve.method.footer',
  frames: 'ui.carve.method.frames',
  next_header: 'ui.carve.method.next_header',
  allocated: 'ui.carve.method.allocated',
  empty_sector: 'ui.carve.method.empty_sector', limit: 'ui.carve.method.limit',
  partial: 'ui.carve.method.partial',
};
const CARVE_PARTIAL_REASON = {
  allocated: 'ui.carve.partial_reason.allocated',
  checksum: 'ui.carve.partial_reason.checksum',
  empty_sector: 'ui.carve.partial_reason.empty_sector',
  end_of_data: 'ui.carve.partial_reason.end_of_data',
  limit: 'ui.carve.partial_reason.limit',
  next_header: 'ui.carve.partial_reason.next_header',
  not_image_data: 'ui.carve.partial_reason.not_image_data',
  not_this_file: 'ui.carve.partial_reason.not_this_file',
  other_file: 'ui.carve.partial_reason.other_file',
};

let carveRunning = false;

function carveMethod(m, h) {
  if (m === 'partial') {
    return txt(CARVE_METHOD.partial,
               { reason: carvePartialReason(h && h.partial && h.partial.reason) });
  }
  return CARVE_METHOD[m] ? txt(CARVE_METHOD[m]) : m;
}

// What the file's own checksums say of its content. Nothing for a file whose
// end is an estimate or was lost: the list already says so.
function carveContent(h) {
  if (!h.bounded) return '';
  if (h.content === 'ok') return txt('ui.carve.content.ok');
  if (h.content === 'damaged') return txt('ui.carve.content.damaged');
  return h.verified_by ? '' : txt('ui.carve.content.unchecked');
}

function carveLabel(h) {
  return `Carved ${(h.ext || '').toUpperCase()}${h.partial ? ' (partial)' : ''}`;
}

function carvePartialReason(r) {
  return CARVE_PARTIAL_REASON[r] ? txt(CARVE_PARTIAL_REASON[r]) : r;
}

async function loadCarveTypes() {
  const r = await api.get('carve/types').catch(() => null);
  if (!r || r.error || !Array.isArray(r.types)) return;
  S.carveTypes = r;
  renderCarvePick();
}

function carveOff() { return new Set(S.prefs?.carve_types_off || []); }
function carveSignatures() { return S.prefs?.carve_signatures || []; }

function carveSelection() {
  const types = S.carveTypes?.types;
  const off = carveOff();
  return {
    extensions: types
      ? types.filter(t => !off.has(t.ext)).map(t => t.ext) : undefined,
    custom: carveSignatures().filter(s => s.on !== false),
  };
}

function renderCarvePick() {
  const box = $('#carve-types');
  const r = S.carveTypes;
  if (!box || !r) return;
  const off = carveOff();
  const open = new Set($$('details[open]', box).map(d => d.dataset.cat));
  const groups = r.categories
    .map(cat => [cat, r.types.filter(t => t.category === cat)])
    .filter(([, rows]) => rows.length);
  box.innerHTML = groups.map(([cat, rows]) => {
    const on = rows.filter(t => !off.has(t.ext)).length;
    return `
      <details class="carve-cat" data-cat="${esc(cat)}"${open.has(cat) ? ' open' : ''}>
        <summary>
          <input type="checkbox" data-cat-check="${esc(cat)}"${on ? ' checked' : ''}>
          <span>${esc(CARVE_CATEGORY[cat] ? txt(CARVE_CATEGORY[cat]) : cat)}</span>
          <span class="n">${txt('ui.carve.n_of', { on, total: rows.length })}</span>
        </summary>
        ${rows.map(t => `
          <label class="check carve-type" title="${esc(txt('tooltips.carve.type_headers',
                                                           { headers: t.headers.join(' · ') }))}">
            <input type="checkbox" data-ext="${esc(t.ext)}"${off.has(t.ext) ? '' : ' checked'}>
            <span class="nm">${esc(t.name)}<em>.${esc(t.ext)} · ${
              esc(txt(CARVE_LENGTH[t.length] || CARVE_LENGTH.estimate))}</em></span>
          </label>`).join('')}
      </details>`;
  }).join('');
  for (const [cat, rows] of groups) {
    const on = rows.filter(t => !off.has(t.ext)).length;
    const cb = box.querySelector(`[data-cat-check="${cat}"]`);
    if (cb) cb.indeterminate = on > 0 && on < rows.length;
  }
  renderCarveCustom();
  carvePickSummary();
}

function renderCarveCustom() {
  const box = $('#carve-custom');
  if (!box) return;
  const sigs = carveSignatures();
  box.innerHTML = sigs.length ? sigs.map(s => `
    <div class="carve-sig">
      <label class="check carve-type">
        <input type="checkbox" data-sig="${esc(s.id)}"${s.on === false ? '' : ' checked'}>
        <span class="nm">${esc(s.name)}<em>.${esc(s.ext)}</em></span>
      </label>
      <code>${esc(s.header)}${s.footer ? ` … ${esc(s.footer)}` : ''}</code>
      <div class="acts">
        <button type="button" class="linkish" data-edit="${esc(s.id)}">${txt('ui.carve.edit')}</button>
        <button type="button" class="linkish" data-del="${esc(s.id)}">${txt('ui.carve.remove')}</button>
      </div>
    </div>`).join('')
    : `<p class="hint">${txt('ui.carve.no_custom')}</p>`;
}

function carvePickSummary() {
  const r = S.carveTypes;
  const sel = carveSelection();
  const types = sel.extensions ? sel.extensions.length : 0;
  const custom = sel.custom.length;
  const n = $('#carve-pick-n');
  if (n) {
    n.textContent = !r ? '' : custom
      ? txt('ui.carve.picked_custom', { types, total: r.types.length, custom })
      : txt('ui.carve.picked', { types, total: r.types.length });
  }
  const none = !!r && !types && !custom;
  const btn = $('#btn-carve');
  if (!carveRunning) btn.disabled = none;
  btn.title = none ? txt('tooltips.carve.nothing_selected') : '';
}

function setAllCarve(on) {
  const r = S.carveTypes;
  savePref('carve_types_off', on || !r ? [] : r.types.map(t => t.ext));
  const sigs = carveSignatures();
  if (sigs.length) savePref('carve_signatures', sigs.map(s => ({ ...s, on })));
  renderCarvePick();
}

function sizeText(n) {
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n % 1048576 === 0) return `${n / 1048576} MB`;
  if (n % 1024 === 0) return `${n / 1024} KB`;
  return String(n);
}

function sigFromForm() {
  const num = v => (v === '' ? 0 : Number(v));
  const max = $('#sig-max').value;
  return {
    name: $('#sig-name').value,
    ext: $('#sig-ext').value,
    header: $('#sig-header').value,
    header_offset: num($('#sig-offset').value),
    footer: $('#sig-footer').value,
    footer_mode: $('#sig-footer-mode').value,
    footer_extra: num($('#sig-footer-extra').value),
    missing_footer: $('#sig-missing').value,
    max_size: parseSize(max) ?? max,
    stop_at_allocated: $('#sig-stop-alloc').checked,
    stop_at_zeros: $('#sig-stop-zeros').checked,
  };
}

function listOr(items) {
  try {
    return new Intl.ListFormat(document.documentElement.lang || undefined,
                               { type: 'disjunction' }).format(items);
  } catch {
    return items.join(', ');
  }
}

function explainSignature() {
  const s = sigFromForm();
  const hasFooter = !!s.footer.trim();
  for (const id of ['#sig-footer-mode', '#sig-footer-extra', '#sig-missing']) {
    $(id).disabled = !hasFooter;
  }
  const lines = [];
  if (hasFooter) {
    const extra = s.footer_extra > 0;
    const key = s.footer_mode === 'last'
      ? (extra ? 'ui.carve.explain.footer_last_extra' : 'ui.carve.explain.footer_last')
      : (extra ? 'ui.carve.explain.footer_first_extra' : 'ui.carve.explain.footer_first');
    lines.push(txt(key, { n: fmt.count(s.footer_extra) }));
    lines.push(txt(s.missing_footer === 'estimate'
      ? 'ui.carve.explain.missing_estimate' : 'ui.carve.explain.missing_discard'));
  }
  if (!hasFooter || s.missing_footer === 'estimate') {
    const bounds = [txt('ui.carve.bound.next_header')];
    if (s.stop_at_allocated) bounds.push(txt('ui.carve.bound.allocated'));
    if (s.stop_at_zeros) bounds.push(txt('ui.carve.bound.empty_sector'));
    bounds.push(txt('ui.carve.bound.limit', {
      size: Number.isFinite(s.max_size) ? fmt.bytes(s.max_size) : '?' }));
    lines.push(txt('ui.carve.explain.estimate', { bounds: listOr(bounds) }));
  }
  $('#sig-method').textContent = lines.join(' ');
}

function editCarveSignature(existing) {
  const dlg = $('#dlg-carve-sig');
  const s = existing || {
    header_offset: 0, footer_mode: 'first', footer_extra: 0,
    missing_footer: 'discard', max_size: 8 << 20,
    stop_at_allocated: true, stop_at_zeros: false };
  $('#sig-title').textContent = txt(existing
    ? 'ui.carve.sig.title_edit' : 'ui.carve.sig.title_add');
  $('#sig-name').value = s.name || '';
  $('#sig-ext').value = s.ext || '';
  $('#sig-header').value = s.header || '';
  $('#sig-offset').value = s.header_offset || 0;
  $('#sig-max').value = sizeText(s.max_size);
  $('#sig-footer').value = s.footer || '';
  $('#sig-footer-mode').value = s.footer_mode || 'first';
  $('#sig-footer-extra').value = s.footer_extra || 0;
  $('#sig-missing').value = s.missing_footer || 'discard';
  $('#sig-stop-alloc').checked = s.stop_at_allocated !== false;
  $('#sig-stop-zeros').checked = !!s.stop_at_zeros;
  $('#sig-error').hidden = true;
  explainSignature();
  dlg.returnValue = '';
  dlg.showModal();
  setTimeout(() => $('#sig-name').focus(), 30);

  const done = async () => {
    if (dlg.returnValue !== 'ok') {
      dlg.removeEventListener('close', done);
      return;
    }
    const r = await api.post('carve/signature', { signature: sigFromForm() })
      .catch(() => null);
    if (!r || r.error) {
      $('#sig-error').textContent = (r && r.error)
        || txt('messages.carve.signature_unchecked');
      $('#sig-error').hidden = false;
      dlg.returnValue = '';
      dlg.showModal();
      return;
    }
    dlg.removeEventListener('close', done);
    const id = existing?.id
      || `s${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
    const saved = { ...r.signature, id, on: existing ? existing.on !== false : true };
    const list = carveSignatures();
    savePref('carve_signatures', list.some(x => x.id === id)
      ? list.map(x => (x.id === id ? saved : x)) : [...list, saved]);
    renderCarvePick();
  };
  dlg.addEventListener('close', done);
}

function parseSize(s) {
  const t = (s || '').trim();
  if (!t) return null;
  const m = /^([\d.]+)\s*([kmgt]?)b?$/i.exec(t);
  if (!m) return null;
  const mult = { '': 1, k: 1024, m: 1048576, g: 1073741824, t: 1099511627776 };
  return Math.round(parseFloat(m[1]) * mult[m[2].toLowerCase()]);
}

function currentFilters() {
  const exts = $('#f-ext').value.split(',').map(s => s.trim().replace(/^\./, '')
    .toLowerCase()).filter(Boolean);
  const dayEnd = id => $(id).value ? $(id).value + 'T23:59:59Z' : null;
  const f = {
    name: $('#f-name').value.trim() || null,
    extensions: exts.length ? exts : null,
    min_size: parseSize($('#f-min').value),
    max_size: parseSize($('#f-max').value),
    modified_after: $('#f-mod-after').value || null,
    modified_before: dayEnd('#f-mod-before'),
    created_after: $('#f-cr-after').value || null,
    created_before: dayEnd('#f-cr-before'),
    accessed_after: $('#f-ac-after').value || null,
    accessed_before: dayEnd('#f-ac-before'),
    deleted_only: $('#f-deleted').checked,
    hide_deleted: $('#f-hide-deleted').checked,
    files_only: $('#f-files').checked,
  };
  return Object.fromEntries(Object.entries(f).filter(([, v]) =>
    v !== null && v !== false));
}

// "Deleted only" and "hide deleted" contradict each other, so switching one on
// switches the other off.
$('#f-deleted')?.addEventListener('change', () => {
  if ($('#f-deleted').checked) $('#f-hide-deleted').checked = false;
});
$('#f-hide-deleted')?.addEventListener('change', () => {
  if ($('#f-hide-deleted').checked) $('#f-deleted').checked = false;
});

async function doFind() {
  const partVal = $('#find-scope').value;
  const part = partVal === '' ? null : +partVal;
  const terms = $('#find-terms').value.split(',').map(s => s.trim()).filter(Boolean);
  if (!terms.length) return toast(txt('messages.toast.enter_something_search'));
  const encodings = [];
  if ($('#enc-ascii').checked) encodings.push('ascii');
  if ($('#enc-u16').checked) encodings.push('utf-16le');
  const mode = $('#find-mode').value;

  if (mode !== 'media') {
    S.lastSearchPart = part;
    if (mode === 'indexed') return doIndexedFind(part, terms);
    return doFileFind(part, terms, encodings, mode);
  }
  S.lastSearchPart = null;

  $('#btn-find').disabled = true;
  const t = await api.post('search', { part, terms, encodings,
                                       regex: $('#find-regex').checked });
  const r = await awaitTask(t, 'Searching');
  $('#btn-find').disabled = false;
  if (!r) return;
  S.findHits = r.hits.map(stampExhibit);
  const box = $('#find-results');
  if (!r.hits.length) {
    box.innerHTML = `<p class="empty">${txt('help.matches_windows_stores_most_text_utf_16le')}</p>`;
    return;
  }
  const limit = r.truncated
    ? `<p class="empty">${esc(txt('ui.find.hit_limit', {
        n: r.hits.length.toLocaleString(),
        offset: '0x' + fmt.hex(r.complete_to, 8) }))}</p>`
    : '';
  box.innerHTML = limit + r.hits.map((h, i) => {
    const pre = esc(h.context.slice(0, h.match_at));
    const mid = esc(h.context.slice(h.match_at, h.match_at + h.length));
    const post = esc(h.context.slice(h.match_at + h.length));
    return `<div class="result" data-off="${h.offset}" data-part="${part ?? ''}"
      data-len="${h.length}" data-i="${i}">
      <div class="top"><span class="kind">${h.encoding}</span>
        <span class="off">0x${fmt.hex(h.offset, 8)}</span></div>
      <div class="sub">${pre}<mark>${mid}</mark>${post}</div></div>`;
  }).join('');
  bindResults(box, el => jumpTo(
    el.dataset.part === '' ? null : +el.dataset.part,
    +el.dataset.off, +el.dataset.len,
    (S.findHits[+el.dataset.i] || {}).evidence),
    el => rangeMenu({ offset: +el.dataset.off,
                      length: +(el.dataset.len || 1),
                      part: el.dataset.part === '' ? null : +el.dataset.part,
                      evidence: (S.findHits[+el.dataset.i] || {}).evidence,
                      label: txt('ui.search_hit') }));
  tabCount('find', r.hits.length);
}

// Finding nothing in a PDF says nothing of the words in it.
const asStored = () => `<p class="hint">${esc(txt('help.find.as_stored'))}</p>`;

async function doFileFind(part, terms, encodings, mode) {
  $('#btn-find').disabled = true;
  const scan = $('#f-scan').value;
  const t = await api.post('search/files', {
    part, terms, encodings, mode,
    regex: $('#find-regex').checked,
    case_sensitive: $('#find-case').checked,
    filters: currentFilters(),
    full: scan === 'full',
    scan_bytes: scan === 'full' ? null : +scan,
  });
  const r = await awaitTask(t, txt('ui.searching_files'), {
    modal: { title: txt('ui.searching_files'),
             detail: txt('help.reading_each_allocated_file_turn_deleted_entries') },
  });
  $('#btn-find').disabled = false;
  if (!r) return;
  if (r.error) return toast(r.error);

  S.fileHits = r.hits.map(stampExhibit);
  S.findHits = [];

  const notices = [];
  for (const [n, key] of [[r.unreadable, 'ui.find.unreadable'], [r.reused, 'ui.reused']]) {
    if (n) notices.push(`<div class="notice">${esc(txt(key, { count: fmt.count(n) }))}</div>`);
  }
  if (r.partial_files) {
    notices.push(`<div class="notice">${txt('ui.find.partly_read', {
      count: r.partial_files, n: r.partial_files.toLocaleString(),
      bytes: fmt.bytes(r.skipped_bytes) })}${r.partial_examples?.length
        ? '<br>e.g. ' + esc(r.partial_examples.slice(0, 3).join(', ')) : ''}</div>`);
  }
  if (r.partitions_skipped?.length) {
    notices.push(`<div class="notice">${txt('ui.find.not_searched', {
      count: r.partitions_skipped.length,
      volumes: r.partitions_skipped.map(
        p => esc(p.label || ('offset ' + p.part))).join(', ') })}</div>`);
  }
  if (mode !== 'name') notices.push(asStored());
  notices.unshift(damageHTML(damageSearched(part), true));
  const coverage = notices.join('');

  const where = r.partitions_searched?.length > 1
    ? `${r.partitions_searched.length} volumes` : null;

  if (!r.hits.length) {
    $('#find-results').innerHTML = coverage + `<p class="empty">${
      txt('ui.find.no_matches', { entries: r.entries.toLocaleString(),
        where: where ? ' across ' + where : '',
        searched: r.searched.toLocaleString(),
        bytes: fmt.bytes(r.bytes_read) })}</p>`;
    $('#find-actions').hidden = true;
    tabCount('find', 0);
    return;
  }
  renderFileHits(S.fileHits, part, `${r.hits.length} hits${
    where ? ' across ' + where : ''} · ${r.searched} files read`
    + ` · ${fmt.bytes(r.bytes_read)}${r.truncated ? ' · hit limit reached' : ''}`,
    coverage);
}

async function refreshIndexState() {
  const part = $('#find-scope').value === '' ? null : +$('#find-scope').value;
  const r = await ofChosen(api.get('index/status', { part }));
  if (!r || r.error) return;
  S.indexState = r;
  const el = $('#index-state');
  if (!r.available) {
    el.textContent = 'Index: unavailable (no FTS5)';
    $('#btn-index').disabled = true;
  } else if (r.built) {
    el.textContent = `Index: ${r.documents.toLocaleString()} documents`;
  } else {
    el.textContent = txt('ui.tree.index_state');
  }
  $('#btn-index-clear').hidden = !r.built;
  $('#btn-index').textContent = r.built
    ? txt('ui.rebuild_index') : txt('ui.tree.index');
}

async function buildIndex() {
  const t = await api.post('search/index',
                           { full: true, whole_disk: true });
  const r = await awaitTask(t, 'Indexing', { anyExhibit: true,
    modal: { title: txt('ui.indexing_whole_disk'),
             detail: txt('help.every_partition_plus_unallocated_space_gaps_runs') },
  });
  if (!r) return;
  if (r.error) return toast(r.error);
  await refreshIndexState();
  pollTasks();
  if (r.whole_disk) return reportDiskIndex(r);
  const pct = Math.round((r.coverage ?? 1) * 100);
  const parts = [
    txt('messages.indexed_indexed_content_files_content_pct', { indexed: r.indexed.toLocaleString(), with_content: r.with_content.toLocaleString(), pct: pct }),
    txt('ui.empty_entries_empty', { empty: r.skip.empty.toLocaleString() }),
    r.skip.unreadable ? `${r.skip.unreadable.toLocaleString()} unreadable` : null,
    r.skip.reused ? txt('ui.reused', { count: fmt.count(r.skip.reused) }) : null,
    r.walk_truncated ? txt('ui.walk_truncated_results_incomplete') : null,
  ].filter(Boolean);
  toast(parts.join(' · ') + '.');
  if (r.walk_truncated) {
    toast(txt('messages.toast.filesystem_walk_hit_limit_index_does_cover'));
  }
}

function reportDiskIndex(r) {
  const fromFiles = r.filesystems.reduce((n, f) => n + (f.indexed || 0), 0);
  const fromRaw = r.regions.reduce((n, x) => n + (x.documents || 0), 0);
  const skipped = r.regions.reduce((n, x) => n + (x.skipped_high_entropy || 0), 0);
  const zeroed = r.regions.reduce((n, x) => n + (x.skipped_zeroed || 0), 0);
  const bits = [
    `${r.documents.toLocaleString()} documents`,
    txt('messages.fromfiles_files_fromraw_raw_regions', { fromFiles: fromFiles.toLocaleString(), fromRaw: fromRaw.toLocaleString() }),
    txt('ui.coverage_media_covered', { coverage: Math.round(r.coverage * 100) }),
    zeroed ? `${fmt.bytes(zeroed)} zeroed` : null,
    skipped ? txt('ui.skipped_skipped_encrypted_compressed', { skipped: fmt.bytes(skipped) }) : null,
  ].filter(Boolean);
  toast(bits.join(' · ') + '.');
  (r.findings || []).forEach(f => toast(f));
}

async function doIndexedFind(part, terms) {
  const r = await api.post('search/indexed', { part, terms, limit: 1000 });
  if (r.error) return toast(r.error);
  S.fileHits = r.hits.map(stampExhibit);
  S.findHits = [];

  noteDamage(r.damage);
  const cov = r.coverage || {};
  const note = damageHTML(damageSearched(part), true) + (!cov.summary ? '' :
    `<div class="notice${cov.complete ? ' ok' : ''}">${esc(cov.summary)}${
      cov.complete || cov.swept_raw ? '' :
      ` <button class="ghost" id="btn-sweep-now">Build index of whole disk</button>`
    }</div>`) + asStored();

  if (!r.hits.length) {
    $('#find-results').innerHTML = note + `<p class="empty">${txt('help.matches_terms_indexed_documents_indexed_documents', { terms: esc(terms.join(', ')), indexed_documents: (r.indexed_documents || 0).toLocaleString() })}</p>`;
    $('#find-actions').hidden = true;
    tabCount('find', 0);
  } else {
    renderFileHits(S.fileHits, part, `${r.hits.length} hits from ${
      r.indexed_documents.toLocaleString()} indexed documents${
      r.truncated ? ' · truncated' : ''}`, note);
  }

  const sweep = $('#btn-sweep-now');
  if (sweep) sweep.addEventListener('click', buildIndex);
}

async function loadSavedSearches() {
  const r = await api.get('searches');
  S.savedSearches = r.searches || [];
  $('#saved-count').textContent = S.savedSearches.length || '';
  const box = $('#saved-list');
  if (!S.savedSearches.length) {
    box.innerHTML = `<p class="empty">${txt('ui.none_saved')}</p>`;
    return;
  }
  box.innerHTML = S.savedSearches.map(s => `
    <div class="saved" data-id="${s.id}">
      <span class="nm">${esc(s.name)}</span>
      <span class="ct">${s.hit_count}</span>
      <button class="x" data-del="${s.id}" aria-label="${txt('ui.searches.delete')}">×</button>
    </div>`).join('');
  $$('#saved-list .saved .nm').forEach(el => el.addEventListener('click', () =>
    openSavedSearch(+el.parentElement.dataset.id)));
  $$('#saved-list [data-del]').forEach(el => el.addEventListener('click', async ev => {
    ev.stopPropagation();
    await api.post('search/delete', { id: +el.dataset.del });
    loadSavedSearches();
  }));
}

async function openSavedSearch(id) {
  const r = await api.get('search/saved', { id });
  if (r.error) return toast(r.error);
  const part = r.part;
  const hits = r.hits.map(h => ({
    evidence: h.evidence_id ?? r.evidence_id ?? undefined,
    part: h.part ?? r.part, snap: h.snap, snap_name: h.snap_name,
    kind: h.kind || undefined, raw: !!h.raw, offset: h.offset,
    more_in_file: h.more_in_file, name: h.name, path: h.path, size: h.size, deleted: !!h.deleted,
    is_dir: !!h.is_dir, modified: h.modified, where: h.where_found,
    term: h.term, context: h.context, file_offset: h.file_offset,
    node: h.node, entry: null, came_from: h.came_from,
  }));
  S.fileHits = hits.map(stampExhibit);
  renderFileHits(S.fileHits, part, `saved "${r.name}" · ${hits.length} hits · ${
    fmt.time(r.created_at)}${r.summary ? ' · ' + r.summary : ''}`);
  $('#find-actions').hidden = true;
}

async function saveCurrentSearch() {
  if (!S.fileHits?.length) return toast(txt('messages.toast.nothing_save'));
  const name = prompt(txt('ui.name_result_set'),
                      $('#find-terms').value.slice(0, 40));
  if (!name) return;
  const r = await api.post('search/save', {
    name,
    part: S.lastSearchPart,
    query: { terms: $('#find-terms').value, mode: $('#find-mode').value },
    hits: S.fileHits,
    summary: fileHitsShown && fileHitsShown.headline,
  });
  if (r.error) return toast(r.error);
  await loadSavedSearches();
  toast(txt('messages.toast.saved_name', { name: name }), 'action');
}

// What the list of hits was drawn from, to draw it again or to keep it.
let fileHitsShown = null;

function renderFileHits(hits, part, headline, prefix = '') {
  fileHitsShown = { part, headline, prefix };
  const box = $('#find-results');
  $('#find-actions').hidden = !hits.length;
  if (!hits.length) {
    box.innerHTML = prefix + `<p class="empty">${txt('ui.render_file_hits.no_matches')}</p>`;
    tabCount('find', 0);
    return;
  }
  box.innerHTML = prefix + `<div class="results-head">${esc(headline)}</div>` +
    rowsApart(hits, h => h.deleted || h.raw, (h, i) => `
      <div class="result ${h.match_kind ? 'match-' + h.match_kind : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(
            h.kind === 'usn' ? 'change journal'
            : h.raw ? h.kind : (h.where || 'hit'))}${
            h.kind === 'usn'
              ? (h.deleted ? ' · not in the MFT' : ' · still on the volume')
              : (h.deleted && !h.raw ? ' · deleted' : '')}</span>
          <span class="off">${h.raw && h.offset != null
            ? '0x' + fmt.hex(h.offset, 6)
            : h.file_offset != null
            ? '+0x' + fmt.hex(h.file_offset, 6) : ''}</span>
        </div>
        <div class="name ${h.deleted ? 'is-del' : ''}">${esc(h.name || '')}${
          h.match_kind ? ` <span class="hash-flag ${esc(h.match_kind)}">${
            esc(h.match_kind.replace('_', ' '))}</span>` : ''}</div>
        <div class="path">${nameIfSeveral(h.evidence)
          ? esc(nameIfSeveral(h.evidence)) + ' · ' : ''}${esc(h.path || '')}</div>
        <div class="sub">${esc(h.context || '')}</div>
        <div class="meta">${fmt.bytes(h.size)} · ${fmt.time(h.modified)}${
          h.more_in_file ? ` · ${h.more_in_file} more in this file` : ''}</div>
        ${cameFrom(h)}
      </div>`, { words: 'ui.apart.hits' });
  bindResults(box, el => openHit(hits[+el.dataset.i], part),
    el => {
      const h = hits[+el.dataset.i];
      const p = h && h.entry && inSnapshot(
        partIn(h.evidence, h.part != null && h.part !== ''
          ? Number(h.part) : partOffset(part)), h);
      return p ? entryMenu(h.entry, p) : null;
    });
  tabCount('find', hits.length);
}

async function openHit(h, part) {
  if (!h) return;
  if (h.kind === 'usn' && h.deleted) {
    return toast(txt('help.name_survives_only_change_journal_file_open', { name: h.name, there: h.context || 'recorded there' }));
  }
  const key = h.part != null && h.part !== '' ? Number(h.part) : part;
  if (h.raw && h.offset != null) {
    return jumpTo(key, Math.max(0, h.offset - key), h.size || 512,
                  h.evidence);
  }
  const p = inSnapshot(partIn(h.evidence, key), h);
  if (!p) return toast(txt('messages.toast.partition_evidence'));
  if (h.entry) return showEntry(h.entry, p);
  const entry = await entryOf({ name: h.name, path: h.path, size: h.size,
                                is_dir: !!h.is_dir, deleted: !!h.deleted,
                                modified: h.modified, node: h.node }, p);
  if (entry) showEntry(entry, p);
}

async function doHash() {
  const partVal = $('#hash-scope').value;
  if (partVal === '') return toast(txt('messages.toast.hashing_needs_partition'));
  return hashScope({ offset: +partVal }, 'all', null);
}

async function hashScope(part, scope, entry, label) {
  const t = await api.post('hash', {
    part: partOffset(part), scope, entry, snap: snapParam(part),
    filters: null,
  }, ownerOf(part));
  const r = await awaitTask(t, label ? `Hashing ${label}` : 'Hashing', {
    modal: { title: label ? `Hashing ${label}` : txt('ui.hashing_files'),
             detail: txt('help.md5_sha_1_sha_256_single_pass') },
  });
  if (!r) return;
  S.hashRows = r.rows;
  await loadHashMap(part, true);
  if (snapParam(part) != null) {
    for (const h of r.rows) hashMap.map[h.node] = h;
  }
  if (dirView.entries.length) renderDirView();
  renderHashes(r, part);
  await loadHashSets();

  const showing = inspecting.entry;
  if (showing && !showing.is_dir && snapParam(part) == null
      && hashOf(showing)) {
    showEntry(showing, inspecting.part, inspecting.from);
  }
}

function hashFailures(r) {
  const failed = r.failures || [];
  if (!r.failed && !r.reused) return '';
  return (r.failed ? `<div class="results-head">${esc(txt('ui.hash.failed', {
      n: r.failed.toLocaleString() }))}</div>` : '') +
    (r.reused ? `<div class="results-head">${esc(txt('ui.reused', {
      count: fmt.count(r.reused) }))}</div>` : '') +
    failed.map(f => `
      <div class="result hash-failed">
        <div class="top"><span class="kind">not hashed</span>
          <span class="off">${fmt.bytes(f.size)}</span></div>
        <div class="name">${esc(f.name || '')}</div>
        <div class="path">${esc(f.path || '')}</div>
        <div class="sub">${esc(f.error || '')}</div>
      </div>`).join('');
}

function renderHashes(r, part) {
  const box = $('#hash-results');
  const rows = r.rows || [];
  if (!rows.length) {
    box.innerHTML = hashFailures(r)
      || `<p class="empty">${txt('ui.nothing_hashed')}</p>`;
    tabCount('hash', 0);
    return;
  }
  const mc = r.match_counts || {};
  const summary = [
    `${r.hashed.toLocaleString()} files`,
    mc.known_bad ? txt('ui.known_bad_known_bad', { known_bad: mc.known_bad }) : null,
    mc.known_good ? txt('ui.known_good_known_good', { known_good: mc.known_good }) : null,
    mc.notable ? `${mc.notable} notable` : null,
    r.failed ? txt('ui.hash.failed_short', { n: r.failed.toLocaleString() }) : null,
    r.truncated ? txt('ui.list_truncated') : null,
  ].filter(Boolean).join(' · ');

  const apart = snapParam(part) == null ? ''
    : `<div class="notice">${esc(txt('ui.snaps.hashes',
        { name: snapNamed(part) }))}</div>`;
  box.innerHTML = hashFailures(r) + apart
    + `<div class="results-head">${summary}</div>` +
    rowsApart(rows, h => h.deleted, (h, i) => `
      <div class="result ${h.match_kind ? 'match-' + h.match_kind : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${h.match_kind
            ? esc(h.match_kind.replace('_', ' ')) : 'hashed'}${
            h.partial || h.not_kept ? ' · partial' : ''}</span>
          <span class="off">${fmt.bytes(h.size)}</span>
        </div>
        <div class="name ${h.deleted ? 'is-del' : ''}">${esc(h.name || '')}</div>
        <div class="path">${esc(h.path || '')}</div>
        <div class="sub mono">${esc((h.md5 || '').slice(0, 32))}</div>
        ${h.matches ? `<div class="meta">in ${h.matches.map(m =>
          esc(m.set)).join(', ')}</div>` : ''}
        ${cameFrom(h)}
      </div>`);
  bindResults(box, el => {
    const h = rows[+el.dataset.i];
    openHit({ ...h, snap: snapParam(part), snap_name: snapNamed(part) },
            partOffset(part));
  });
  tabCount('hash', r.hashed);
}

async function doDuplicates() {
  const box = $('#hash-results');
  box.innerHTML = `<p class="empty">${txt('ui.preview_entry.reading')}</p>`;
  const r = await ofChosen(api.get('hashes/duplicates'));
  if (r) renderDuplicates(r);
}

// A comparison that failed has not found that there is nothing.
function failedHashes(r) {
  if (!r.error) return false;
  $('#hash-results').innerHTML = `<p class="empty">${esc(r.error)}</p>`;
  tabCount('hash', null);
  return true;
}

function renderDuplicates(r) {
  if (failedHashes(r)) return;
  const box = $('#hash-results');
  const groups = r.groups || [];
  if (!groups.length) {
    box.innerHTML = `<p class="empty">${txt('ui.render_duplicates.none_found')}</p>`;
    tabCount('hash', 0);
    return;
  }
  const totalFiles = groups.reduce((n, g) => n + g.items.length, 0);
  const summary = txt('ui.render_duplicates.summary',
    { sets: groups.length, files: totalFiles });
  box.innerHTML = `<div class="results-head">${esc(summary)}</div>` +
    groups.map(g => `
      <div class="result">
        <div class="top">
          <span class="kind">${txt('ui.render_duplicates.copies',
            { count: g.items.length })}</span>
          <span class="off">${fmt.bytes(g.items[0].size)}</span>
        </div>
        <div class="sub mono">${esc(g.sha256.slice(0, 32))}</div>
        ${g.items.map(it => `<div class="path">${
          esc(it.exhibit || '?')} — ${esc(it.path || it.name || '')}${
          it.deleted ? ' <span class="mis">deleted</span>' : ''}</div>`).join('')}
      </div>`).join('');
  tabCount('hash', totalFiles);
}

async function doSimilar() {
  const box = $('#hash-results');
  box.innerHTML = `<p class="empty">${txt('ui.preview_entry.reading')}</p>`;
  const t = await api.post('hashes/similar');
  const r = await awaitTask(t, txt('ui.similar.comparing'), { modal: {
    title: txt('ui.similar.comparing'), detail: txt('help.similar') } });
  if (r) renderSimilar(r);
  else if (S.activeId === t.asked) box.innerHTML =
    `<p class="empty">${esc(taskFailure)}</p>`;
}

function renderSimilar(r) {
  if (failedHashes(r)) return;
  const box = $('#hash-results');
  const pairs = r.pairs || [];
  if (!pairs.length) {
    box.innerHTML = `<p class="empty">${txt('ui.render_similar.none_found')}</p>`;
    tabCount('hash', 0);
    return;
  }
  const summary = txt('ui.render_similar.summary', { pairs: r.total ?? pairs.length });
  box.innerHTML = `<div class="results-head">${esc(summary)}</div>` +
    listCut(pairs.length, r.total ?? pairs.length) +
    pairs.map(p => `
      <div class="result">
        <div class="top">
          <span class="kind">${esc(txt('ui.render_similar.score',
            { score: p.score }))}</span>
          <span class="off">${fmt.bytes(p.a.size)}</span>
        </div>
        <div class="path">${esc(p.a.exhibit || '?')} — ${
          esc(p.a.path || p.a.name || '')}${p.a.deleted
            ? ' <span class="mis">deleted</span>' : ''}</div>
        <div class="path">${esc(p.b.exhibit || '?')} — ${
          esc(p.b.path || p.b.name || '')}${p.b.deleted
            ? ' <span class="mis">deleted</span>' : ''}</div>
      </div>`).join('');
  tabCount('hash', pairs.length);
}

async function loadHashSets() {
  const r = await api.get('hashsets');
  S.hashSets = r.sets || [];
  $('#hashset-count').textContent = S.hashSets.length || '';
  const box = $('#hashset-list');
  box.innerHTML = S.hashSets.length ? S.hashSets.map(h => `
    <div class="saved" data-id="${h.id}">
      <span class="nm">${esc(h.name)}<em class="kind ${esc(h.kind)}">${
        esc((h.kind || '').replace('_', ' '))}</em></span>
      <span class="ct">${h.entries.toLocaleString()}</span>
      <button class="x" data-del="${h.id}" aria-label="${txt('ui.hashsets.remove')}">×</button>
    </div>`).join('') : `<p class="empty">${txt('ui.hash_sets_imported')}</p>`;
  $$('#hashset-list [data-del]').forEach(el => el.addEventListener('click', async () => {
    await api.post('hashset/delete', { id: +el.dataset.del });
    loadHashSets();
  }));
}

let artMode = 'recyclebin';

const artCache = new Map();
const artKey = (mode, part) => `${mode}:${part}`;

// Draws the artefact list on screen again, as when the display zone changes.
const artRedraw = () => {
  if (listView) return showList();
  if (artPick) return showArtPick(+$('#art-scope').value);
};

const ART_RENDER = {
  vss: renderVss, browser: renderBrowser, appcompat: renderAppcompat,
  prefetch: renderPrefetch, shellbags: renderShellbags, mail: renderMail,
  evtx: renderEvents,
  leveldb: renderLevelDbSweep, lnk: renderLnk, recyclebin: renderRecycleBin,
  wallets: renderWallets,
  tasks: renderTasks, srum: renderSrum, winsearch: renderWinsearch,
  bam: renderBam, access: renderAccess, powershell: renderPowershell,
  defender: renderDefender,
  linuxlogs: renderLinuxLogs, logins: renderLogins,
  commands: renderCommands,
  messages: renderMessages, appusage: renderAppUsage,
  autostart: renderAutostart,
  snapshots: renderSnapshots,
};

const ART_ORDER = ['recyclebin', 'lnk', 'browser', 'appcompat', 'prefetch',
                   'tasks', 'srum', 'winsearch', 'bam', 'access',
                   'powershell', 'defender', 'appusage', 'autostart',
                   'messages', 'evtx', 'linuxlogs', 'logins', 'commands', 'usn', 'logfile', 'shellbags', 'mail', 'leveldb', 'vss', 'snapshots',
                   'wallets'];
const ART_LABEL = {
  recyclebin: 'Recycle Bin', lnk: 'Shortcuts', browser: 'Browsing',
  appcompat: 'Programs', prefetch: 'Execution', evtx: txt('ui.tree.events'),
  usn: txt('ui.change_journal'), logfile: txt('ui.tree.logfile'),
  shellbags: 'Folders', mail: 'Mail', leveldb: 'LevelDB',
  vss: txt('ui.tree.shadow_copies'), snapshots: txt('ui.tree.apfs_snapshots'),
  wallets: 'Crypto', tasks: txt('ui.tree.tasks'), srum: txt('ui.tree.srum'),
  winsearch: txt('ui.tree.winsearch'), bam: txt('ui.tree.bam'),
  access: txt('ui.tree.access'), powershell: txt('ui.tree.powershell'),
  defender: txt('ui.tree.defender'),
  linuxlogs: txt('ui.tree.linuxlogs'), logins: txt('ui.tree.logins'),
  commands: txt('ui.tree.commands'),
  messages: txt('ui.tree.messages'), appusage: txt('ui.tree.appusage'),
  autostart: txt('ui.tree.autostart'),
};

let artPick = null;

// The rows of a list as a table, to choose the ones for the report. Every
// list has it, made by the engine from what triagelists.py says of the list.
let listView = null;
const LIST_PAGE = 200;
const LIST_SECTION = { History: 'history', Recovered: 'history',
                       Downloads: 'downloads', Cookies: 'cookies',
                       Cache: 'cache' };

function setArtPick(mode) {
  listView = null;
  artPick = { mode, product: null, kind: null };
  renderArtTree();
}

function paintArtBar() {
  const bar = $('#art-bar');
  const part = $('#art-scope')?.value;
  bar.hidden = !artPick || part === '' || part == null
    || $('#art-results').hidden;
  if (bar.hidden) return;
  const { mode, product, kind } = artPick;
  bar.innerHTML = `
    <button class="ghost" id="list-open">${esc(txt(listView
      ? 'ui.lists.back' : 'ui.lists.choose'))}</button>
    ${S.readOnly ? '' : `<a class="ghost" id="list-export"
      download="${esc(mode)}-${esc(part)}.zip"
      title="${esc(txt('tooltips.lists.export'))}"
      href="/api/lists/export?part=${encodeURIComponent(part)}&kind=${
        encodeURIComponent(mode)}&exhibit=${
        encodeURIComponent(S.activeId ?? '')}">${esc(txt('ui.lists.export'))}</a>`}`;
  $('#list-open').addEventListener('click', () => {
    if (listView) {
      listView = null;
      paintArtBar();
      return showArtPick(+part);
    }
    listView = { kind: mode, part: +part, from: 0, q: product || '',
                 section: LIST_SECTION[kind] || '', chosen: false };
    paintArtBar();
    showList();
  });
}

async function showList() {
  const v = listView;
  const r = await api.get('lists/rows', {
    part: v.part, kind: v.kind, section: v.section, from: v.from,
    limit: LIST_PAGE, q: v.q || undefined, chosen: v.chosen ? 1 : undefined });
  if (listView !== v) return;
  if (r.error) return toast(r.error);
  v.section = r.section;
  const box = $('#art-results');
  const typing = document.activeElement?.id === 'list-q';
  const to = r.from + r.rows.length;
  // A column with nothing in it on this page only takes up room.
  const cols = v.chosen ? [] : r.columns.filter(c =>
    r.rows.some(x => x.values[c.key] != null));
  const cell = (kind, val) => val == null ? ''
    : kind === 'time' ? val.map(t => esc(fmt.time(t))).join('<br>')
    : kind === 'bytes' && !isNaN(val) ? esc(`${Number(val).toLocaleString()} B`)
    : escText(val);
  const from = x => `${x.source ? `<button class="ghost" data-open="${
    esc(x.key)}"${x.entry ? '' : ' disabled'}>${esc(x.source)}</button>` : ''}${
    x.record == null ? '' : ` ${esc(x.record)}`}`;
  const tick = (x, on) => `<td><input type="checkbox" data-key="${esc(x.key)}"
    aria-label="${esc(txt('ui.lists.in_report'))}" ${on ? 'checked' : ''}></td>`;
  const head = v.chosen
    ? [txt('ui.lists.part'), txt('ui.lists.says'), txt('ui.lists.source'),
       txt('ui.lists.chosen_by')]
    : cols.map(c => c.label).concat(txt('ui.lists.source'));
  const line = x => v.chosen ? `<tr>${tick(x, true)}
      <td>${esc(x.label)}</td>
      <td><div class="list-cell">${x.cells.map(([label, kind, val]) =>
        `${esc(label)}: ${cell(kind, val)}`).join('<br>')}</div></td>
      <td>${esc(x.source || '')} ${esc(x.record || '')}</td>
      <td>${esc(x.examiner || '')}<br>${esc(fmt.time(x.chosen_at))}</td></tr>`
    : `<tr>${tick(x, x.chosen)}${cols.map(c =>
        `<td><div class="list-cell">${cell(c.kind, x.values[c.key])}</div></td>`)
        .join('')}<td>${from(x)}</td></tr>`;
  // The server gives the deleted and recovered rows after the others.
  const gone = v.chosen ? 0 : r.gone;
  const apartHead = (what, n) => `<tr class="is-apart"><td colspan="${
    head.length + 1}">${esc(txt(`ui.apart.${what}`,
    { [what]: fmt.count(n) }))}</td></tr>`;
  const body = r.rows.map((x, i) => (!gone ? ''
    : !i && !x.deleted ? apartHead('live', r.total - gone)
      : x.deleted && (!i || !r.rows[i - 1].deleted) ? apartHead('gone', gone)
        : '') + line(x)).join('');
  box.innerHTML = `<div class="list-view">
    <div class="results-head">${esc(r.name)} · ${esc(txt('ui.lists.read_at',
      { when: fmt.time(r.read_at) }))}</div>
    <p class="hint">${esc(txt('ui.lists.what'))}</p>
    ${r.notes.length ? `<details class="notice"><summary>${
      esc(txt('ui.lists.limits'))}</summary>${
      r.notes.map(n => `<div>${esc(n)}</div>`).join('')}</details>` : ''}
    <div class="runbar">
      ${v.chosen || r.sections.length < 2 ? '' : `<select id="list-section">${
        r.sections.map(s => `<option value="${esc(s.name)}"${
          s.name === r.section ? ' selected' : ''}>${esc(s.label)} (${
          s.count.toLocaleString()})</option>`).join('')}</select>`}
      ${v.chosen ? '' : `<input type="text" id="list-q" class="dv-filter"
        placeholder="${esc(txt('ui.lists.filter'))}" value="${esc(v.q)}">
      <button class="ghost" id="list-all"${r.total ? '' : ' disabled'}>${
        esc(txt('ui.lists.add_all', { n: r.total.toLocaleString() }))}</button>`}
      <button class="ghost" id="list-chosen">${esc(v.chosen
        ? txt('ui.lists.every_row')
        : txt('ui.lists.chosen', { n: r.chosen.toLocaleString() }))}</button>
      ${v.chosen && r.total ? `<button class="ghost" id="list-none">${
        esc(txt('ui.lists.remove_all'))}</button>` : ''}
    </div>
    ${!r.rows.length ? `<p class="empty">${esc(txt(v.chosen
        ? 'ui.lists.none_chosen' : 'ui.lists.none'))}</p>` : `
    <table class="dv-list list-rows"><thead><tr>
      <th>${esc(txt('ui.lists.in_report'))}</th>${
        head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead>
      <tbody>${body}</tbody></table>
    <div class="actions">
      <button class="ghost" id="list-prev"${r.from ? '' : ' disabled'}>${
        esc(txt('ui.lists.previous'))}</button>
      <span class="hint">${esc(txt('ui.lists.page', {
        from: (r.from + 1).toLocaleString(), to: to.toLocaleString(),
        n: r.total.toLocaleString() }))}</span>
      <button class="ghost" id="list-next"${to < r.total ? '' : ' disabled'}>${
        esc(txt('ui.lists.next'))}</button>
    </div>`}</div>`;

  const go = more => { Object.assign(v, more); showList(); };
  const on = (id, event, fn) => $(id)?.addEventListener(event, fn);
  const send = async what => {
    const got = await api.post('lists/report',
                               { part: v.part, kind: v.kind, ...what });
    if (got.error) toast(got.error);
    else if (listView === v && !v.chosen) {
      $('#list-chosen').textContent = txt('ui.lists.chosen',
                                          { n: got.chosen.toLocaleString() });
    }
    return !got.error;
  };
  on('#list-section', 'change', e => go({ section: e.target.value, from: 0 }));
  on('#list-prev', 'click', () => go({ from: Math.max(0, r.from - LIST_PAGE) }));
  on('#list-next', 'click', () => go({ from: to }));
  on('#list-chosen', 'click', () => go({ chosen: !v.chosen, from: 0 }));
  on('#list-all', 'click', async () => {
    if (await send({ on: true, section: r.section, all: true, q: v.q })) go({});
  });
  on('#list-none', 'click', async () => {
    if (await send({ on: false })) go({ from: 0 });
  });
  const q = $('#list-q');
  if (q) {
    let wait;
    q.addEventListener('input', () => {
      clearTimeout(wait);
      wait = setTimeout(() => go({ q: q.value, from: 0 }), 250);
    });
    if (typing) {
      q.focus();
      q.setSelectionRange(q.value.length, q.value.length);
    }
  }
  const at = new Map(r.rows.map(x => [x.key, x]));
  $$('[data-key]', box).forEach(c => c.addEventListener('change', async () => {
    const x = at.get(c.dataset.key);
    const ok = await send(c.checked
      ? { on: true, section: r.section, rows: [[x.at, x.key]] }
      : { on: false, keys: [x.key] });
    if (!ok) c.checked = !c.checked;
    else if (v.chosen && listView === v) go({});
  }));
  $$('[data-open]', box).forEach(b => b.addEventListener('click', () => {
    const p = partIn(null, v.part);
    if (p) showEntry(at.get(b.dataset.open).entry, p);
  }));
}

function artCount(mode, r) {
  if (!r || r === true) return null;
  if (mode === 'wallets') {
    return (r.phrases || []).length + (r.files || []).length
         + (r.address_count || 0);
  }
  if (mode === 'browser') {
    return (r.history || []).length + (r.downloads || []).length
         + (r.cookies || []).length + (r.cache || []).length;
  }
  if (mode === 'lnk') {
    return (r.items || []).length + (r.jumplists || []).reduce(
      (n, l) => n + (l.entries || []).length, 0);
  }
  for (const k of ['items', 'events', 'entries', 'rows', 'hits', 'programs', 'bags',
                   'messages', 'stores', 'copies', 'files']) {
    if (Array.isArray(r[k])) return r[k].length;
  }
  return Array.isArray(r) ? r.length : null;
}

function browserBranches(r) {
  const by = new Map();
  const add = (product, kind, n) => {
    const p = product || txt('ui.unidentified_profile');
    if (!by.has(p)) by.set(p, {});
    by.get(p)[kind] = (by.get(p)[kind] || 0) + n;
  };
  for (const h of r.history || []) add(h.product, h.deleted ? 'Recovered' : 'History', 1);
  for (const d of r.downloads || []) add(d.product, 'Downloads', 1);
  for (const c of r.cookies || []) add(c.product, 'Cookies', 1);
  for (const c of r.cache || []) add(c.product, 'Cache', 1);
  return [...by.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

async function loadSavedArtefacts() {
  loadPlugins();
  const r = await ofChosen(api.get('artefacts').catch(() => null));
  if (!r || r.error) return;
  for (const [key, rec] of Object.entries(r.items || {})) {
    artCache.set(key, rec.payload);
  }
  renderArtTree();
  if (r.dropped && r.dropped.length) {
    const names = [...new Set(r.dropped.map(d => ART_LABEL[d.kind] || d.kind))];
    toast(txt('messages.artefacts.dropped',
              { names: names.join(', '), count: names.length }));
  }
}

function renderArtTree() {
  const box = $('#art-tree');
  if (!box) return;
  if (!artPick || (listView && listView.kind !== artPick.mode)) listView = null;
  paintArtBar();
  const partVal = $('#art-scope')?.value;
  if (partVal === '' || partVal == null) { box.innerHTML = ''; return; }
  const part = +partVal;

  const rows = [];
  for (const mode of ART_ORDER) {
    const r = artCache.get(artKey(mode, part));
    if (r === undefined) continue;
    const n = artCount(mode, r);
    const on = artPick && artPick.mode === mode && !artPick.product;
    rows.push(`<div class="at-row at-top ${on ? 'is-on' : ''}"
      data-mode="${mode}">${esc(ART_LABEL[mode] || mode)}${
      n == null ? '' : `<span class="at-n">${n.toLocaleString()}</span>`}</div>`);
    if (mode !== 'browser' || r === true) continue;
    for (const [product, kinds] of browserBranches(r)) {
      rows.push(`<div class="at-row at-mid" data-mode="browser"
        data-product="${esc(product)}">${esc(product)}</div>`);
      for (const [kind, count] of Object.entries(kinds).sort()) {
        const sel = artPick && artPick.mode === 'browser'
                 && artPick.product === product && artPick.kind === kind;
        rows.push(`<div class="at-row at-leaf ${sel ? 'is-on' : ''}"
          data-mode="browser" data-product="${esc(product)}" data-kind="${esc(kind)}"
          >${esc(kind)}<span class="at-n">${count.toLocaleString()}</span></div>`);
      }
    }
  }

  box.innerHTML = rows.length ? rows.join('')
    : `<p class="empty">${txt('ui.nothing_read_yet_pick_artefact_press_examine')}</p>`;
  $$('#art-tree .at-row').forEach(el => el.addEventListener('click', () => {
    listView = null;
    artPick = { mode: el.dataset.mode, product: el.dataset.product || null,
                kind: el.dataset.kind || null };
    renderArtTree();
    showArtPick(part);
  }));
}

function showArtPick(part) {
  if (!artPick) return;
  const r = artCache.get(artKey(artPick.mode, part));
  if (r === undefined) return;
  $('#triage-results').hidden = true;
  $('#art-results').hidden = false;
  paintArtBar();
  if (artPick.mode === 'browser' && artPick.product) {
    return renderBrowserSlice(r, part, artPick.product, artPick.kind);
  }
  if (artPick.mode === 'usn') {
    usnPage = 0; usnQuery = ''; usnReason = '';
    return loadUsn(part);
  }
  if (artPick.mode === 'logfile') {
    logPage = 0; logQuery = ''; logOp = '';
    return loadLogfile(part);
  }
  const draw = ART_RENDER[artPick.mode];
  if (draw) draw(r, part);
}

function renderBrowserSlice(r, part, product, kind) {
  const wanted = h => (h.product || txt('ui.unidentified_profile')) === product;
  const hist = (r.history || []).filter(wanted);
  const dl = (r.downloads || []).filter(wanted);
  const ck = (r.cookies || []).filter(wanted);
  const ca = (r.cache || []).filter(wanted);
  let items, what;
  if (kind === 'Cookies') {
    return drawCookieList($('#art-results'), ck, product);
  }
  if (kind === 'Cache') {
    return drawCacheList($('#art-results'), ca, product);
  }
  if (kind === 'Downloads') {
    items = dl;
    what = txt('ui.browser.downloads', { count: dl.length });
  }
  else if (kind === 'Recovered') {
    items = hist.filter(h => h.deleted);
    what = txt('ui.browser.recovered_urls', { count: items.length });
  } else if (kind === 'History') {
    items = hist.filter(h => !h.deleted);
    what = txt('ui.browser.history_entries', { count: items.length });
  } else { items = hist.concat(dl); what = 'entries'; }
  drawBrowserList($('#art-results'), items, product, what, kind === 'Downloads');
}

const BROWSER_ROWS = 5000;

function drawCookieList(box, items, product) {
  if (!items.length) {
    box.innerHTML = `<p class="empty">${txt('ui.cookies_product', { product: esc(product) })}</p>`;
    return;
  }
  const enc = items.filter(c => c.encrypted).length;
  box.innerHTML = `<div class="results-head">${esc(product)} · ${
      txt('ui.browser.cookies_from_hosts', {
        count: items.length,
        hosts: new Set(items.map(c => c.host)).size.toLocaleString() })}${
      enc ? ' · ' + txt('ui.browser.values_encrypted', { count: enc })
          : ''}</div>${listCut(BROWSER_ROWS, items.length)}
    <table class="dv-list">
      <thead><tr><th>${txt('ui.draw_cookie_list.host')}</th><th>${txt('ui.render_registry.name')}</th><th>${txt('ui.draw_cookie_list.path')}</th>
        <th>${txt('ui.draw_cookie_list.created')}</th><th>${txt('ui.last_reached')}</th><th>${txt('ui.draw_cookie_list.expires')}</th><th>${txt('ui.draw_cookie_list.flags')}</th><th>${txt('ui.kv.came_from')}</th></tr></thead>
      <tbody>${rowsApart(items, c => c.deleted, c => `
        <tr>
          <td class="nm">${esc(c.host || '')}</td>
          <td>${esc(c.name || '')}</td>
          <td class="ty2">${esc(c.path || '')}</td>
          <td class="dt">${fmt.time(c.created_at)}</td>
          <td class="dt">${fmt.time(c.last_access)}</td>
          <td class="dt">${fmt.time(c.expires_at)}</td>
          <td class="ty2">${[c.secure && 'secure', c.http_only && 'httpOnly',
                             c.encrypted && 'encrypted value',
                             c.deleted && c.note]
                            .filter(Boolean).join(', ')}</td>
          <td class="ty2">${esc(c.db || '')}</td>
        </tr>`, { most: BROWSER_ROWS, wrap: x =>
          `<tr class="is-apart"><td colspan="8">${x}</td></tr>` })}</tbody></table>`;
}

function drawBrowserList(box, items, product, what, asDownloads) {
  if (!items.length) {
    box.innerHTML = `<p class="empty">${txt('ui.artefacts.none_for', {
      what: what, product: esc(product) })}</p>`;
    return;
  }
  box.innerHTML = `<div class="results-head">${esc(product)} · ${
      items.length.toLocaleString()} ${what}</div>` +
    (items.some(h => h.deleted && h.page) ? `<div class="notice">${
      txt('help.recovered_browser_rows')}</div>` : '') +
    listCut(BROWSER_ROWS, items.length) +
    rowsApart(items, h => h.deleted, (h, i) => asDownloads ? `
      <div class="result" data-i="${i}">
        <div class="top">
          <span class="kind">${txt('ui.draw_browser_list.download')}</span>
          <span class="off">${h.total_bytes ? fmt.bytes(h.total_bytes) : ''}</span>
        </div>
        <div class="name">${esc(h.target || h.url || '')}</div>
        <div class="path">${esc(h.url || '')}</div>
        <div class="meta">${h.started_at ? fmt.time(h.started_at) : 'no timestamp'}${
          h.finished_at ? ' · ' + txt('ui.browser.download_ended',
                                       { when: fmt.time(h.finished_at) }) : ''}${
          h.state ? ' · ' + esc(String(h.state)) : ''}${
          h.note ? ' · ' + esc(h.note) : ''}</div>
        ${dbOf(h)}
      </div>` : `
      <div class="result ${h.deleted ? 'match-notable' : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(h.source || '')}${h.deleted ? ' · recovered' : ''}</span>
          <span class="off">${esc(h.transition || '')}</span>
        </div>
        <div class="name">${esc(h.title || h.url || '')}</div>
        <div class="path">${esc(h.url || '')}</div>
        <div class="meta">${h.visited_at ? fmt.time(h.visited_at) : 'no timestamp'}${
          h.visit_count ? ' · ' + h.visit_count + ' visits' : ''}${
          h.note ? ' · ' + esc(h.note) : ''}</div>
        ${dbOf(h)}
      </div>`, { most: BROWSER_ROWS });
}

function drawCacheList(box, items, product) {
  if (!items.length) {
    box.innerHTML = `<p class="empty">${txt('ui.artefacts.none_for', {
      what: txt('ui.browser.cache_entries', { count: 0 }),
      product: esc(product) })}</p>`;
    return;
  }
  box.innerHTML = `<div class="results-head">${esc(product)} · ${
      items.length.toLocaleString()} ${
      txt('ui.browser.cache_entries', { count: items.length })}</div>` +
    listCut(BROWSER_ROWS, items.length) +
    items.slice(0, BROWSER_ROWS).map((h, i) => `
      <div class="result" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(h.source || '')}</span>
          <span class="off">${h.size ? fmt.bytes(h.size) : ''}</span>
        </div>
        <div class="name">${esc(h.url || '')}</div>
        <div class="path">${esc(h.path || '')}</div>
        <div class="meta">${[
          h.last_fetched && txt('ui.browser.cache_fetched', { when: fmt.time(h.last_fetched) }),
          h.last_modified && txt('ui.browser.cache_modified', { when: fmt.time(h.last_modified) }),
        ].filter(Boolean).join(' · ') || 'no timestamp'}${
          h.status ? ' · HTTP ' + h.status : ''}${
          h.content_type ? ' · ' + esc(h.content_type) : ''}${
          h.note ? ' · ' + esc(h.note) : ''}</div>
      </div>`).join('');
}

// -- plugins ---------------------------------------------------------------
//
// Results of parsers written by others. They have their own list and their
// own view, always labelled, and never go through artCache: nothing that
// counts, searches or reports Strata's artefacts sees them.

const PLUGIN_PAGE = 200;
// What a plugin calls a time is still only text until it looks like one.
const PLUGIN_TIME =
  /^\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d{1,9})?)?(Z|[+-]\d\d:?\d\d)?)?$/;
let plugins = { enabled: false, plugins: [], runs: [] };
let pluginPick = null;

async function loadPlugins() {
  const asked = S.activeId;
  const r = S.open ? await api.get('plugins').catch(() => null) : null;
  if (S.activeId !== asked) return;
  plugins = r && !r.error ? r : { enabled: false, plugins: [], runs: [] };
  renderPluginList();
}

// Approved ones, and any other that left runs in this case.
function knownPlugins() {
  const out = new Map(plugins.plugins.map(p => [p.id, p]));
  for (const r of plugins.runs) {
    if (!out.has(r.plugin)) {
      out.set(r.plugin, { id: r.plugin, name: r.name, version: r.version,
                          author: r.author, sha256: r.sha256, past: true });
    }
  }
  return out;
}

function renderPluginList() {
  const box = $('#plugin-list');
  const known = knownPlugins();
  box.hidden = !known.size && !plugins.problem;
  if (!known.has(pluginPick)) pluginPick = null;
  box.innerHTML = `<div class="plugin-head">${txt('ui.plugins.heading')}</div>
    ${plugins.problem ? `<div class="notice bad">${esc(plugins.problem)}</div>`
                      : ''}
    <div class="dv-modes">${[...known.values()].map(p => `
      <button class="dv-mode ${p.id === pluginPick ? 'is-on' : ''}"
        data-plugin="${esc(p.id)}">${esc(p.name)}</button>`).join('')}</div>`;
  $$('[data-plugin]', box).forEach(b => b.addEventListener('click', () => {
    pluginPick = b.dataset.plugin;
    $$('.dv-mode[data-art]').forEach(x => x.classList.remove('is-on'));
    renderPluginList();
    showPlugin();
  }));
}

function pluginBanner(p) {
  return `<div class="notice bad"><b>${txt('ui.plugins.badge')}</b>
      ${txt('ui.plugins.unchecked')}</div>
    <div class="results-head">${esc(txt('ui.plugins.by', p))}</div>
    <p class="hint plugin-sha">SHA-256 ${esc(p.sha256 || '')}</p>`;
}

function showPlugin() {
  const p = knownPlugins().get(pluginPick);
  if (!p) return;
  const box = $('#art-results');
  $('#triage-results').hidden = true;
  box.hidden = false;
  artPick = null;
  renderArtTree();
  const why = !plugins.enabled || p.past ? txt('ui.plugins.off')
    : p.problem || (plugins.lock ? '' : plugins.lock_detail);
  const runs = plugins.runs.filter(r => r.plugin === p.id);
  box.innerHTML = '<div class="plugin-view">' + pluginBanner(p)
    + (p.description ? `<p class="hint">${esc(p.description)}</p>` : '')
    + `<p><button class="solid" id="plugin-run" ${why ? 'disabled' : ''}>${
        txt('ui.plugins.run')}</button></p>`
    + (why ? `<div class="notice">${esc(why)}</div>` : '')
    + `<div class="results-head">${txt('ui.plugins.runs')}</div>`
    + (runs.map(r => `
      <div class="result" data-run="${r.id}">
        <div class="top"><span class="kind">${txt('ui.plugins.badge')}</span>
          <span class="off">${esc(r.version)}</span></div>
        <div class="name">${esc(txt('ui.plugins.run_line', {
          rows: r.row_count.toLocaleString(),
          files: r.file_count.toLocaleString() }))}${r.complete ? ''
          : ` <span class="flag warn">${txt('ui.plugins.incomplete')}</span>`}</div>
        <div class="meta">${fmt.time(r.finished_at)} · ${esc(r.examiner || '')} · ${
          esc(partIn(null, r.part) ? partLabel(partIn(null, r.part),
                                               S.volumes?.partitions) : '')}</div>
      </div>`).join('')
      || `<p class="empty">${txt('ui.plugins.no_runs')}</p>`)
    + '</div>';
  bindResults(box, el => showPluginRun(+el.dataset.run));
  $('#plugin-run').addEventListener('click', () => runPlugin(p));
}

async function runPlugin(p) {
  const part = $('#art-scope').value;
  if (part === '') return toast(txt('messages.toast.pick_filesystem'));
  const t = await ofChosen(api.post('plugins/run', { id: p.id, part: +part }),
                           p.name);
  if (!t) return;
  const r = await awaitTask(t, p.name, {
    modal: { title: txt('ui.plugins.by', p),
             detail: txt('ui.plugins.unchecked') } });
  await loadPlugins();
  if (pluginPick !== p.id) return;
  return r ? showPluginRun(r.run) : showPlugin();
}

async function showPluginRun(id, from = 0) {
  const got = await ofChosen(api.get('plugins/rows', { run: id, from,
                                                      limit: PLUGIN_PAGE }));
  if (!got) return;
  if (got.error) return toast(got.error);
  const { run, rows } = got;
  const files = run.detail.files || [];
  const box = $('#art-results');
  const value = (c, v) => v == null ? ''
    : c.type === 'time' && PLUGIN_TIME.test(v) ? esc(fmt.time(String(v)))
    : esc(String(v));
  const problems = files.flatMap(f => [f, ...(f.companions || [])])
    .filter(f => f.error || f.short != null).map(f => `${f.path || ''}: ${
      [f.error, f.short == null ? null
        : txt('ui.plugins.short', { n: f.short.toLocaleString() }),
       f.unreadable].filter(Boolean).join('; ')}`)
    .concat((run.detail.notes || []).map(n =>
      n.path ? `${n.path}: ${n.text}` : n.text));
  const to = from + rows.length;
  box.innerHTML = '<div class="plugin-view">' + pluginBanner(run)
    + (run.complete ? '' : `<div class="notice bad"><b>${
        txt('ui.plugins.incomplete')}</b> ${
        txt('ui.plugins.incomplete_help')}</div>`)
    + (problems.length ? `<details class="notice"><summary>${
        txt('ui.plugins.problems')} (${problems.length})</summary>${
        problems.slice(0, 500).map(x => `<div>${esc(x)}</div>`).join('')
      }</details>` : '')
    + `<div class="results-head">${esc(txt('ui.plugins.run_line', {
        rows: run.row_count.toLocaleString(),
        files: run.file_count.toLocaleString() }))} · ${
        fmt.time(run.finished_at)} · ${esc(run.examiner || '')}</div>`
    + (!rows.length ? `<p class="empty">${run.file_count
        ? txt('ui.plugins.no_rows') : txt('ui.plugins.no_files')}</p>` : `
      <div class="actions plugin-actions">
        <button class="ghost" id="pl-all">${txt('ui.plugins.all_in_report')}</button>
        <button class="ghost" id="pl-none">${txt('ui.plugins.none_in_report')}</button>
        <a class="ghost" download="plugin-${esc(run.plugin)}-run-${run.id}.csv"
          href="/api/plugins/csv?run=${run.id}">${txt('ui.plugins.export')}</a>
      </div>
      <table class="dv-list plugin-rows"><thead><tr>
        <th>${txt('ui.plugins.in_report')}</th>
        ${run.columns.map(c => `<th>${esc(c.label)}</th>`).join('')}
        <th>${txt('ui.plugins.source')}</th></tr></thead>
      <tbody>${rows.map(r => `<tr>
        <td><input type="checkbox" data-seq="${r.seq}"
          aria-label="${txt('ui.plugins.in_report')}"
          ${r.in_report ? 'checked' : ''}></td>
        ${run.columns.map(c => `<td>${value(c, r.values[c.key])}</td>`).join('')}
        <td class="ty2"><button class="ghost" data-file="${r.file}">${
          esc(files[r.file]?.path || '')}</button>${
          r.offset == null ? '' : ' ' + txt('ui.plugins.offset',
                                            { n: r.offset.toLocaleString() })}${
          r.cut ? ` <span class="flag warn">${txt('ui.plugins.cut')}</span>`
                : ''}</td></tr>`).join('')}</tbody></table>
      <div class="actions">
        <button class="ghost" id="pl-prev" ${from ? '' : 'disabled'}>${
          txt('ui.plugins.previous')}</button>
        <span class="hint">${txt('ui.plugins.page', {
          from: (from + 1).toLocaleString(), to: to.toLocaleString(),
          n: run.row_count.toLocaleString() })}</span>
        <button class="ghost" id="pl-next" ${to < run.row_count ? ''
          : 'disabled'}>${txt('ui.plugins.next')}</button>
      </div>`) + '</div>';
  if (!rows.length) return;
  const tick = async (seqs, on) => {
    const r = await api.post('plugins/report', { run: id, rows: seqs, on });
    if (r.error) toast(r.error);
    return !r.error;
  };
  $('#pl-all').addEventListener('click', async () => {
    if (await tick(null, true)) showPluginRun(id, from);
  });
  $('#pl-none').addEventListener('click', async () => {
    if (await tick(null, false)) showPluginRun(id, from);
  });
  $('#pl-prev').addEventListener('click', () =>
    showPluginRun(id, Math.max(0, from - PLUGIN_PAGE)));
  $('#pl-next').addEventListener('click', () => showPluginRun(id, to));
  $$('[data-seq]', box).forEach(c => c.addEventListener('change', async () => {
    if (!await tick([+c.dataset.seq], c.checked)) c.checked = !c.checked;
  }));
  $$('[data-file]', box).forEach(b => b.addEventListener('click', () => {
    const f = files[+b.dataset.file];
    if (f) openHit({ name: (f.path || '').split('/').pop(), path: f.path,
                     size: f.size, deleted: f.deleted, node: f.node },
                   run.part);
  }));
}

function showCachedArtefact(mode, part) {
  const hit = artCache.get(artKey(mode, part));
  if (!hit) return false;
  $('#triage-results').hidden = true;
  $('#art-results').hidden = false;
  setArtPick(mode);
  if (mode === 'usn') { usnPage = 0; usnQuery = ''; usnReason = ''; loadUsn(part); return true; }
  if (mode === 'logfile') { logPage = 0; logQuery = ''; logOp = ''; loadLogfile(part); return true; }
  const draw = ART_RENDER[mode];
  if (!draw) return false;
  draw(hit, part);
  return true;
}

function cacheArtefact(mode, part, r) {
  if (r) {
    if (!r.error) artCache.set(artKey(mode, part), r);
    $('#triage-results').hidden = true;
    $('#art-results').hidden = false;
    setArtPick(mode);
  }
  return r;
}

function confirmRerunArtefact(label) {
  return new Promise(resolve => {
    const dlg = $('#dlg-rerun-artefact');
    $('#rerun-artefact-text').textContent =
      txt('help.rerun_artefact.replaces_named', { name: label });
    dlg.returnValue = '';
    dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'),
                         { once: true });
    dlg.showModal();
  });
}

async function doArtifacts(force = false) {
  taskFailure = '';
  await examineArtefact(force);
  // A list that could not be read says why, for as long as it is on screen:
  // on a locked volume, that it is locked.
  const waiting = $('#art-results > .empty.reading');
  if (waiting && taskFailure) {
    waiting.classList.remove('reading');
    waiting.textContent = taskFailure;
  }
}

async function examineArtefact(force) {
  const picked = knownPlugins().get(pluginPick);
  if (picked) return runPlugin(picked);     // Examine runs the pick
  const partVal = $('#art-scope').value;
  if (partVal === '') return toast(txt('messages.toast.pick_filesystem'));
  const part = +partVal;
  if (force && artCache.has(artKey(artMode, part))) {
    const ok = await confirmRerunArtefact(ART_LABEL[artMode] || artMode);
    if (!ok) return;
  }
  const box = $('#art-results');
  $('#triage-results').hidden = true;
  $('#art-results').hidden = false;
  if (!force && showCachedArtefact(artMode, part)) return;
  artPick = null;
  renderArtTree();
  box.innerHTML = `<p class="empty reading">${txt('ui.preview_entry.reading')}</p>`;
  if (artMode === 'vss') {
    const r = await ofChosen(api.get('vss', { part }), ART_LABEL.vss);
    return r && renderVss(cacheArtefact('vss', part, r), part);
  }
  if (artMode === 'snapshots') {
    const r = await ofChosen(api.get('snapshots', { part }),
                             ART_LABEL.snapshots);
    return r && renderSnapshots(cacheArtefact('snapshots', part, r), part);
  }
  if (artMode === 'browser') {
    const t = await api.post('browser', { part, recover: true });
    const r = await awaitTask(t, txt('ui.browser_history'), {
      modal: { title: txt('ui.collecting_browsing_history'),
               detail: txt('help.finding_every_browser_database_volume_schema_rather') },
    });
    return r ? renderBrowser(cacheArtefact('browser', part, r), part) : null;
  }
  if (artMode === 'appcompat') {
    const t = await api.post('appcompat', { part });
    const r = await awaitTask(t, 'Amcache / ShimCache', {
      modal: { title: txt('ui.reading_amcache_shimcache'),
               detail: txt('help.both_record_programs_machine_knew_about_shimcache') },
    });
    return r ? renderAppcompat(cacheArtefact('appcompat', part, r), part) : null;
  }
  if (artMode === 'prefetch') {
    const t = await api.post('prefetch', { part });
    const r = await awaitTask(t, 'Prefetch', {
      modal: { title: txt('ui.reading_prefetch'),
               detail: txt('help.ran_how_often_files_each_program_opened') },
    });
    return r ? renderPrefetch(cacheArtefact('prefetch', part, r), part) : null;
  }
  if (['tasks', 'srum', 'winsearch', 'bam', 'access', 'powershell',
       'defender', 'linuxlogs', 'logins', 'commands',
       'messages', 'appusage', 'autostart'].includes(artMode)) {
    const mode = artMode;
    const t = await api.post(mode, { part });
    const r = await awaitTask(t, ART_LABEL[mode], {
      modal: { title: ART_LABEL[mode], detail: txt(`help.${mode}.sweep`) },
    });
    return r ? ART_RENDER[mode](cacheArtefact(mode, part, r), part) : null;
  }
  if (artMode === 'evtx') {
    const t = await api.post('evtx', { part });
    const r = await awaitTask(t, txt('ui.tree.events'), {
      modal: { title: txt('ui.tree.events'),
               detail: txt('help.events.sweep') },
    });
    return r ? renderEvents(cacheArtefact('evtx', part, r), part) : null;
  }
  if (artMode === 'wallets') {
    const t = await api.post('wallets', { part });
    const r = await awaitTask(t, 'Crypto', {
      modal: { title: txt('ui.looking_wallets_seed_phrases'),
               detail: txt('help.seed_phrases_confirmed_against_their_own_checksum') },
    });
    return r ? renderWallets(cacheArtefact('wallets', part, r), part) : null;
  }
  if (artMode === 'usn') {
    const have = await ofChosen(api.get('usn', { part, limit: 1 }),
                                ART_LABEL.usn);
    if (!have) return null;
    if (have.loaded && have.part === part) {
      usnPage = 0; usnQuery = ''; usnReason = '';
      artCache.set(artKey('usn', part), true);
      setArtPick('usn');
      return loadUsn(part);
    }
    const t = await api.post('usn', { part });
    const r = await awaitTask(t, txt('ui.change_journal'), {
      modal: { title: txt('ui.reading_change_journal'),
               detail: txt('help.usnjrnl_records_happened_files_rather_creations_renames') },
    });
    if (!r) return null;
    if (!r.present) { $('#art-results').innerHTML =
        `<p class="empty">${esc(r.note)}</p>`; return null; }
    usnPage = 0; usnQuery = ''; usnReason = '';
    artCache.set(artKey('usn', part), true);
    setArtPick('usn');
    return loadUsn(part);
  }
  if (artMode === 'logfile') {
    const have = await ofChosen(api.get('logfile', { part, limit: 1 }),
                                ART_LABEL.logfile);
    if (!have) return null;
    if (!(have.loaded && have.part === part)) {
      const t = await api.post('logfile', { part });
      const r = await awaitTask(t, txt('ui.tree.logfile'), {
        modal: { title: txt('ui.reading_logfile'), detail: txt('ui.logfile.caveat') },
      });
      if (!r) return null;
      if (!r.present || r.error) {
        $('#art-results').innerHTML =
          `<p class="empty">${esc(r.note || r.error)}</p>`;
        return null;
      }
    }
    logPage = 0; logQuery = ''; logOp = '';
    artCache.set(artKey('logfile', part), true);
    setArtPick('logfile');
    return loadLogfile(part);
  }
  if (artMode === 'shellbags') {
    const t = await api.post('shellbags', { part });
    const r = await awaitTask(t, 'Shellbags', {
      modal: { title: txt('ui.reading_shellbags'),
               detail: txt('help.folders_opened_explorer_reconstructed_bagmru_shell_items') },
    });
    return r ? renderShellbags(cacheArtefact('shellbags', part, r), part) : null;
  }
  if (artMode === 'mail') {
    const t = await api.post('mail', { part });
    const r = await awaitTask(t, 'Mail', {
      modal: { title: txt('ui.reading_mail_stores'),
               detail: txt('help.mail_stores_identified_content_rather_extension_msg') },
    });
    return r ? renderMail(cacheArtefact('mail', part, r), part) : null;
  }
  if (artMode === 'leveldb') {
    const t = await api.post('leveldb', { part });
    const r = await awaitTask(t, 'LevelDB', {
      modal: { title: 'Reading LevelDB stores',
               detail: txt('help.local_storage_session_storage_indexeddb_sync_data') },
    });
    return r ? renderLevelDbSweep(cacheArtefact('leveldb', part, r), part) : null;
  }
  if (artMode === 'lnk') {
    busy.open(txt('ui.reading_shortcuts'), txt('ui.sweeping_volume_lnk_files'));
    busy.waiting('parsing…');
    try {
      const r = await ofChosen(api.get('lnk', { part }), ART_LABEL.lnk);
      return r && renderLnk(cacheArtefact('lnk', part, r), part);
    } finally { busy.close(); }
  }
  const r = await ofChosen(api.get('recyclebin', { part }),
                           ART_LABEL.recyclebin);
  if (r) renderRecycleBin(cacheArtefact('recyclebin', part, r), part);
}

// ---- Diff (issue #74): two exhibits, or live volume vs one of its VSS
// snapshots. Server walks both trees and compares per path.

// The volumes the two lists were filled with, to fill them again when an
// exhibit or a volume has been added.
let diffPartsLoaded = null;

function renderDiffPanel() {
  const box = $('#diff-results');
  if (!S.open) {
    box.innerHTML = `<p class="empty">${txt('ui.open_image_see_volume_structure')}</p>`;
    return;
  }
  const now = JSON.stringify((S.exhibits || []).map(ev => [ev.evidence_id,
    partsOf(ev).map(p => [p.offset, p.detected || null])]));
  if (diffPartsLoaded === now) return;
  const first = diffPartsLoaded === null;
  diffPartsLoaded = now;

  const items = (S.exhibits && S.exhibits.length)
    ? S.exhibits
    : [{ evidence_id: S.evidenceId ?? null, label: S.image.segments[0] }];
  const fill = (sel) => {
    const el = $(sel);
    const was = el.value;
    el.innerHTML = '';
    for (const ev of items) {
      const parts = partsOf(ev);
      for (const p of parts) {
        if (p.allocated === false || (!p.detected && !logicalRegion(p))) continue;
        const o = document.createElement('option');
        o.value = JSON.stringify({ ev: ev.evidence_id ?? null, part: p.offset });
        o.textContent = `${ev.label || ev.path} — ${partLabel(p, parts)}`;
        el.appendChild(o);
      }
    }
    if ([...el.options].some(o => o.value === was)) el.value = was;
    if (first) el.addEventListener('change', () => loadDiffSnaps(sel));
  };
  fill('#diff-a');
  fill('#diff-b');
  if ($('#diff-b').value === $('#diff-a').value) {
    const other = [...$('#diff-b').options]
      .find(o => o.value !== $('#diff-a').value);
    if (other) $('#diff-b').value = other.value;
  }
  loadDiffSnaps('#diff-a');
  loadDiffSnaps('#diff-b');
}

async function loadDiffSnaps(sel) {
  const spec = $(sel).value;
  const snapSel = $(sel === '#diff-a' ? '#diff-a-snap' : '#diff-b-snap');
  snapSel.innerHTML = `<option value="">${txt('ui.diff.current')}</option>`;
  if (!spec) return;
  let v;
  try { v = JSON.parse(spec); } catch { return; }
  const r = await api.get('vss', { part: v.part, ev: v.ev ?? undefined });
  const snaps = (r && r.snapshots) || [];
  snaps.forEach((s, i) => {
    if (s.unsupported) return;
    const o = document.createElement('option');
    o.value = String(i);
    o.textContent = `#${i} · ${s.created_at ? fmt.time(s.created_at) : s.id}`;
    snapSel.appendChild(o);
  });
}

async function runDiff() {
  const box = $('#diff-results');
  const a = $('#diff-a').value, b = $('#diff-b').value;
  if (!a || !b) return toast(txt('ui.diff.pick_two'));
  const spec = sel => {
    const v = JSON.parse($(sel).value);
    const snap = $(sel === '#diff-a' ? '#diff-a-snap' : '#diff-b-snap').value;
    return { ev: v.ev, part: v.part, snap: snap === '' ? null : +snap };
  };
  if (JSON.stringify(spec('#diff-a')) === JSON.stringify(spec('#diff-b'))) {
    return toast(txt('ui.diff.pick_two'));      // the same thing twice
  }
  // The boxes can be set to something else while this result is on show.
  const named = [['a', '#diff-a'], ['b', '#diff-b']].map(([side, id]) => {
    const at = sel => $(sel).selectedOptions[0]?.textContent || '';
    const snap = $(`${id}-snap`).value === '' ? '' : ` · ${at(`${id}-snap`)}`;
    return `${txt(`ui.diff.side_${side}`)}: ${at(id)}${snap}`;
  });
  box.innerHTML = `<p class="empty">${txt('ui.diff.running')}</p>`;
  const t = await api.post('diff', { a: spec('#diff-a'), b: spec('#diff-b') });
  if (r_encrypted(t)) return;
  if (t.building) {
    await awaitTask(t.task, txt('ui.diff.running'), { anyExhibit: true });
    return runDiff();
  }
  const r = await awaitTask(t, txt('ui.diff.running'), { anyExhibit: true,
    modal: { title: txt('ui.diff.running'),
             detail: txt('help.diff.walks_both_trees') },
  });
  if (!r) return;
  renderDiffResult(r, named);
}

function r_encrypted(r) {
  if (r.encrypted) { toast(r.error || r.kind); return true; }
  return false;
}

function renderDiffResult(r, named = []) {
  const box = $('#diff-results');
  const d = r.diff || {};
  const cap = 500;
  const side = x => x == null ? '' : `#${x}`;
  const head = `<div class="results-head">${
    txt('ui.diff.added', { n: (d.added || []).length }) } · ${
    txt('ui.diff.removed', { n: (d.removed || []).length }) } · ${
    txt('ui.diff.changed', { n: (d.changed || []).length }) } · ${
    txt('ui.diff.unchanged', { n: d.unchanged_count || 0 })}</div>`;
  const trunc = [r.a, r.b].some(x => x && x.truncated)
    ? `<div class="notice">${txt('help.diff.truncated_budget')}</div>`
    : '';
  const unread = [r.a, r.b].map((x, i) => x && x.unreadable
    ? `<div class="notice">${txt('help.diff.unreadable', {
        n: x.unreadable, side: txt(i ? 'ui.diff.side_b' : 'ui.diff.side_a') })}</div>`
    : '').join('');
  const notes = named.map(x => `<p class="hint">${esc(x)}</p>`).join('')
    + trunc + unread
    + `<p class="hint">${txt('help.diff.not_content')}</p>`;
  if (!(d.added || []).length && !(d.removed || []).length
      && !(d.changed || []).length) {
    box.innerHTML = head + notes
      + `<p class="empty">${txt('ui.diff.no_changes')}</p>`;
    return;
  }
  const row = (cls, path, a, b) =>
    `<tr class="${cls}"><td>${esc(path)}</td><td>${a}</td><td>${b}</td></tr>`;
  const field = (f, name) => f == null ? '' : esc(String(f));
  const size = f => f && f.size != null ? fmt.bytes(f.size) : '';
  const mod = f => f && f.modified ? esc(fmt.time(String(f.modified))) : '';
  const del = f => f && f.deleted ? ` ${txt('ui.diff.deleted')}` : '';
  // The other two dates, when it is one of those that changed.
  const other = (x, k) => ['created', 'accessed']
    .filter(f => x.a[f] !== x.b[f])
    .map(f => ` · ${txt(`ui.diff.${f}`)} ${esc(x[k][f] ? fmt.time(String(x[k][f])) : '–')}`)
    .join('');
  const table = (title, rows, columns) => `
    <div class="results-head">${esc(title)}</div>
    <table class="diff-table"><thead><tr>${columns.map(c =>
      `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${
      rows.join('')}</tbody></table>`;
  const added = (d.added || []).slice(0, cap).map(x =>
    row('add', x.path, '', `${size(x.b)}${del(x.b)}`));
  const removed = (d.removed || []).slice(0, cap).map(x =>
    row('rm', x.path, `${size(x.a)}${del(x.a)}`, ''));
  const changed = (d.changed || []).slice(0, cap).map(x =>
    row('ch', x.path,
        `${size(x.a)} · ${mod(x.a)}${other(x, 'a')}${del(x.a)}`,
        `${size(x.b)} · ${mod(x.b)}${other(x, 'b')}${del(x.b)}`));
  const listed = [d.added, d.removed, d.changed]
    .reduce((n, l) => n + (l || []).length, 0);
  const foot = [d.added, d.removed, d.changed]
    .some(l => (l || []).length > cap)
    ? `<p class="hint">${txt('ui.diff.showing_n_of_m', { n: cap, m: listed })}</p>`
    : '';
  box.innerHTML = head + notes
    + (added.length ? table(txt('ui.diff.added', { n: (d.added || []).length }),
        added, ['Path', 'Size', '']) : '')
    + (removed.length ? table(txt('ui.diff.removed', { n: (d.removed || []).length }),
        removed, ['Path', 'Size', '']) : '')
    + (changed.length ? table(txt('ui.diff.changed', { n: (d.changed || []).length }),
        changed, ['Path', 'A', 'B']) : '')
    + foot;
}


function jumpRows(lists) {
  const rows = [];
  lists.forEach((l, li) => {
    const base = { li, kind: l.kind, source: l.source, name: l.source_name };
    const ents = l.entries || [];
    if (!ents.length) {
      rows.push({ ...base, empty: true,
                  why: (l.findings || [])[0] || l.note || '' });
      return;
    }
    for (const x of ents) {
      if (l.kind === 'automatic') {
        rows.push({ ...base, path: x.path || x.target?.path, when: x.accessed,
                    count: x.access_count, pinned: x.pinned, host: x.hostname,
                    volume: x.target?.volume_serial });
      } else {
        rows.push({ ...base, path: x.target_path, host: x.machine_id,
                    volume: x.volume_serial });
      }
    }
  });
  return rows;
}

function renderLnk(r, part) {
  const box = $('#art-results');
  if (r.error) return box.innerHTML = `<p class="empty">${esc(r.error)}</p>`;
  const items = r.items || [];
  const lists = r.jumplists || [];
  const rows = jumpRows(lists);
  const st = r.stat || {};
  if (!items.length && !lists.length) {
    box.innerHTML = `<p class="empty">${txt('help.readable_shortcuts_seen_entries_seen_empty_empty', { seen: st.seen || 0, empty: st.empty || 0 })}</p>`
      + (st.jumplists ? `<p class="empty">${txt('ui.jumplist.none_readable', { seen: st.jumplists })}</p>` : '')
      + (st.reused ? `<p class="empty">${esc(txt('ui.lnk.reused', { count: fmt.count(st.reused) }))}</p>` : '');
    tabCount('triage', 0);
    return;
  }
  const machines = [...new Set(items.map(i => i.machine_id).filter(Boolean))];
  const macs = [...new Set(items.map(i => i.mac_address).filter(Boolean))];
  const vols = [...new Set(items.map(i => i.volume_serial).filter(Boolean))];
  const head = [
    txt('ui.items_shortcuts_read', { items: items.length }),
    st.empty ? txt('ui.empty_empty_entries_skipped', { empty: st.empty }) : null,
    st.unparsed ? `${st.unparsed} unreadable` : null,
    machines.length ? `${machines.length} machine(s): ${machines.join(', ')}` : null,
    vols.length ? `volumes ${vols.join(', ')}` : null,
    macs.length ? `MAC ${macs.join(', ')}` : null,
  ].filter(Boolean).join(' · ');

  const left = st.reused ? `<div class="notice">${esc(
    txt('ui.lnk.reused', { count: fmt.count(st.reused) }))}</div>` : '';
  const shortcuts = items.length ? `<div class="results-head">${esc(head)}</div>` +
    rowsApart(items, fromGone, (it, i) => `
      <div class="result ${it.metadata_zeroed ? 'match-notable' : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(it.drive_type || 'shortcut')}${goneMark(fromGone(it))}</span>
          <span class="off">${it.target_size ? fmt.bytes(it.target_size) : ''}</span>
        </div>
        <div class="name">${esc(it.target_path || it.source_name || '—')}</div>
        <div class="path">${esc(it.source || '')}</div>
        ${it.arguments ? `<div class="sub">${esc(it.arguments)}</div>` : ''}
        <div class="meta">${['created', 'modified', 'accessed']
          .filter(k => it['target_' + k])
          .map(k => `target ${k} ${fmt.time(it['target_' + k])}`).join(' · ')
          || 'no target timestamps'}${it.machine_id ? ' · ' + esc(it.machine_id) : ''}${
          it.volume_serial ? ' · vol ' + esc(it.volume_serial) : ''}</div>
      </div>`) : '';

  const read = rows.filter(x => !x.empty).length;
  const jumpHead = lists.length || st.jumplists_unparsed
    ? `<div class="results-head">${esc([
        txt('ui.jumplist.heading', { lists: lists.length, entries: read }),
        st.jumplists_unparsed
          ? txt('ui.jumplist.unreadable', { count: st.jumplists_unparsed }) : null,
      ].filter(Boolean).join(' · '))}</div>` : '';
  const notes = lists.filter(l => (l.entries || []).length && (l.findings || []).length)
    .map(l => `<div class="notice">${esc(l.source_name || '')}: ${
      esc(l.findings.join(' '))}</div>`).join('');
  const jumps = rowsApart(rows, x => fromGone(lists[x.li]), (x, j) => `
      <div class="result" data-j="${j}">
        <div class="top">
          <span class="kind">${esc(x.empty ? txt('ui.jumplist.empty_list')
            : x.kind === 'automatic' ? txt('ui.jumplist.automatic')
            : txt('ui.jumplist.custom'))}${goneMark(fromGone(lists[x.li]))}</span>
          <span class="off">${x.count ? esc(txt('ui.jumplist.opened_count', { count: x.count })) : ''}</span>
        </div>
        <div class="name">${esc((x.empty ? x.name : x.path) || '—')}</div>
        <div class="path">${esc(x.source || '')}</div>
        <div class="meta">${x.empty ? esc(x.why) : [
          x.when ? txt('ui.jumplist.accessed', { when: fmt.time(x.when) }) : null,
          x.pinned ? esc(txt('ui.jumplist.pinned')) : null,
          x.host ? esc(x.host) : null,
          x.volume ? 'vol ' + esc(x.volume) : null,
        ].filter(Boolean).join(' · ')}</div>
      </div>`);

  box.innerHTML = left + shortcuts + jumpHead + notes + jumps;
  bindResults(box, el => {
    if (el.dataset.j != null) {
      const l = lists[rows[+el.dataset.j].li];
      if (l?.entry) openHit({ ...l.entry, entry: l.entry }, part);
      return;
    }
    const it = items[+el.dataset.i];
    if (it.entry) openHit({ ...it.entry, entry: it.entry }, part);
  });
  tabCount('triage', items.length + read);
}

function renderRecycleBin(r, part) {
  const box = $('#art-results');
  if (r.error) return box.innerHTML = `<p class="empty">${esc(r.error)}</p>`;
  const items = r.items || [];
  const notes = (r.findings || []).map(f =>
    `<div class="notice">${esc(f)}</div>`).join('');
  if (!items.length) {
    box.innerHTML = notes + `<p class="empty">${r.bins
      ? `${r.bins} recycle bin folder(s) found, but nothing deleted in them.`
      : esc(txt('ui.recyclebin.none'))}</p>`;
    tabCount('triage', 0);
    return;
  }
  box.innerHTML = notes + rowsApart(items, fromGone, (it, i) => `
    <div class="result ${it.orphan ? 'match-notable' : ''}" data-i="${i}">
      <div class="top">
        <span class="kind">${it.orphan
          ? esc(txt(it.orphan === 'content' ? 'ui.recyclebin.no_record' : 'ui.recyclebin.not_in_bin'))
          : (it.source === 'INFO2' ? 'INFO2' : 'deleted')}${goneMark(fromGone(it))}</span>
        <span class="off">${fmt.bytes(it.size ?? it.recoverable_size)}</span>
      </div>
      <div class="name">${esc(it.original_name || it.r_name || '—')}</div>
      <div class="path">${esc(it.original_path || 'original path unknown')}</div>
      <div class="meta">${it.deleted_at ? 'deleted ' + fmt.time(it.deleted_at)
        : 'deletion time unknown'}${it.sid ? ' · ' + esc(it.sid) : ''}${
        it.now_at ? ' · ' + esc(txt('ui.recyclebin.there', { path: it.now_at })) : ''}</div>
    </div>`);
  bindResults(box, el => {
    const it = items[+el.dataset.i];
    if (it.entry) openHit({ ...it.entry, entry: it.entry }, part);
    else toast(txt('messages.toast.content_item_present_volume'));
  });
  tabCount('triage', items.length);
}

function renderVss(r, part) {
  const box = $('#art-results');
  if (r.error) return box.innerHTML = `<p class="empty">${esc(r.error)}</p>`;
  const snaps = r.snapshots || [];
  const notes = (r.findings || []).map(f =>
    `<div class="notice">${esc(f)}</div>`).join('');
  if (!snaps.length) {
    box.innerHTML = notes + `<p class="empty">${esc(r.note
      || 'No shadow copies on this volume.')}</p>`;
    tabCount('triage', 0);
    return;
  }
  box.innerHTML = notes + `<div class="results-head">${txt('ui.snaps_shadow_copies_newest_first', { snaps: snaps.length })}</div>` + snaps.map((s, i) => `
    <div class="result" data-i="${i}">
      <div class="top">
        <span class="kind">${s.unsupported ? 'unreadable' : 'snapshot'}</span>
        <span class="off">${fmt.bytes(s.volume_size)}</span>
      </div>
      <div class="name">${fmt.time(s.created_at)}</div>
      <div class="path">${esc(s.copy_id || s.id || '')}</div>
      ${s.unsupported ? `<div class="meta">${esc(s.unsupported)}</div>` : ''}
    </div>`).join('');
  [...box.querySelectorAll('.result')].forEach((el, i) => {
    const s = snaps[i];
    if (!s || s.unsupported) return;
    const btn = document.createElement('button');
    btn.className = 'ghost';
    btn.textContent = txt('ui.snaps.open');
    btn.addEventListener('click', () => openSnapshot(part, i, s));
    el.querySelector('.top').appendChild(btn);
  });
  tabCount('triage', snaps.length);
}

function renderSnapshots(r, part) {
  const box = $('#art-results');
  if (r.error) return box.innerHTML = `<p class="empty">${esc(r.error)}</p>`;
  const snaps = r.snapshots || [];
  const notes = (r.findings || []).map(f =>
    `<div class="notice">${esc(f)}</div>`).join('');
  if (!snaps.length) {
    box.innerHTML = notes + `<p class="empty">${esc(r.note
      || txt('ui.snaps.none'))}</p>`;
    tabCount('triage', 0);
    return;
  }
  box.innerHTML = notes + `<div class="results-head">${
    txt('ui.snaps.apfs_newest_first', { snaps: snaps.length })}</div>` +
    snaps.map((s, i) => `
    <div class="result" data-i="${i}">
      <div class="top">
        <span class="kind">snapshot</span>
        <span class="off">${s.xid ? 'xid ' + s.xid : ''}</span>
      </div>
      <div class="name">${esc(s.name || '')}</div>
      <div class="meta">${s.created_at ? fmt.time(s.created_at) : ''}${
        s.inum ? ' · inode ' + s.inum : ''}</div>
      ${s.dataless ? `<div class="meta">${esc(txt('ui.snaps.dataless'))}</div>` : ''}
      <div class="path">${esc(txt('ui.snaps.browse'))} →</div>
    </div>`).join('');
  bindResults(box, el => {
    const s = snaps[+el.dataset.i];
    if (s) enterSnapshot(part, s.name);
  });
  tabCount('triage', snaps.length);
}

async function enterSnapshot(part, name) {
  const p = (S.volumes?.partitions || [])
    .find(x => x.offset === partOffset(part)) || partObj(part);
  await browseSnapshot(p, name, name);
}

async function browseSnapshot(part, snap, name) {
  const at = { ...part, ev_id: part.ev_id ?? S.activeId, snap,
               snap_name: name };
  S.lastPick = { kind: 'snapshot', part: at };
  await previewRoot(at);
}

async function openSnapshot(part, i, s) {
  const po = partObj(part);
  if (!po) return toast(txt('messages.toast.pick_filesystem'));
  await browseSnapshot(po, i, txt('ui.snaps.snapshot_view',
                                  { created: fmt.time(s.created_at) }));
}

// The database a row of a browser is from.
const dbOf = h => cameFrom({ came_from: h.db });

function renderBrowser(r, part) {
  const box = $('#art-results');
  const hist = r.history || [];
  const dbs = r.databases || [];
  const cache = r.cache || [];
  const notes = (r.findings || []).map(f =>
    `<div class="notice">${esc(f)}</div>`).join('');
  const others = [
    r.downloads?.length && txt('ui.browser.downloads', { count: r.downloads.length }),
    r.cookies?.length && txt('ui.browser.cookies_n', {
      n: fmt.count(r.cookie_count ?? r.cookies.length) }),
  ].filter(Boolean);
  if (!hist.length && !cache.length && !others.length) {
    box.innerHTML = notes +
      `<p class="empty">${txt('ui.browser_history_found_dbs_databases_examined', { dbs: dbs.length })}</p>`;
    tabCount('triage', 0);
    return;
  }
  const products = [...new Set(dbs.map(d => d.product).filter(Boolean))];
  const deleted = hist.filter(h => h.deleted).length;
  box.innerHTML = `<div class="results-head">${txt('ui.browser.summary', {
      count: hist.length, n: hist.length.toLocaleString(),
      databases: dbs.filter(d => d.kind).length.toLocaleString() })}${
      products.length ? ' · ' + products.map(esc).join(', ') : ''}${
      deleted ? ' · ' + deleted.toLocaleString() + ' deleted' : ''}${
      others.map((x, i) => ' · ' + (i || !r.downloads?.length ? x
        : r.downloads.length.toLocaleString() + ' ' + x)).join('')}${
      cache.length ? ' · ' + cache.length.toLocaleString() + ' '
        + txt('ui.browser.cache_entries', { count: cache.length }) : ''}</div>` +
    notes + (others.length || cache.length
      ? `<p class="hint">${esc(txt('ui.browser.pick_left'))}</p>` : '') +
    listCut(BROWSER_ROWS, r.history_count ?? hist.length) +
    rowsApart(hist, h => h.deleted, (h, i) => `
      <div class="result ${h.deleted ? 'match-notable' : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(h.product || h.source || '')}${
            h.deleted ? ' · deleted' : ''}</span>
          <span class="off">${esc(h.transition || '')}</span>
        </div>
        <div class="name">${esc(h.title || h.url || '')}</div>
        <div class="path">${esc(h.url || '')}</div>
        <div class="meta">${h.visited_at ? fmt.time(h.visited_at)
          : 'no timestamp'}${h.visit_count ? ' · ' + h.visit_count + ' visits' : ''}${
          h.note ? ' · ' + esc(h.note) : ''}</div>
        ${dbOf(h)}
      </div>`, { most: BROWSER_ROWS });
  tabCount('triage', hist.length);
}

function renderAppcompat(r, part) {
  const box = $('#art-results');
  const am = r.amcache || {};
  const files = am.files || [];
  const progs = am.programs || [];
  const shim = (r.shimcache || []).flatMap(s =>
    (s.entries || []).map(e => ({ ...e, control_set: s.control_set,
                                  format: s.format, windows: s.windows })));
  const notes = [...(r.findings || []), ...(am.findings || []),
                 ...(r.shimcache || []).flatMap(s => s.findings || [])]
    .map(f => `<div class="notice">${esc(f)}</div>`).join('');

  if (!files.length && !shim.length && !progs.length) {
    box.innerHTML = notes + `<p class="empty">${txt('ui.amcache_shimcache_data')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const head = [
    shim.length ? txt('ui.shim_shimcache_entries_format', { shim: shim.length, format: shim[0].format }) : null,
    files.length ? txt('ui.files_amcache_files', { files: files.length }) : null,
    progs.length ? txt('ui.progs_installed_programs', { progs: progs.length }) : null,
  ].filter(Boolean).join(' · ');

  const rows = shim.map((e, i) => `
    <div class="result" data-k="shim" data-i="${i}"
         data-label="${esc((e.path || '').split('\\').pop())}">
      <div class="top"><span class="kind">shimcache #${e.order}</span>
        <span class="off">${esc(e.control_set || '')}</span></div>
      <div class="name">${esc((e.path || '').split('\\').pop())}</div>
      <div class="path">${esc(e.path || '')}</div>
      <div class="meta">${e.modified ? 'file modified ' + fmt.time(e.modified)
        : 'no timestamp'}${windowsOf(e) ? ' · ' + esc(windowsOf(e)) : ''}</div>
    </div>`).concat(files.map((f, i) => `
    <div class="result" data-k="am" data-i="${i}">
      <div class="top"><span class="kind">${txt('ui.render_appcompat.amcache')}</span>
        <span class="off">${f.size ? fmt.bytes(f.size) : ''}</span></div>
      <div class="name">${esc(f.name || (f.path || '').split('\\').pop())}</div>
      <div class="path">${esc(f.path || '')}</div>
      <div class="sub mono">${esc(f.sha1 || '')}</div>
      <div class="meta">${esc(f.publisher || '')}${
        f.version ? ' · ' + esc(f.version) : ''}${
        f.linked_at ? ' · linked ' + fmt.time(f.linked_at) : ''}${
        f.deleted ? ' · deleted' : ''}${
        windowsOf(f) ? ' · ' + esc(windowsOf(f)) : ''}</div>
    </div>`)).join('') + (progs.length ? `<div class="results-head">${
      txt('ui.progs_installed_programs', { progs: progs.length })}</div>
      ${rowsTable(progs.map(plainRow))}` : '');

  box.innerHTML = notes + `<div class="results-head">${esc(head)}</div>` + rows;
  bindResults(box, () => {}, el => el.dataset.k === 'shim'
    ? [{ label: txt('ui.attack_artefact.attribute_menu'),
         action: () => attackArtefactDialog('shimcache',
                                            shim[+el.dataset.i].path || el.dataset.i,
                                            el.dataset.label, part) }]
    : null);
  tabCount('triage', shim.length + files.length);
}

function renderWallets(r, part) {
  const box = $('#art-results');
  const phrases = r.phrases || [], near = r.near_misses || [];
  const files = r.files || [], addrs = r.addresses || [];
  const notes = [];

  const wl = r.wordlist;
  if (wl && !wl.ok) {
    notes.push(txt('messages.bip_39_wordlist_failed_own_structural_checks')
             + (wl.problems || []).join('; ') + txt('help.seed_phrase_results_run_cannot_relied_upon'));
  }
  if (r.redacted) {
    notes.push(txt('help.restored_case_phrase_text_never_stored_offsets'));
  }
  const c = r.coverage;
  if (c) {
    notes.push([
      txt('ui.wallets.coverage', { count: c.read, n: c.read.toLocaleString() }),
      c.partial && txt('help.wallets.partial', { n: c.partial.toLocaleString(), limit: fmt.bytes(c.limit) }),
      c.unreadable && txt('help.wallets.unreadable', { n: c.unreadable.toLocaleString() }),
      c.reused && txt('ui.reused', { count: fmt.count(c.reused) }),
      c.walk_truncated && txt('help.wallets.walk_truncated'),
      txt('help.wallets.not_read')].filter(Boolean).join(' '));
  } else {
    notes.push(txt('help.wallets.earlier'));
  }
  const head = notes.map(n => `<div class="notice">${esc(n)}</div>`).join('');

  if (!phrases.length && !near.length && !files.length && !addrs.length) {
    box.innerHTML = head + '<p class="empty">No wallets, seed phrases or '
      + 'addresses found in the files that were read.</p>'
      + `<div class="notice">${txt('help.absence_here_depends_shipped_wordlist_being_correct')}<code>${esc((wl && wl.sha256 || '').slice(0, 16))}…</code>${txt('help.compare_bip_39_s_english_txt_before')}</div>`;
    tabCount('triage', 0);
    return;
  }

  const parts = [];

  if (phrases.length) {
    const even = phrases.filter(h => !h.uneven).length;
    const row = (h, i) => `
      <div class="result ${h.uneven ? '' : 'match-notable'}" data-w="p" data-i="${i}">
        <div class="top">
          <span class="kind">${txt('ui.words_words_checksum_holds', { words: h.words })}</span>
          <span class="off">0x${fmt.hex(h.offset)}</span>
        </div>
        <div class="name js-phrase">${esc(h.redacted || '')}</div>
        <div class="path">${esc(h.path || h.name || '')}</div>
        <div class="meta">${h.phrase
          ? '<button class="linkish js-reveal">Reveal phrase</button>'
          : 'phrase not stored in the case'}${h.shares_words_with
          ? `<div>${esc(txt('help.wallets.shares', { n: h.shares_words_with }))}</div>` : ''}</div>
      </div>`;
    if (even) {
      parts.push(`<div class="results-head">${txt('ui.phrases_seed_phrase_s_checksum_verified', { phrases: even })}</div>`);
      parts.push(phrases.slice(0, even).map(row).join(''));
    }
    if (even < phrases.length) {
      parts.push(`<div class="results-head">${txt('help.wallets.uneven', { n: (phrases.length - even).toLocaleString() })}</div>`);
      parts.push(phrases.slice(even).map((h, i) => row(h, even + i)).join(''));
    }
  }

  if (near.length) {
    const nearTotal = r.near_miss_count || near.length;
    parts.push(`<div class="results-head">${txt('ui.wallets.near_miss', {
        count: nearTotal, n: nearTotal.toLocaleString() })}${
        nearTotal > near.length
          ? ` · first ${near.length} kept` : ''}</div>`);
    parts.push(near.map((h, i) => `
      <div class="result" data-w="n" data-i="${i}">
        <div class="top">
          <span class="kind">${txt('ui.words_words_checksum_failed', { words: h.words })}</span>
          <span class="off">0x${fmt.hex(h.offset)}</span>
        </div>
        <div class="name">${esc(h.redacted || '')}</div>
        <div class="path">${esc(h.path || h.name || '')}</div>
      </div>`).join(''));
  }

  if (files.length) {
    parts.push(`<div class="results-head">${txt('ui.files_wallet_file_s', { files: files.length })}</div>`);
    parts.push(files.map((f, i) => `
      <div class="result match-notable" data-w="f" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(f.kind || '')}</span>
          <span class="off">${f.size != null ? fmt.bytes(f.size) : ''}</span>
        </div>
        <div class="name">${esc(f.name || '')}</div>
        <div class="path">${esc(f.path || '')}</div>
        <div class="meta">${esc(f.form || '')}</div>
      </div>`).join(''));
  }

  if (addrs.length) {
    const shown = addrs.slice(0, 500);
    parts.push(`<div class="results-head">${txt('ui.wallets.addresses', {
        count: r.address_count || addrs.length,
        n: (r.address_count || addrs.length).toLocaleString() })}${
        r.unverified_count == null ? '' : ` · ${[
          txt('ui.wallets.checked', { n: (r.address_count - r.unverified_count).toLocaleString() }),
          r.unverified_count && txt('ui.wallets.unchecked', { n: r.unverified_count.toLocaleString() })]
          .filter(Boolean).join(' · ')}`}${
        (r.address_count || 0) > shown.length
          ? ` · first ${shown.length} shown` : ''}</div>`);
    parts.push(shown.map((a, i) => `
      <div class="result ${a.secret ? 'match-notable' : ''}"
           data-w="a" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(a.kind || '')}</span>
          <span class="off">0x${fmt.hex(a.offset)}</span>
        </div>
        <div class="name">${esc(a.value || '')}</div>
        <div class="path">${esc(a.path || '')}</div>
        <div class="meta">${esc(a.form || '')}${
          a.unverified ? ' · not verifiable here' : ''}</div>
      </div>`).join(''));
  }

  box.innerHTML = head + parts.join('');

  box.querySelectorAll('.js-reveal').forEach(btn => {
    btn.addEventListener('click', ev => {
      ev.stopPropagation();
      const row = btn.closest('.result');
      const h = phrases[+row.dataset.i];
      row.querySelector('.js-phrase').textContent = h.phrase;
      btn.remove();
    });
  });

  bindResults(box, el => {
    const f = { p: phrases, n: near, f: files, a: addrs }[el.dataset.w]?.[+el.dataset.i];
    if (f && f.entry) openHit({ ...f.entry, entry: f.entry, offset: f.offset }, part);
  });
  tabCount('triage', phrases.length + files.length + (r.address_count || 0));
}

// Rows of a result, with the ones that match what is typed above them.
function artRows(box, head, items, row, words, part, entryOf,
                 gone = x => x.deleted) {
  const LIMIT = 2000;
  box.innerHTML = head + `
    <input class="art-filter" type="search" aria-label="${esc(txt('ui.art.filter'))}"
           placeholder="${esc(txt('ui.art.filter'))}">
    <div class="art-rows"></div>`;
  const list = box.querySelector('.art-rows');
  const draw = () => {
    const want = box.querySelector('.art-filter').value.trim().toLowerCase();
    const hits = want ? items.filter(x => words(x).toLowerCase().includes(want)) : items;
    list.innerHTML = (hits.length > LIMIT
      ? `<p class="hint">${esc(txt('ui.art.first_shown', { shown: LIMIT.toLocaleString(), total: hits.length.toLocaleString() }))}</p>` : '')
      + (rowsApart(hits, gone, row, { most: LIMIT })
         || `<p class="empty">${txt('ui.art.no_match')}</p>`);
    bindResults(list, el => {
      const e = entryOf(hits[+el.dataset.i]);
      if (e) openHit({ ...e, entry: e }, part);
    });
  };
  box.querySelector('.art-filter').addEventListener('input', draw);
  draw();
  tabCount('triage', items.length);
}

// The Windows folder a row is from, where a volume has more than one.
const windowsOf = x => (x.windows ? txt('ui.windows.from', { path: x.windows }) : null);

// The folder an upgrade left the earlier Windows in, for a file inside it.
// Both have logs and users of the same names.
const earlierWindows = path =>
  ((path || '').match(/^.*?\/windows\.old(?=\/)/i) || [null])[0];
const logName = l => {
  const old = earlierWindows(l.source);
  return (l.name || '') + (old ? ` (${old})` : '');
};

const artNotes = list => (list || []).map(f =>
  `<div class="notice">${esc(f)}</div>`).join('');

function renderTasks(r, part) {
  const box = $('#art-results');
  const items = r.items || [];
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.tasks.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  // What someone added comes before what Windows came with.
  const own = t => /^\\Microsoft\\/i.test(t.path || '');
  const sorted = [...items].sort((a, b) =>
    (b.findings.length > 0) - (a.findings.length > 0) || own(a) - own(b)
    || (b.last_run || b.last_run_local || '').localeCompare(a.last_run || a.last_run_local || ''));
  const row = (t, i) => `
    <div class="result ${t.findings.length ? 'match-notable' : ''}" data-i="${i}">
      <div class="top"><span class="kind">${esc([
        t.enabled === false ? txt('ui.tasks.disabled') : null,
        t.hidden ? txt('ui.tasks.hidden') : null,
        t.old_format ? '.job' : null].filter(Boolean).join(' · ') || txt('ui.tasks.task'))}</span>
        <span class="off">${esc(t.user_name || t.user || '')}</span></div>
      <div class="name">${esc(t.path || '')}</div>
      <div class="path">${esc(t.summary || '')}</div>
      ${t.triggers.length ? `<div class="sub">${esc(t.triggers.join('; '))}</div>` : ''}
      ${t.findings.map(f => `<div class="sub">${esc(f)}</div>`).join('')}
      <div class="meta">${[
        t.last_run ? txt('ui.tasks.last_run', { when: fmt.time(t.last_run) }) : null,
        t.last_run_local ? esc(txt('ui.tasks.last_run_local', { when: t.last_run_local.replace('T', ' ') })) : null,
        t.last_run && t.last_result ? esc(txt('ui.tasks.result', { code: '0x' + t.last_result.toString(16) })) : null,
        t.created ? txt('ui.tasks.created', { when: fmt.time(t.created) }) : null,
        t.author ? esc(t.author) : null,
        windowsOf(t) ? esc(windowsOf(t)) : null].filter(Boolean).join(' · ')}</div>
    </div>`;
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.tasks.head', {
    count: items.length, notable: items.filter(t => t.findings.length).length }))}</div>`,
    sorted, row, t => [t.path, t.summary, t.user, t.user_name, t.author, t.windows, ...t.triggers].join(' '),
    part, t => t.entry);
}

function renderSrum(r, part) {
  const box = $('#art-results');
  const items = r.programs || [];
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.srum.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const row = (p, i) => `
    <div class="result" data-i="${i}">
      <div class="top"><span class="kind">${p.sent || p.received
        ? esc(txt('ui.srum.network', { sent: fmt.bytes(p.sent || 0), received: fmt.bytes(p.received || 0) }))
        : ''}</span>
        <span class="off">${esc(p.user || '')}</span></div>
      <div class="name">${esc(p.program || '')}${p.services ? ' ' + esc(p.services) : ''}</div>
      <div class="path">${esc(p.path || p.package || '')}</div>
      <div class="meta">${[
        p.ran_last ? txt('ui.srum.ran', { when: fmt.time(p.ran_last) })
          : txt('ui.srum.recorded', { when: fmt.time(p.last) }),
        p.focus_seconds ? esc(txt('ui.srum.focus', { minutes: (p.focus_seconds / 60).toFixed(1) })) : null,
        p.read || p.written ? esc(txt('ui.srum.disk', { read: fmt.bytes(p.read || 0), written: fmt.bytes(p.written || 0) })) : null,
        windowsOf(p) ? esc(windowsOf(p)) : null,
      ].filter(Boolean).join(' · ')}</div>
    </div>`;
  const other = (r.other || []).map(o => `${o.name} (${o.rows.toLocaleString()})`);
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.srum.head', { count: items.length }))}</div>
    <p class="hint">${txt('help.srum.what')}</p>` + (other.length
      ? `<p class="hint">${esc(txt('help.srum.other', { tables: other.join(', ') }))}</p>` : ''),
    items, row, p => [p.program, p.path, p.package, p.user, p.services, p.windows].join(' '),
    part, p => (r.entries || {})[p.windows] || r.entry);
}

// Notes, a count and what the list does and does not say.
const artHead = (r, mode, count, more = {}) => artNotes(r.findings)
  + `<div class="results-head">${esc(txt(`ui.${mode}.head`, { count, ...more }))}</div>
     <p class="hint">${esc(txt(`help.${mode}.what`))}</p>`;

function artNone(r, mode) {
  $('#art-results').innerHTML = artNotes(r.findings)
    + `<p class="empty">${esc(txt(`ui.${mode}.none`))}</p>`;
  tabCount('triage', 0);
}

const metaLine = parts => parts.filter(Boolean).map(esc).join(' · ');

// The last part of a program's path; an app has a name and no path.
const programName = p => (p || '').split('\\').pop();

function renderBam(r, part) {
  const items = r.items || [];
  if (!items.length) return artNone(r, 'bam');
  const row = (x, i) => `
    <div class="result" data-i="${i}">
      <div class="top"><span class="kind">${esc(txt(x.package ? 'ui.bam.package' : 'ui.bam.program'))}</span>
        <span class="off">${esc(x.user || x.user_id || '')}</span></div>
      <div class="name">${esc(programName(x.program))}</div>
      ${x.package ? '' : `<div class="path">${esc(x.program)}</div>`}
      <div class="meta">${metaLine([
        x.last_run ? txt('ui.bam.last_run', { when: fmt.time(x.last_run) }) : null,
        x.moderator === 'BAM' ? null : x.moderator, windowsOf(x)])}</div>
    </div>`;
  artRows($('#art-results'), artHead(r, 'bam', items.length), items, row,
          x => [x.program, x.user, x.user_id, x.windows].join(' '), part, x => x.entry);
}

function renderAccess(r, part) {
  const items = r.items || [];
  if (!items.length) return artNone(r, 'access');
  const times = x => (!x.started ? txt('ui.access.no_time')
    : x.in_use ? txt('ui.access.in_use', { from: fmt.time(x.started) })
    : !x.stopped || x.stopped === x.started ? txt('ui.access.at', { when: fmt.time(x.started) })
    : txt('ui.access.from_to', { from: fmt.time(x.started), to: fmt.time(x.stopped) }));
  const row = (x, i) => `
    <div class="result ${x.blocked ? 'match-notable' : ''}" data-i="${i}">
      <div class="top"><span class="kind">${esc(x.what)}</span>
        <span class="off">${esc(x.user || x.user_id || '')}</span></div>
      <div class="name">${esc(programName(x.program))}</div>
      ${x.package ? '' : `<div class="path">${esc(x.program)}</div>`}
      <div class="meta">${metaLine([times(x),
        x.started ? txt(x.kept === 'history' ? 'ui.access.history' : 'ui.access.last') : null,
        x.permission ? txt('ui.access.permission', { choice: x.permission }) : null,
        x.blocked ? txt('ui.access.blocked') : null, windowsOf(x)])}</div>
    </div>`;
  artRows($('#art-results'), artHead(r, 'access', items.length,
                                     { used: items.filter(x => x.started).length }),
          items, row, x => [x.what, x.program, x.user, x.user_id, x.permission,
                            x.windows].join(' '), part, x => x.entry);
}

function renderPowershell(r, part) {
  const items = r.items || [], files = r.files || [];
  if (!files.length) return artNone(r, 'powershell');
  const row = (x, i) => {
    const f = files[x.file];
    return `
    <div class="result" data-i="${i}">
      <div class="top"><span class="kind">${esc(f.host)}</span>
        <span class="off">${esc(f.user || '')}</span></div>
      <div class="name" style="white-space:pre-wrap">${esc(x.command)}</div>
      <div class="path">${esc(f.path)}</div>
      <div class="meta">${metaLine([
        txt('ui.powershell.number', { n: x.number, count: f.count }),
        f.modified ? txt('ui.powershell.changed', { when: fmt.time(f.modified) }) : null,
        f.deleted ? txt('ui.powershell.deleted') : null])}</div>
    </div>`;
  };
  const empty = files.filter(f => !f.count).map(f =>
    `<p class="hint">${esc(txt('ui.powershell.empty', { path: f.path }))}</p>`).join('');
  artRows($('#art-results'), artHead(r, 'powershell', items.length, {
    files: txt('ui.powershell.files', { count: files.length }) }) + empty,
          items, row, x => [x.command, files[x.file].user, files[x.file].path].join(' '),
          part, x => files[x.file].entry, x => files[x.file].deleted);
}

function renderDefender(r, part) {
  const items = r.items || [];
  if (!items.length) return artNone(r, 'defender');
  // What Defender names for its own use only is a digest.
  const shown = x => (x.resources || []).filter(q => !/^internal/.test(q.type));
  const row = (x, i) => `
    <div class="result match-notable" data-i="${i}">
      <div class="top"><span class="kind">${metaLine([x.severity, x.category, x.status])}</span>
        <span class="off">${esc(x.user || '')}</span></div>
      <div class="name">${esc(x.threat)}</div>
      ${shown(x).map(q => `<div class="path">${esc(q.type)}: ${esc(q.path)}</div>${
        q.md5 || q.sha1 || q.sha256 ? `<div class="meta">${metaLine([
          q.size ? txt('ui.defender.size', { size: fmt.bytes(q.size) }) : null,
          q.md5 ? `MD5 ${q.md5}` : null, q.sha1 ? `SHA-1 ${q.sha1}` : null,
          q.sha256 ? `SHA-256 ${q.sha256}` : null])}</div>` : ''}`).join('')}
      <div class="meta">${metaLine([
        x.detected ? txt('ui.defender.detected', { when: fmt.time(x.detected) }) : null,
        x.dealt_with ? txt('ui.defender.dealt_with', { when: fmt.time(x.dealt_with) }) : null,
        x.process ? txt('ui.defender.process', { path: x.process }) : null,
        x.source ? txt('ui.defender.source', { what: x.source }) : null,
        x.origin ? txt('ui.defender.origin', { what: x.origin }) : null,
        x.execution ? txt('ui.defender.execution', { what: x.execution }) : null,
        x.error ? txt('ui.defender.error', { code: x.error }) : null,
        x.quarantine ? txt('ui.defender.held', { id: x.quarantine }) : null,
        x.deleted ? txt('ui.defender.deleted') : null, windowsOf(x)])}</div>
    </div>`;
  artRows($('#art-results'), artHead(r, 'defender', items.length), items, row,
          x => [x.threat, x.user, x.process, x.category, x.status, x.windows,
                ...(x.resources || []).flatMap(q => [q.path, q.md5, q.sha1, q.sha256])].join(' '),
          part, x => x.entry);
}

function renderWinsearch(r, part) {
  const box = $('#art-results');
  const items = r.items || [];
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.winsearch.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const row = (x, i) => `
    <div class="result ${x.gone ? 'match-notable' : ''}" data-i="${i}">
      <div class="top"><span class="kind">${esc(x.gone ? txt('ui.winsearch.gone')
        : x.type || x.kind || '')}</span>
        <span class="off">${x.size != null ? fmt.bytes(x.size) : ''}</span></div>
      <div class="name">${esc(x.title || x.name || '')}</div>
      <div class="path">${esc(x.path || x.url || '')}</div>
      ${x.summary ? `<div class="sub">${esc(x.summary.slice(0, 300))}</div>` : ''}
      <div class="meta">${[
        x.from || x.from_address ? esc(x.from || x.from_address) : null,
        x.modified ? txt('ui.winsearch.modified', { when: fmt.time(x.modified) }) : null,
        x.indexed ? txt('ui.winsearch.indexed', { when: fmt.time(x.indexed) }) : null,
        x.owner ? esc(x.owner) : null].filter(Boolean).join(' · ')}</div>
    </div>`;
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.winsearch.head', {
    count: r.total ?? items.length, gone: r.gone || 0 }))}</div>`,
    items, row, x => [x.path, x.url, x.name, x.title, x.summary, x.owner, x.from, x.from_address].join(' '),
    part, x => x.entry);
}

function renderAppUsage(r, part) {
  const box = $('#art-results');
  const items = r.items || [];
  const other = (r.other || []).map(o => o.rows ? `${o.name} (${o.rows.toLocaleString()})` : o.name);
  const unshown = other.length
    ? `<details class="hint"><summary>${esc(txt('ui.appusage.other', { count: other.length }))}</summary>${esc(other.join(', '))}</details>` : '';
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.appusage.none')}</p>` + unshown;
    tabCount('triage', 0);
    return;
  }
  const lasted = s => s < 60 ? txt('ui.appusage.seconds', { n: Math.round(s) })
    : txt('ui.appusage.minutes', { n: (s / 60).toFixed(1) });
  const row = (x, i) => `
    <div class="result" data-i="${i}">
      <div class="top"><span class="kind">${esc(txt(`ui.appusage.${x.kind}`))}</span>
        <span class="off">${x.seconds != null ? esc(lasted(x.seconds)) : ''}</span></div>
      <div class="name">${esc(x.url || x.site || x.title || x.app || txt('ui.appusage.unnamed'))}</div>
      <div class="path">${esc([x.url || x.site || x.title ? x.app : null, x.version].filter(Boolean).join(' '))}</div>
      <div class="meta">${[
        ['install', 'remove'].includes(x.kind) ? fmt.time(x.start)
          : txt('ui.appusage.span', {
            from: x.start ? fmt.time(x.start) : txt('ui.appusage.not_recorded'),
            to: x.end ? fmt.time(x.end) : txt('ui.appusage.not_recorded') }),
        x.device ? esc(txt('ui.appusage.device', { device: x.device })) : null,
        esc(x.records.join(', '))].filter(Boolean).join(' · ')}</div>
    </div>`;
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.appusage.head', {
    count: r.total ?? items.length }))}</div>
    <p class="hint">${txt('help.appusage.what')}</p>` + unshown,
    items, row, x => [x.app, x.url, x.site, x.title, x.device, x.start, x.source,
      ...x.records].join(' '),
    part, x => (r.sources || {})[x.source]);
}

function renderAutostart(r, part) {
  const box = $('#art-results');
  const items = r.items || [];
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.autostart.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const two = n => String(n).padStart(2, '0');
  // A key that is left out of a time stands for every one.
  const time = t => [
    t.month != null ? txt('ui.autostart.month', { n: t.month }) : null,
    t.day != null ? txt('ui.autostart.day', { n: t.day }) : null,
    t.weekday != null ? txt(`ui.autostart.weekday.${t.weekday % 7}`) : null,
    t.hour != null && t.minute != null ? `${two(t.hour)}:${two(t.minute)}`
      : t.hour != null ? txt('ui.autostart.hour', { n: two(t.hour) })
        : t.minute != null ? txt('ui.autostart.minute', { n: two(t.minute) }) : null,
  ].filter(Boolean).join(' ');
  const when = (w, x) => w.at === 'load'
    ? txt(x.kind === 'daemon' ? 'ui.autostart.when.start' : 'ui.autostart.when.login')
    : txt(`ui.autostart.when.${w.at}`, {
      n: w.seconds, what: w.at === 'calendar' ? w.times.map(time).join(', ') : w.what });
  const state = s => {
    const what = s.by === 'launchd'
      ? txt(s.off ? 'ui.autostart.launchd_off' : 'ui.autostart.launchd_on')
      : txt('ui.autostart.listed', { state: [
        txt(s.enabled ? 'ui.autostart.enabled' : 'ui.autostart.disabled'),
        txt(s.allowed ? 'ui.autostart.allowed' : 'ui.autostart.refused'),
        txt(s.notified ? 'ui.autostart.notified' : 'ui.autostart.not_notified')].join(', ') });
    return s.user ? txt('ui.autostart.for', { what, user: s.user }) : what;
  };
  const about = x => [
    x.deleted ? txt('ui.autostart.deleted') : null,
    x.off && !x.states.some(s => s.by === 'launchd') ? txt('ui.autostart.off_itself') : null,
    x.kind === 'setting' ? txt('ui.autostart.no_file') : null,
    x.missing ? txt('ui.autostart.missing', { path: x.file || '' }) : null,
    x.earlier ? txt('ui.autostart.earlier') : null,
    ...x.states.map(state)].filter(Boolean);
  const row = (x, i) => `
    <div class="result ${x.deleted ? 'match-notable' : ''}" data-i="${i}">
      <div class="top"><span class="kind">${esc(txt(`ui.autostart.${x.kind}`))}</span>
        <span class="off">${x.system ? esc(txt('ui.autostart.apple')) : ''}</span></div>
      <div class="name">${esc(x.name || x.label || x.program || txt('ui.autostart.unnamed'))}</div>
      <div class="path">${esc(x.arguments.length > 1 ? x.arguments.join(' ') : x.program || x.file || '')}</div>
      ${about(x).map(n => `<div class="sub">${esc(n)}</div>`).join('')}
      <div class="meta">${[
        ...x.when.map(w => when(w, x)),
        x.hidden ? txt('ui.autostart.hidden') : null,
        x.user ? txt('ui.autostart.user', { user: x.user }) : null,
        x.runs_as ? txt('ui.autostart.runs_as', { user: x.runs_as }) : null,
        x.container ? txt('ui.autostart.inside', { app: x.container }) : null,
        x.developer, x.volume ? txt('ui.autostart.volume', { name: x.volume }) : null,
        x.source].filter(Boolean).map(esc).join(' · ')}</div>
    </div>`;
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.autostart.head', {
    count: r.total ?? items.length, apple: items.filter(x => x.system).length }))}</div>
    <p class="hint">${txt('help.autostart.what')}</p>`,
    items, row, x => [x.name, x.label, x.program, x.file, x.user, x.developer, x.source,
      ...x.arguments].join(' '),
    part, x => (r.sources || {})[x.source]);
}

function renderMessages(r, part) {
  const box = $('#art-results');
  const items = r.messages || [];
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.messages.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  // A file's place in the text is marked by a character that shows as a box.
  const said = m => (m.text || '').replace(/\ufffc/g, ' ').trim();
  const who = m => m.from_me ? txt('ui.messages.owner') : m.sender || txt('ui.messages.nobody');
  const chat = m => m.chat_name || (m.people || []).join(', ') || m.chat || '';
  const kind = m => [
    m.deleted ? txt('ui.messages.recovered') : m.removed ? txt('ui.messages.deleted') : null,
    m.kind === 'message' ? txt(m.from_me ? 'ui.messages.sent' : 'ui.messages.received')
      : txt(`ui.messages.${m.kind}`), m.service].filter(Boolean).join(' · ');
  const where = m => {
    if ((m.people || []).length > 1 || m.chat_name) {
      return txt('ui.messages.from_in', { who: who(m), chat: chat(m) });
    }
    return m.kind === 'message' && !m.from_me && m.sender
      ? txt('ui.messages.from', { who: m.sender })
      : chat(m) ? txt(m.from_me ? 'ui.messages.to' : 'ui.messages.with', { chat: chat(m) }) : '';
  };
  const file = a => [a.name || a.path || txt('ui.messages.unnamed'),
    a.bytes ? fmt.bytes(a.bytes) : null,
    a.preview ? txt('ui.messages.preview') : null,
    a.entry ? null : txt('ui.messages.not_here')].filter(Boolean).join(', ');
  const row = (m, i) => `
    <div class="result ${m.deleted || m.removed ? 'match-notable' : ''}" data-i="${i}">
      <div class="top"><span class="kind">${esc(kind(m))}</span>
        <span class="off">${m.at ? fmt.time(m.at) : ''}</span></div>
      <div class="name">${esc(m.kind === 'message' ? said(m) || (m.attachments.length
        ? txt('ui.messages.only_files') : txt('ui.messages.no_text'))
        : `${who(m)} ${said(m)}`)}</div>
      <div class="path">${esc(where(m))}</div>
      ${m.attachments.map(a => `<div class="sub">${esc(txt('ui.messages.file', { file: file(a) }))}</div>`).join('')}
      ${m.edits.map(x => `<div class="sub">${esc(txt('ui.messages.earlier', {
        when: x.at ? fmt.time(x.at) : '', text: x.text || txt('ui.messages.no_text') }))}</div>`).join('')}
      ${m.notes.map(n => `<div class="sub">${esc(n)}</div>`).join('')}
      <div class="meta">${[
        m.removed_at ? txt('ui.messages.deleted_at', { when: fmt.time(m.removed_at) }) : null,
        m.delivered_at ? txt('ui.messages.delivered', { when: fmt.time(m.delivered_at) }) : null,
        m.read_at ? txt(m.from_me ? 'ui.messages.read_there' : 'ui.messages.read_here', { when: fmt.time(m.read_at) }) : null,
        m.own ? esc(txt('ui.messages.own', { own: m.own })) : null,
        m.deleted ? esc(txt('ui.messages.place', { from: m.from, page: m.page || '' })) : null,
        Object.keys(r.sources || {}).length > 1 ? esc(m.source) : null,
      ].filter(Boolean).join(' · ')}</div>
    </div>`;
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.messages.head', {
    count: r.total ?? items.length, deleted: items.filter(m => m.deleted || m.removed).length }))}</div>
    ${items.some(m => m.deleted) ? `<div class="notice">${txt('help.messages.recovered')}</div>` : ''}
    <p class="hint">${txt('help.messages.what')}</p>`,
    items, row, m => [m.text, m.sender, m.chat, m.chat_name, m.own, m.service, kind(m),
      ...(m.people || []), ...m.notes, ...m.edits.map(x => x.text),
      ...m.attachments.map(a => `${a.name} ${a.path}`)].join(' '),
    part, m => (m.attachments.find(a => a.entry) || (r.sources || {})[m.source] || {}).entry);
}

function renderPrefetch(r, part) {
  const box = $('#art-results');
  const items = r.items || [];
  const notes = [];
  if (!r.decompressor) {
    notes.push(txt('help.lzxpress_decompressor_host_compressed_prefetch_files_read'));
  } else if (r.decompressor === 'os') {
    notes.push(txt('help.compressed_prefetch_decoded_using_operating_system_s'));
  }
  if (r.failed) notes.push(txt('ui.prefetch.failed', { count: r.failed }));
  if (r.reused) notes.push(txt('ui.prefetch.reused', { count: fmt.count(r.reused) }));
  if (r.undecoded) notes.push(txt('messages.undecoded_file_s_could_decompressed', { undecoded: r.undecoded }));
  const head = notes.map(n => `<div class="notice">${esc(n)}</div>`).join('');

  if (!items.length) {
    box.innerHTML = head + `<p class="empty">${txt('ui.prefetch_volume')}</p>`;
    tabCount('triage', 0);
    return;
  }
  box.innerHTML = head + `<div class="results-head">${esc(txt('ui.prefetch.head', {
    files: fmt.count(items.length),
    names: fmt.count(new Set(items.map(p => p.name)).size) }))}</div>` +
    rowsApart(items, fromGone, (p, i) => `
      <div class="result ${p.undecoded ? 'match-notable' : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${p.run_count != null ? p.run_count + ' run(s)'
            : 'prefetch'}${goneMark(fromGone(p))}</span>
          <span class="off">${p.file_count ? p.file_count + ' files' : ''}</span>
        </div>
        <div class="name">${esc(p.name || '(unnamed)')}</div>
        <div class="path">${esc(p.source || '')}</div>
        <div class="meta">${p.last_run ? 'last run ' + fmt.time(p.last_run)
          : (p.undecoded ? 'compressed — not decoded' : 'no run time')}${
          p.run_times?.length > 1 ? ' · ' + esc(txt('ui.prefetch.earlier', {
            when: p.run_times.filter(t => t !== p.last_run)
              .map(fmt.time).join(', ') })) : ''}</div>
      </div>`);
  bindResults(box, el => {
    const p = items[+el.dataset.i];
    if (p.entry) openHit({ ...p.entry, entry: p.entry }, part);
  });
  tabCount('triage', items.length);
}

const EVENTS_SHOWN = 1500;

function renderEvents(r, part) {
  const box = $('#art-results');
  const logs = r.logs || [];
  const events = r.events || [];
  const notes = [
    r.note,
    r.truncated ? txt('ui.events.truncated', {
      total: fmt.count(r.total_events), kept: fmt.count(events.length) }) : null,
    logs.some(l => l.deleted) ? txt('ui.events.deleted_note', {
      n: logs.filter(l => l.deleted).length }) : null,
    ...logs.filter(l => l.error).map(l => txt(
      l.deleted ? 'ui.events.log_error_deleted' : 'ui.events.log_error',
      { name: l.source || l.name, error: l.error })),
    ...logs.flatMap(l => (l.findings || []).map(f => `${logName(l)}: ${f}`)),
  ].filter(Boolean).map(n => `<div class="notice">${esc(n)}</div>`).join('');
  if (!events.length) {
    box.innerHTML = notes + `<p class="empty">${txt('ui.events.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const withRecords = logs.map((l, i) => ({ ...l, i }))
    .filter(l => l.records);
  box.innerHTML = notes + `
    <div class="results-head">${esc(txt('ui.events.summary', {
      events: fmt.count(events.length), logs: withRecords.length }))}</div>
    <div class="events-controls">
      <input type="text" id="ev-q" class="dv-filter"
             placeholder="${esc(txt('ui.events.filter'))}">
      <select id="ev-log"><option value="">${txt('ui.events.all_logs')}</option>${
        withRecords.map(l => `<option value="${l.i}">${esc(logName(l))}${
          l.deleted ? ' ' + esc(txt('ui.events.deleted_tag')) : ''} (${
          fmt.count(l.records)})</option>`).join('')}</select>
      <label class="row"><input type="checkbox" id="ev-hide-deleted">
        <span>${txt('ui.events.hide_deleted')}</span></label>
      <label class="row"><input type="checkbox" id="ev-described">
        <span>${txt('ui.events.described_only')}</span></label>
    </div>
    <div id="ev-list"></div>`;
  const draw = () => {
    const q = ($('#ev-q').value || '').trim().toLowerCase();
    const log = $('#ev-log').value;
    const described = $('#ev-described').checked;
    const hideDeleted = $('#ev-hide-deleted').checked;
    const hits = [];
    for (let i = events.length - 1; i >= 0; i--) {
      const e = events[i];
      if (log !== '' && e.log !== +log) continue;
      if (hideDeleted && e.deleted) continue;
      if (described && !e.description) continue;
      if (q && ![e.event_id, e.provider, e.description, e.computer, e.channel]
          .some(v => v != null && String(v).toLowerCase().includes(q))) continue;
      hits.push(i);
    }
    const shown = hits.slice(0, EVENTS_SHOWN);
    $('#ev-list').innerHTML = (hits.length > shown.length
      ? `<p class="hint">${esc(txt('ui.events.showing', {
          shown: fmt.count(shown.length), matched: fmt.count(hits.length) }))}</p>`
      : '') + rowsApart(hits, i => events[i].deleted || events[i].leftover, i => {
        const e = events[i];
        const l = logs[e.log] || {};
        return `<div class="result" data-i="${i}">
          <div class="top"><span class="kind">${esc(e.event_id ?? '—')}${
            e.level ? ' · ' + esc(e.level) : ''}</span>${
            e.deleted ? ` <span class="flag warn" title="${esc(
              txt('ui.events.deleted_title'))}">${
              txt('ui.events.deleted_flag')}</span>` : ''}${
            e.damaged ? ` <span class="flag warn" title="${esc(
              txt('ui.events.damaged_title'))}">${
              txt('ui.events.damaged_flag')}</span>` : ''}${
            e.leftover ? ` <span class="flag warn" title="${esc(
              txt('ui.events.leftover_title'))}">${
              txt('ui.events.leftover_flag')}</span>` : ''}
            <span class="off">${esc(fmt.time(e.time))}</span></div>
          <div class="name">${e.description ? esc(e.description)
            : `<span class="dim">${txt('ui.events.no_description')}</span>`}</div>
          <div class="path">${esc(e.provider || '')} · ${esc(logName(l))}${
            e.computer ? ' · ' + esc(e.computer) : ''}</div>
        </div>`;
      }, { most: EVENTS_SHOWN });
    bindResults($('#ev-list'), el => {
      const e = events[+el.dataset.i];
      const l = logs[e.log];
      if (l && l.entry) openHit({ ...l.entry, entry: l.entry }, part);
    });
  };
  $('#ev-q').addEventListener('input', draw);
  $('#ev-log').addEventListener('change', draw);
  $('#ev-described').addEventListener('change', draw);
  $('#ev-hide-deleted').addEventListener('change', draw);
  draw();
  tabCount('triage', events.length);
}

function renderLinuxLogs(r, part) {
  const box = $('#art-results');
  const logs = r.logs || [];
  const events = r.events || [];
  const notes = artNotes([
    ...(r.findings || []),
    ...(r.truncated ? [txt('ui.linuxlogs.truncated', {
      total: fmt.count(r.total_events), kept: fmt.count(events.length) })] : []),
    ...logs.filter(l => l.error).map(l => txt(
      l.deleted ? 'ui.events.log_error_deleted' : 'ui.events.log_error',
      { name: l.source || l.name, error: l.error })),
    ...logs.flatMap(l => (l.findings || []).map(f => `${l.source || l.name}: ${f}`)),
  ]);
  if (!events.length) {
    box.innerHTML = notes + `<p class="empty">${txt('ui.linuxlogs.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const withRecords = logs.map((l, i) => ({ ...l, i })).filter(l => l.records);
  const kinds = ['signin', 'failed', 'command', 'account'];
  box.innerHTML = notes + `
    <div class="results-head">${esc(txt('ui.events.summary', {
      events: fmt.count(events.length), logs: withRecords.length }))}</div>
    <div class="events-controls">
      <input type="text" id="ll-q" class="dv-filter"
             placeholder="${esc(txt('ui.linuxlogs.filter'))}">
      <select id="ll-about" aria-label="${esc(txt('ui.linuxlogs.about'))}">
        <option value="">${txt('ui.linuxlogs.every')}</option>${kinds.map(k =>
          `<option value="${k}">${txt('ui.linuxlogs.about.' + k)} (${
            fmt.count(events.filter(e => e.about === k).length)})</option>`).join('')}</select>
      <select id="ll-log" aria-label="${esc(txt('ui.linuxlogs.log'))}">
        <option value="">${txt('ui.events.all_logs')}</option>${
        withRecords.map(l => `<option value="${l.i}">${esc(l.source || l.name)}${
          l.deleted ? ' ' + esc(txt('ui.events.deleted_tag')) : ''} (${
          fmt.count(l.records)})</option>`).join('')}</select>
    </div>
    <div id="ll-list"></div>`;
  const draw = () => {
    const q = $('#ll-q').value.trim().toLowerCase();
    const about = $('#ll-about').value;
    const log = $('#ll-log').value;
    const hits = [];
    for (let i = events.length - 1; i >= 0; i--) {
      const e = events[i];
      if (log !== '' && e.log !== +log) continue;
      if (about && e.about !== about) continue;
      if (q && ![e.text, e.program, e.host, e.pid, e.unit, e.exe]
          .some(v => v && String(v).toLowerCase().includes(q))) continue;
      hits.push(i);
    }
    const shown = hits.slice(0, EVENTS_SHOWN);
    $('#ll-list').innerHTML = (hits.length > shown.length
      ? `<p class="hint">${esc(txt('ui.events.showing', {
          shown: fmt.count(shown.length), matched: fmt.count(hits.length) }))}</p>`
      : '') + (rowsApart(hits, i => events[i].deleted, i => {
        const e = events[i];
        const l = logs[e.log] || {};
        return `<div class="result ${e.about === 'failed' ? 'match-notable' : ''}" data-i="${i}">
          <div class="top"><span class="kind">${esc(e.program || '—')}${
            e.pid ? ' · ' + esc(e.pid) : ''}</span>${
            e.deleted ? ` <span class="flag warn" title="${esc(
              txt('ui.events.deleted_title'))}">${
              txt('ui.events.deleted_flag')}</span>` : ''}${
            e.guessed ? ` <span class="flag" title="${esc(
              txt('ui.linuxlogs.year_title'))}">${
              txt('ui.linuxlogs.year')}</span>` : ''}
            <span class="off">${esc(e.time ? fmt.time(e.time) : txt('ui.logins.no_time'))}</span></div>
          <div class="name">${esc(e.text || '')}</div>
          <div class="path">${[e.exe || e.unit, l.source || l.name, e.host]
            .filter(Boolean).map(esc).join(' · ')}</div>
        </div>`;
      }, { most: EVENTS_SHOWN }) || `<p class="empty">${txt('ui.art.no_match')}</p>`);
    bindResults($('#ll-list'), el => {
      const l = logs[events[+el.dataset.i].log];
      if (l && l.entry) openHit({ ...l.entry, entry: l.entry }, part);
    });
  };
  $('#ll-q').addEventListener('input', draw);
  $('#ll-about').addEventListener('change', draw);
  $('#ll-log').addEventListener('change', draw);
  draw();
  tabCount('triage', events.length);
}

function renderLogins(r, part) {
  const box = $('#art-results');
  const items = r.items || [];
  if (!items.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.logins.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const what = x => txt('ui.logins.' + (x.kind === 'clock' ? 'clock_' + x.clock : x.kind));
  const from = x => [...new Set([x.host, x.address])].filter(Boolean).join(' · ');
  const row = (x, i) => `
    <div class="result ${x.kind === 'failed' ? 'match-notable' : ''}" data-i="${i}">
      <div class="top"><span class="kind">${esc(what(x))}</span>${
        x.deleted ? ` <span class="flag warn" title="${esc(
          txt('ui.events.deleted_title'))}">${txt('ui.events.deleted_flag')}</span>` : ''}
        <span class="off">${esc(x.time ? fmt.time(x.time) : txt('ui.logins.no_time'))}</span></div>
      <div class="name">${esc(x.user || x.kernel
        || (x.uid != null ? txt('ui.logins.uid', { uid: x.uid }) : ''))}</div>
      <div class="path">${[x.line, from(x)].filter(Boolean).map(esc).join(' · ')}</div>
      <div class="meta">${[
        x.end ? esc(txt(x.ended_by === 'crash' ? 'ui.logins.before' : 'ui.logins.until', { when: fmt.time(x.end) })) : null,
        x.kind === 'session' ? esc(txt('ui.logins.how.' + (x.ended_by || 'none'))) : null,
        esc(x.source || '')].filter(Boolean).join(' · ')}</div>
    </div>`;
  const count = k => items.filter(x => x.kind === k).length;
  artRows(box, artNotes(r.findings) + `<div class="results-head">${esc(txt('ui.logins.head', {
    sessions: fmt.count(count('session')), failed: fmt.count(count('failed')),
    starts: fmt.count(count('boot')) }))}</div>`,
    items, row, x => [what(x), x.user, x.line, x.host, x.address, x.kernel, x.source].join(' '),
    part, x => x.entry);
}

function renderCommands(r, part) {
  const box = $('#art-results');
  const files = r.files || [];
  if (!r.items?.length) {
    box.innerHTML = artNotes(r.findings) + `<p class="empty">${txt('ui.commands.none')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const row = (x, i) => {
    const f = files[x.file];
    return `
    <div class="result" data-i="${i}">
      <div class="top"><span class="kind">${esc(f.shell)} · ${
        esc(txt('ui.commands.line', { line: x.line }))}</span>${
        f.deleted ? ` <span class="flag warn" title="${esc(
          txt('ui.events.deleted_title'))}">${txt('ui.events.deleted_flag')}</span>` : ''}
        <span class="off">${x.time ? esc(fmt.time(x.time)) : ''}</span></div>
      <div class="name">${esc(x.command)}</div>
      <div class="path">${esc(f.path)}</div>
    </div>`;
  };
  const untimed = files.filter(f => f.commands && !f.timed).map(f =>
    `${f.path}: ${txt('ui.commands.untimed', { when: f.modified ? fmt.time(f.modified) : '—' })}`);
  artRows(box, artNotes([...(r.findings || []), ...untimed]) + `<div class="results-head">${
    esc(txt('ui.commands.head', { commands: fmt.count(r.items.length), files: files.length }))}</div>`,
    r.items, row, x => [x.command, files[x.file].path].join(' '), part, x => files[x.file].entry,
    x => files[x.file].deleted);
}

function renderShellbags(r, part) {
  const box = $('#art-results');
  const users = r.users || [];
  const notes = [...(r.findings || []),
                 ...users.flatMap(u => u.findings || [])]
    .map(f => `<div class="notice">${esc(f)}</div>`).join('');
  const all = users.flatMap(u => (u.entries || [])
    .map(e => ({ ...e, user: u.user, hive: u.source,
                   windows: earlierWindows(u.source) })));
  if (!all.length) {
    box.innerHTML = notes + `<p class="empty">${txt('ui.shellbags_found')}</p>`;
    tabCount('triage', 0);
    return;
  }
  all.sort((a, b) => (b.last_opened || '').localeCompare(a.last_opened || ''));
  const who = [...new Set(users.map(u => u.user).filter(Boolean))];
  box.innerHTML = notes + `<div class="results-head">${
    txt('ui.shellbags.summary', { count: all.length,
      n: all.length.toLocaleString(), hives: users.length.toLocaleString() })}${
      who.length ? ' · ' + who.join(', ') : ''}</div>` +
    all.map((e, i) => `
      <div class="result ${e.kind === 'unknown' ? 'match-notable' : ''}" data-i="${i}">
        <div class="top"><span class="kind">${esc(e.kind)}</span>
          <span class="off">depth ${e.depth}</span></div>
        <div class="name">${esc(e.name || '')}</div>
        <div class="path">${esc(e.path || '')}</div>
        <div class="meta">${esc(e.last_opened
          ? txt('ui.shellbags.last_opened', { when: fmt.time(e.last_opened) })
          : e.key_written
            ? txt('ui.shellbags.key_written', { when: fmt.time(e.key_written) })
            : txt('ui.shellbags.no_time'))}${e.user ? ' · ' + esc(e.user) : ''}${
          windowsOf(e) ? ' · ' + esc(windowsOf(e)) : ''}</div>
      </div>`).join('');
  tabCount('triage', all.length);
}

function mailAddr(v) {
  // mbox gives a list of addresses; PST gives one already-formatted
  // display string (or nothing). Normalised to a single string either way.
  if (!v) return '';
  return Array.isArray(v) ? v.join(', ') : String(v);
}

function mailBody(m) {
  // What to show for a message's content, in the order this codebase's own
  // rule prefers: decoded plain text, then visible text lifted out of an
  // HTML-only part (never the markup itself, never rendered as HTML), then
  // an honest note that there is nothing readable to show.
  if (m.text) return { kind: 'text', text: m.text };
  if (m.body) return { kind: 'text', text: m.body };       // PST
  if (m.html_text) return { kind: 'html_text', text: m.html_text };
  if (m.html_bytes) return { kind: 'html_only', text: null };
  if (m.unparsed) return { kind: 'unparsed', text: null };
  return { kind: 'none', text: null };
}

function mailDetailHtml(m) {
  const rows = [
    ['From', mailAddr(m.from)], ['To', mailAddr(m.to)],
    ['Cc', mailAddr(m.cc)],
    ['Date', [m.date_raw, m.date && fmt.time(m.date)].filter(Boolean)
      .join(' = ')],
  ].filter(([, v]) => v);
  const body = mailBody(m);
  const bodyHtml = {
    text: textHTML(body.text || '', 'mail-body'),
    html_text: `<div class="notice">This message has no plain-text part; ` +
      `tags have been stripped from its HTML part to show the text ` +
      `below, which is not rendered as HTML.</div>` +
      textHTML(body.text || '', 'mail-body'),
    html_only: `<p class="empty">HTML-only message; no readable text ` +
      `could be lifted out of it.</p>`,
    unparsed: `<p class="empty">This message could not be parsed.</p>`,
    none: `<p class="empty">No body text recorded for this message.</p>`,
  }[body.kind];
  const atts = (m.attachments || []).map((a, i) => {
    const label = `${esc(a.filename || a.name || '(unnamed)')}${
      a.content_type ? ' · ' + esc(a.content_type) : ''}${
      (a.bytes ?? a.size) ? ' · ' + fmt.bytes(a.bytes ?? a.size) : ''}`;
    if (a.nid == null) return `<div class="mail-att">${label}</div>`;
    return `<div class="mail-att">
      <button class="linkish mail-load-att" data-i="${i}">${label} — view</button>
    </div>`;
  }).join('');
  return `<div class="mail-detail">
    <div class="mail-headers">${rows.map(([k, v]) =>
      `<div><strong>${k}:</strong> ${esc(v)}</div>`).join('')}</div>
    ${bodyHtml}
    ${atts ? `<div class="mail-attachments">${atts}</div>` : ''}
  </div>`;
}

async function loadMailAttachment(btn, m, part) {
  const a = (m.attachments || [])[+btn.dataset.i];
  const holder = btn.closest('.mail-att');
  btn.disabled = true;
  btn.textContent = txt('ui.render_registry.loading_value');
  const r = await api.get('mail/attachment', {
    part, entry: JSON.stringify(m.store_entry), msg: m.nid, att: a.nid,
  });
  btn.remove();
  if (r.error) {
    holder.insertAdjacentHTML('beforeend',
      `<p class="hint warn">${esc(r.error)}</p>`);
    return;
  }
  const bytes = Uint8Array.from(atob(r.preview || ''), c => c.charCodeAt(0));
  if (!bytes.length) {
    holder.insertAdjacentHTML('beforeend',
      `<p class="empty">${txt('ui.content_show')}</p>`);
    return;
  }
  const kind = sniff(bytes);
  let body;
  if (kind?.raster || (kind?.kind === 'image' && kind.mime)) {
    body = `<div class="pv-image"><img alt="" src="data:${
      kind.mime};base64,${r.preview}"></div>`;
  } else if (looksTextual(bytes)) {
    body = textHTML(decodeText(bytes), 'pv-text', !!r.truncated);
  } else {
    body = `<p class="pv-note">${txt('help.mail_attachment_no_inline_viewer', {
      content_type: esc(r.content_type || 'application/octet-stream'),
      size: fmt.bytes(r.bytes) })}${
      r.truncated ? ' (preview truncated)' : ''}</p>`;
  }
  holder.insertAdjacentHTML('beforeend',
    `<div class="mail-att-preview">${body}</div>`);
}

function renderMail(r, part) {
  const box = $('#art-results');
  const msgs = r.messages || [];
  const stores = r.stores || [];
  const notes = artNotes(r.findings);
  if (!msgs.length) {
    box.innerHTML = notes + `<p class="empty">${stores.length
      ? txt('help.mail.stores_found_no_messages', {
          count: stores.length,
          kinds: esc([...new Set(stores.map(x => x.kind).filter(Boolean))]
                     .join(', ') || txt('ui.unrecognised_format')) })
      : esc(txt('ui.mail.none'))}</p>`;
    tabCount('triage', 0);
    return;
  }
  const deleted = msgs.filter(m => m.deleted_flag).length;
  const head = [`${fmt.count(r.count ?? msgs.length)} messages`, `${stores.length} store(s)`,
                deleted ? txt('ui.deleted_flagged_deleted', { deleted: deleted }) : null]
    .filter(Boolean).join(' · ');
  box.innerHTML = notes + `<div class="results-head">${esc(head)}</div>` +
    listCut(msgs.length, r.count ?? msgs.length) +
    rowsApart(msgs, fromGone, (m, i) => `
      <div class="result ${m.deleted_flag ? 'match-notable' : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${m.deleted_flag ? 'deleted' : 'message'}${
            m.attachment_count ? ` · ${m.attachment_count} attachment(s)` : ''}${goneMark(fromGone(m))}</span>
          <span class="off">${fmt.bytes(m.bytes)}</span>
        </div>
        <div class="name">${esc(m.subject || '(no subject)')}</div>
        <div class="path">${esc(mailAddr(m.from))} →
          ${esc(mailAddr(m.to).slice(0, 80))}</div>
        <div class="meta">${esc(m.date ? fmt.time(m.date)
          : m.date_raw || 'no date')}${
          m.store ? ' · ' + esc(m.store.split('/').pop()) : ''}</div>
      </div>`);
  bindResults(box, (el, ev) => {
    if (ev.target.closest('.mail-detail')) return;
    const open = el.querySelector('.mail-detail');
    if (open) { open.remove(); return; }
    $$('.mail-detail', box).forEach(n => n.remove());
    const m = msgs[+el.dataset.i];
    el.insertAdjacentHTML('beforeend', mailDetailHtml(m));
    $$('.mail-load-att', el).forEach(btn => btn.addEventListener('click', ev2 => {
      ev2.stopPropagation();
      loadMailAttachment(btn, m, part);
    }));
  });
  tabCount('triage', msgs.length);
}

function renderLevelDbSweep(r, part) {
  const box = $('#art-results');
  const rows = r.local_storage || [];
  if (!rows.length) {
    box.innerHTML = (r.unreadable ? `<div class="notice">${esc(txt(
      'ui.leveldb.unreadable', { count: r.unreadable }))}</div>` : '')
      + (r.reused ? `<div class="notice">${esc(txt(
        'ui.leveldb.reused', { count: fmt.count(r.reused) }))}</div>` : '')
      + `<p class="empty">${txt('ui.leveldb_content_found')}</p>`;
    tabCount('triage', 0);
    return;
  }
  const stores = Object.entries(r.stores || {})
    .map(([k, n]) => `${k} ${n}`).join(' · ');
  const del = rows.filter(x => x.deleted).length;
  box.innerHTML = (r.reused ? `<div class="notice">${esc(txt(
    'ui.leveldb.reused', { count: fmt.count(r.reused) }))}</div>` : '')
    + `<div class="results-head">${r.total.toLocaleString()} keys ·
      ${esc(stores)}${del ? ' · ' + del + ' deleted' : ''}${
      r.unreadable ? ' · ' + r.unreadable + ' unreadable' : ''}</div>` +
    listCut(LEVELDB_ROWS, r.total) +
    rowsApart(rows, x => x.deleted || x.older || x.file_deleted, (x, i) => `
      <div class="result ${x.deleted ? 'match-notable' : ''}" data-i="${i}">
        <div class="top">
          <span class="kind">${esc(x.store || '')}${x.deleted ? ' · deleted' : ''}${
            x.older ? ' · ' + txt('ui.leveldb.older') : ''}${
            x.file_deleted ? ' · ' + txt('ui.leveldb.file_deleted') : ''}</span>
        </div>
        <div class="name">${esc(x.origin || '')}</div>
        <div class="path">${esc(x.key || '')}</div>
        <div class="sub">${x.deleted ? '<em>value removed</em>'
          : cutValue(x.value, 1000)}</div>
        ${cameFrom({ came_from: x.file })}
      </div>`, { most: LEVELDB_ROWS });
  tabCount('triage', r.total);
}

const jr_seq = st => st.journal_recovery.sequence;

const esc = s => (s === null || s === undefined ? '' : String(s))
                  .replace(/[<>&"']/g, c => ({ '<': '&lt;', '>': '&gt;',
                                               '&': '&amp;', '"': '&quot;',
                                               "'": '&#39;' }[c]))
                  .replace(/[\x00-\x1f\x7f]/g, '·');

const escText = s => (s === null || s === undefined ? '' : String(s))
                  .replace(/[<>&"']/g, c => ({ '<': '&lt;', '>': '&gt;',
                                               '&': '&amp;', '"': '&quot;',
                                               "'": '&#39;' }[c]))
                  .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '·');

function bindResults(box, fn, menuFor = null) {
  $$('.result', box).forEach(el => {
    el.addEventListener('click', ev => {
      $$('.result.is-on', box).forEach(n => n.classList.remove('is-on'));
      el.classList.add('is-on');
      fn(el, ev);
    });
    if (!menuFor) return;
    el.addEventListener('contextmenu', ev => {
      const items = menuFor(el);
      if (!items) return;
      ev.preventDefault();
      openMenu(ev.clientX, ev.clientY, items, el);
    });
  });
}

function tabCount(view, n) {
  const tab = $(`.tab[data-view="${view}"]`);
  const base = { carve: 'Carved', find: 'Search', marks: 'Marks',
                 time: 'Timeline', tags: 'Tagged', hash: 'Hashes',
                 triage: 'Triage', attack: 'ATT&CK', diff: 'Diff', notes: 'Notes' }[view];
  if (!base) return;
  tab.innerHTML = n == null ? base : `${base} <span class="count">${n}</span>`;
}

// Whether the viewer already shows this volume itself: not a file in it, whose
// offsets are its own, and not nothing.
function viewing(part) {
  return part === S.scope.part && S.scope.ev === S.activeId
    && !S.scope.file && !S.scope.empty;
}

async function jumpTo(part, offset, length, evId) {
  const p = partIn(evId, part);
  if (!await useOwner(p && p.ev_id != null ? p : { ev_id: evId })) return;
  if (!viewing(part)) {
    setScope(part, p ? p.size : S.image.size,
             p ? partLabel(p, S.volumes?.partitions) : txt('ui.whole_image'), null);
  }
  revealViewer();
  S.cursor = offset;
  S.selection = { start: offset, length: Math.max(1, length || 1) };
  hex.reveal(offset);
  updateStatus();
}

const TL_PAD = { l: 46, r: 10, t: 8, b: 18 };
const TL_BAR_PX = 3;

function tlStamp(t, span) {
  if (!Number.isFinite(t)) return '—';
  const iso = new Date(t * 1000).toISOString();
  if (span > 2 * 365 * 86400) return iso.slice(0, 7);
  if (span > 3 * 86400) return iso.slice(0, 10);
  if (span > 600) return iso.slice(0, 16).replace('T', ' ');
  return iso.slice(0, 19).replace('T', ' ');
}

function tlTicks(lo, hi, most) {
  const span = hi - lo;
  const DAY = 86400, MONTH = 30.44 * DAY, YEAR = 365.25 * DAY;
  const steps = [
    [1, 's', 1], [5, 's', 5], [15, 's', 15], [30, 's', 30],
    [1, 'm', 60], [5, 'm', 300], [15, 'm', 900], [30, 'm', 1800],
    [1, 'h', 3600], [3, 'h', 10800], [6, 'h', 21600], [12, 'h', 43200],
    [1, 'd', DAY], [2, 'd', 2 * DAY], [7, 'd', 7 * DAY], [14, 'd', 14 * DAY],
    [1, 'M', MONTH], [3, 'M', 3 * MONTH], [6, 'M', 6 * MONTH],
    [1, 'Y', YEAR], [2, 'Y', 2 * YEAR], [5, 'Y', 5 * YEAR],
    [10, 'Y', 10 * YEAR], [25, 'Y', 25 * YEAR], [50, 'Y', 50 * YEAR],
    [100, 'Y', 100 * YEAR],
  ];
  const pick = steps.find(s => span / s[2] <= most) || steps[steps.length - 1];
  const [n, unit, secs] = pick;
  const out = [];
  if (unit === 'M' || unit === 'Y') {
    const d = new Date(lo * 1000);
    let y = d.getUTCFullYear();
    let m = unit === 'Y' ? 0 : Math.floor(d.getUTCMonth() / n) * n;
    if (unit === 'Y') y = Math.floor(y / n) * n;
    for (let g = 0; g < 600; g++) {
      const t = Date.UTC(y, m, 1) / 1000;
      if (t > hi) break;
      if (t >= lo) out.push([t, unit]);
      if (unit === 'Y') y += n;
      else { m += n; y += Math.floor(m / 12); m %= 12; }
    }
  } else {
    for (let t = Math.ceil(lo / secs) * secs, g = 0; t <= hi && g < 600;
         t += secs, g++) {
      out.push([t, unit]);
    }
  }
  return out;
}

function tlTickLabel(t, unit) {
  const iso = new Date(t * 1000).toISOString();
  if ((unit === 'h' || unit === 'm') && iso.slice(11, 16) === '00:00') {
    return iso.slice(5, 10);
  }
  return { Y: iso.slice(0, 4), M: iso.slice(0, 7), d: iso.slice(5, 10),
           h: iso.slice(11, 16), m: iso.slice(11, 16),
           s: iso.slice(11, 19) }[unit];
}

class TimelineGraph {
  constructor(canvas) {
    this.c = canvas;
    this.ctx = canvas.getContext('2d');
    this.hist = null;
    this.view = null;
    this.sel = null;
    this.drag = null;
    this.dragNow = null;
    this.hover = null;
    this.mark = null;
    this.seq = 0;
    this.failed = null;
    this.timer = null;
    this.pan = null;
    this.panTimer = null;
    this.scroll = $('#time-scroll');
    this.thumb = this.scroll ? this.scroll.querySelector('.tl-thumb') : null;

    canvas.addEventListener('mousedown', e => this.down(e));
    window.addEventListener('mousemove', e => this.move(e));
    window.addEventListener('mouseup', () => this.up());
    canvas.addEventListener('mouseleave', () => {
      if (this.hover == null) return;
      this.hover = null;
      this.draw();
    });
    canvas.addEventListener('dblclick', e => {
      e.preventDefault();
      if (this.sel) this.zoomToSelection();
      else this.resetView();
    });
    canvas.addEventListener('wheel', e => {
      const dx = e.deltaX || (e.shiftKey ? e.deltaY : 0);
      if (!dx || !this.pannable()) return;
      e.preventDefault();
      const h = this.hist;
      const lo = this.view ? this.view[0] : h.lo;
      const width = this.view ? this.view[1] - this.view[0] : h.hi - h.lo;
      this.panTo(lo + (dx / this.plot().w) * width, 'soon');
    }, { passive: false });
    if (this.scroll) {
      this.scroll.addEventListener('pointerdown', e => this.scrollDown(e));
      this.scroll.addEventListener('keydown', e => this.scrollKey(e));
      window.addEventListener('pointermove', e => this.scrollMove(e));
      window.addEventListener('pointerup', () => this.scrollUp());
    }
    new ResizeObserver(() => this.resized()).observe(canvas);
  }

  plot() {
    const b = this.c.getBoundingClientRect();
    return { x: TL_PAD.l, y: TL_PAD.t,
             w: Math.max(10, b.width - TL_PAD.l - TL_PAD.r),
             h: Math.max(10, b.height - TL_PAD.t - TL_PAD.b),
             W: b.width, H: b.height, left: b.left, top: b.top };
  }

  bins() {
    return Math.max(20, Math.min(600, Math.floor(this.plot().w / TL_BAR_PX)));
  }

  range() { return this.sel || this.view || null; }

  timeAt(clientX) {
    const p = this.plot(), h = this.hist;
    const f = Math.max(0, Math.min(1, (clientX - p.left - p.x) / p.w));
    return h.lo + f * (h.hi - h.lo);
  }

  xOf(t) {
    const p = this.plot(), h = this.hist;
    return p.x + ((t - h.lo) / (h.hi - h.lo)) * p.w;
  }

  reset() {
    this.hist = null;
    this.failed = null;
    this.view = null;
    this.sel = null;
    this.mark = null;
    this.drag = null;
    this.pan = null;
    this.buttons();
    this.draw();
    this.describe();
    this.syncScroll();
  }

  async load() {
    const tl = S.timeline;
    if (!tl || !this.c.getBoundingClientRect().width) return;
    const seq = ++this.seq;
    const r = await api.get('timeline/histogram', {
      key: tl.key, bins: this.bins(),
      start: this.view ? this.view[0] : undefined,
      end: this.view ? this.view[1] : undefined,
      q: tl.q || undefined, flagged: tl.flagged ? 1 : undefined,
      only: tl.only || undefined, gone: tl.gone || undefined,
    }).catch(() => null);
    if (seq !== this.seq || S.timeline?.key !== tl.key) return;
    if (!r || r.error || !Array.isArray(r.bins)) {
      this.hist = null;
      this.failed = (r && r.error) || txt('ui.timeline.graph_no_answer');
    } else {
      this.failed = null;
      this.hist = r;
      if (this.view && (this.view[0] !== r.lo || this.view[1] !== r.hi)) {
        this.view = [r.lo, r.hi];
        if (!this.sel && !this.pan) refilterTimeline();
      }
    }
    this.draw();
    this.describe();
    this.syncScroll();
  }

  resized() {
    this.draw();
    this.syncScroll();
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      if (!S.timeline || !this.c.getBoundingClientRect().width) return;
      if (!this.hist || this.hist.bins.length !== this.bins()) this.load();
    }, 200);
  }

  inPlot(e) {
    const p = this.plot();
    const x = e.clientX - p.left, y = e.clientY - p.top;
    return x >= p.x && x <= p.x + p.w && y >= 0 && y <= p.H;
  }

  pannable() {
    const h = this.hist;
    return !!(h && h.full && (h.lo > h.full.lo || h.hi < h.full.hi));
  }

  scrollGeom() {
    const h = this.hist;
    const trackW = this.scroll.clientWidth;
    const span = h.full.hi - h.full.lo;
    const width = this.view ? this.view[1] - this.view[0] : h.hi - h.lo;
    const thumbW = Math.min(trackW, Math.max(16, trackW * width / span));
    return { trackW, thumbW, width, room: Math.max(1, trackW - thumbW),
             slack: Math.max(0, span - width) };
  }

  syncScroll() {
    const s = this.scroll, t = this.thumb, h = this.hist;
    if (!s || !t) return;
    const show = this.pannable();
    s.hidden = !show;
    if (!show) return;
    s.style.marginLeft = `${TL_PAD.l}px`;
    s.style.marginRight = `${TL_PAD.r}px`;
    const g = this.pan ? this.pan.g : this.scrollGeom();
    const lo = this.view ? this.view[0] : h.lo;
    const frac = g.slack ? Math.max(0, Math.min(1, (lo - h.full.lo) / g.slack)) : 0;
    t.style.width = `${g.thumbW}px`;
    t.style.left = `${frac * g.room}px`;
    s.setAttribute('aria-valuenow', String(Math.round(frac * 100)));
    s.setAttribute('aria-valuetext',
                   `${tlStamp(lo, g.width)} – ${tlStamp(lo + g.width, g.width)}`);
  }

  panTo(lo, settle) {
    const h = this.hist;
    if (!h || !h.full) return;
    const width = this.view ? this.view[1] - this.view[0] : h.hi - h.lo;
    lo = Math.max(h.full.lo, Math.min(h.full.hi - width, lo));
    this.view = [lo, lo + width];
    if (this.sel) {
      this.sel = null;
      this.describe();
    }
    this.buttons();
    this.syncScroll();
    clearTimeout(this.panTimer);
    if (settle === true) {
      this.settlePan();
      return;
    }
    this.panTimer = setTimeout(() => (settle === 'soon' ? this.settlePan() : this.load()),
                               settle === 'soon' ? 250 : 120);
  }

  settlePan() {
    clearTimeout(this.panTimer);
    refilterTimeline();
    this.load();
  }

  scrollDown(e) {
    if (e.button !== 0 || !this.pannable()) return;
    e.preventDefault();
    this.scroll.focus();
    const h = this.hist;
    const g = this.scrollGeom();
    const lo = this.view ? this.view[0] : h.lo;
    if (e.target === this.thumb) {
      this.pan = { x: e.clientX, lo, g };
      this.thumb.classList.add('is-dragging');
      return;
    }
    const at = this.thumb.getBoundingClientRect();
    this.panTo(lo + (e.clientX < at.left ? -g.width : g.width), true);
  }

  scrollMove(e) {
    if (!this.pan) return;
    const { x, lo, g } = this.pan;
    this.panTo(lo + g.slack * (e.clientX - x) / g.room, false);
  }

  scrollUp() {
    if (!this.pan) return;
    this.pan = null;
    this.thumb.classList.remove('is-dragging');
    this.settlePan();
  }

  scrollKey(e) {
    if (!this.pannable()) return;
    const h = this.hist;
    const width = this.view ? this.view[1] - this.view[0] : h.hi - h.lo;
    const lo = this.view ? this.view[0] : h.lo;
    const step = { ArrowLeft: -width / 10, ArrowRight: width / 10,
                   PageUp: -width, PageDown: width }[e.key];
    const to = step != null ? lo + step
      : e.key === 'Home' ? h.full.lo
      : e.key === 'End' ? h.full.hi - width : null;
    if (to == null) return;
    e.preventDefault();
    this.panTo(to, 'soon');
  }

  down(e) {
    if (e.button !== 0 || !this.hist || !this.inPlot(e)) return;
    e.preventDefault();
    this.drag = e.clientX;
    this.dragNow = e.clientX;
  }

  move(e) {
    if (this.drag != null) {
      this.dragNow = e.clientX;
      this.draw();
      return;
    }
    if (e.target !== this.c || !this.hist) return;
    const x = this.inPlot(e) ? e.clientX - this.plot().left : null;
    if (x === this.hover) return;
    this.hover = x;
    this.draw();
  }

  up() {
    if (this.drag == null) return;
    const a = this.drag, b = this.dragNow ?? a;
    this.drag = null;
    const h = this.hist;
    if (!h) return;
    if (Math.abs(b - a) < 3) {
      const i = Math.floor((this.timeAt(a) - h.lo) / h.width);
      if (i >= 0 && i < h.bins.length && h.bins[i] > 0) {
        this.select(h.lo + i * h.width, h.lo + (i + 1) * h.width);
      } else {
        this.select(null);
      }
      return;
    }
    const t0 = this.timeAt(Math.min(a, b)), t1 = this.timeAt(Math.max(a, b));
    const i0 = Math.max(0, Math.floor((t0 - h.lo) / h.width));
    const i1 = Math.min(h.bins.length, Math.ceil((t1 - h.lo) / h.width));
    this.select(h.lo + i0 * h.width, h.lo + Math.max(i0 + 1, i1) * h.width);
  }

  select(lo, hi) {
    this.sel = lo == null ? null : [lo, hi];
    this.buttons();
    this.draw();
    this.describe();
    refilterTimeline();
  }

  zoomToSelection() {
    if (!this.sel) return;
    this.view = this.sel;
    this.sel = null;
    this.buttons();
    refilterTimeline();
    this.load();
  }

  resetView() {
    if (!this.view && !this.sel) return;
    this.view = null;
    this.sel = null;
    this.buttons();
    refilterTimeline();
    this.load();
  }

  showAll() {
    const h = this.hist;
    if (!h || !h.full) return;
    this.view = [h.full.lo, h.full.hi];
    this.sel = null;
    this.buttons();
    refilterTimeline();
    this.load();
  }

  setMark(t) {
    this.mark = Number.isFinite(t) ? t : null;
    this.draw();
  }

  buttons() {
    const z = $('#time-zoom'), c = $('#time-clear'), o = $('#time-out');
    if (z) z.disabled = !this.sel;
    if (c) c.disabled = !this.sel;
    if (o) o.disabled = !this.view && !this.sel;
  }

  countIn(lo, hi) {
    const h = this.hist;
    let n = 0;
    for (let i = 0; i < h.bins.length; i++) {
      const a = h.lo + i * h.width;
      if (a >= lo - h.width * 1e-6 && a + h.width <= hi + h.width * 1e-6) {
        n += h.bins[i];
      }
    }
    return n;
  }

  describe() {
    const el = $('#time-window');
    if (!el) return;
    const h = this.hist;
    if (!h) { el.textContent = ''; return; }
    const span = h.hi - h.lo;
    const parts = [];
    if (this.sel) {
      parts.push(esc(txt('ui.timeline.selected', {
        from: tlStamp(this.sel[0], span), to: tlStamp(this.sel[1], span),
        n: fmt.count(S.timeline?.matched
                     ?? this.countIn(this.sel[0], this.sel[1])) })));
    } else {
      parts.push(esc(txt('ui.timeline.viewing', {
        from: tlStamp(h.lo, span), to: tlStamp(h.hi, span),
        n: fmt.count(h.bins.reduce((a, b) => a + b, 0)) })));
    }
    if (h.before || h.after) {
      const key = !h.after ? 'ui.timeline.outside_before'
        : !h.before ? 'ui.timeline.outside_after' : 'ui.timeline.outside';
      parts.push(esc(txt(key, {
        before: fmt.count(h.before), after: fmt.count(h.after) }))
        + ` <a href="#" data-act="all">${esc(txt('ui.timeline.show_all'))}</a>`);
    }
    el.innerHTML = parts.join(' · ');
  }

  draw() {
    const box = this.c.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const dpr = window.devicePixelRatio || 1;
    const cw = Math.floor(box.width * dpr), ch = Math.floor(box.height * dpr);
    if (this.c.width !== cw) this.c.width = cw;
    if (this.c.height !== ch) this.c.height = ch;
    const ctx = this.ctx;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(document.documentElement);
    const col = n => css.getPropertyValue(n).trim();
    const p = this.plot();
    const font = getComputedStyle(document.body).fontFamily;

    ctx.fillStyle = col('--panel');
    ctx.fillRect(0, 0, p.W, p.H);
    ctx.font = `9px ${font}`;

    const say = msg => {
      ctx.fillStyle = col('--dimmer');
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(msg, p.W / 2, p.H / 2);
      ctx.textAlign = 'left';
    };
    const h = this.hist;
    if (!h) {
      return say(this.failed
        ? txt('ui.timeline.graph_failed', { why: this.failed })
        : txt('ui.timeline.graph_pending'));
    }
    const counts = h.bins;
    let peak = 0;
    for (const v of counts) if (v > peak) peak = v;
    if (!peak) return say(txt('ui.timeline.no_activity'));

    const log = !!$('#time-log')?.checked;
    const scale = v => (v <= 0 ? 0
      : log ? Math.log10(v + 1) / Math.log10(peak + 1) : v / peak);

    ctx.fillStyle = col('--well') || col('--ink');
    ctx.fillRect(p.x, p.y, p.w, p.h);

    const bw = p.w / counts.length;
    const sel = this.sel;
    const amber = col('--amber');
    for (let i = 0; i < counts.length; i++) {
      const v = counts[i];
      if (!v) continue;
      const bh = Math.max(1, scale(v) * p.h);
      const a = h.lo + i * h.width;
      const inside = !sel || (a >= sel[0] - h.width * 1e-6
                              && a + h.width <= sel[1] + h.width * 1e-6);
      ctx.globalAlpha = inside ? 1 : 0.3;
      ctx.fillStyle = amber;
      ctx.fillRect(p.x + i * bw, p.y + p.h - bh,
                   Math.max(1, bw > 2 ? bw - 1 : bw), bh);
    }
    ctx.globalAlpha = 1;

    let band = null;
    if (this.drag != null && this.dragNow != null) {
      const x0 = Math.min(this.drag, this.dragNow) - p.left;
      const x1 = Math.max(this.drag, this.dragNow) - p.left;
      band = [Math.max(p.x, x0), Math.min(p.x + p.w, x1)];
    } else if (sel) {
      band = [Math.max(p.x, this.xOf(sel[0])), Math.min(p.x + p.w, this.xOf(sel[1]))];
    }
    if (band && band[1] > band[0]) {
      ctx.fillStyle = 'rgba(224,161,74,.18)';
      ctx.fillRect(band[0], p.y, band[1] - band[0], p.h);
      ctx.strokeStyle = amber;
      ctx.lineWidth = 1;
      ctx.strokeRect(band[0] + 0.5, p.y + 0.5,
                     Math.max(1, band[1] - band[0] - 1), p.h - 1);
    }

    if (this.mark != null && this.mark >= h.lo && this.mark < h.hi) {
      const x = Math.round(this.xOf(this.mark)) + 0.5;
      ctx.strokeStyle = col('--text');
      ctx.beginPath();
      ctx.moveTo(x, p.y);
      ctx.lineTo(x, p.y + p.h);
      ctx.stroke();
    }

    ctx.fillStyle = col('--dimmer');
    ctx.textAlign = 'right';
    ctx.textBaseline = 'top';
    ctx.fillText(fmt.count(peak), p.x - 5, p.y);
    ctx.textBaseline = 'bottom';
    ctx.fillText(log ? 'log' : '0', p.x - 5, p.y + p.h);
    ctx.textAlign = 'left';

    const ticks = tlTicks(h.lo, h.hi, Math.max(2, Math.floor(p.w / 80)));
    ctx.strokeStyle = col('--line');
    ctx.textBaseline = 'top';
    let clear = -Infinity;
    for (const [t, unit] of ticks) {
      const x = Math.round(this.xOf(t)) + 0.5;
      ctx.beginPath();
      ctx.moveTo(x, p.y + p.h);
      ctx.lineTo(x, p.y + p.h + 4);
      ctx.stroke();
      const label = tlTickLabel(t, unit);
      const w = ctx.measureText(label).width;
      const lx = Math.min(p.W - w - 2, Math.max(0, x - w / 2));
      if (lx < clear) continue;
      ctx.fillStyle = col('--dimmer');
      ctx.fillText(label, lx, p.y + p.h + 5);
      clear = lx + w + 8;
    }

    if (this.hover != null && this.drag == null) {
      const i = Math.max(0, Math.min(counts.length - 1,
                                     Math.floor((this.hover - p.x) / bw)));
      const a = h.lo + i * h.width;
      ctx.fillStyle = col('--text');
      ctx.globalAlpha = 0.12;
      ctx.fillRect(p.x + i * bw, p.y, Math.max(1, bw), p.h);
      ctx.globalAlpha = 1;
      const tip = txt('ui.timeline.bar_tip', {
        from: tlStamp(a, h.width), to: tlStamp(a + h.width, h.width),
        n: fmt.count(counts[i]) });
      ctx.font = `10px ${font}`;
      const tw = ctx.measureText(tip).width;
      const tx = this.hover > p.x + p.w / 2
        ? Math.max(p.x + 2, this.hover - tw - 8) : Math.min(p.x + p.w - tw - 2, this.hover + 8);
      ctx.fillStyle = col('--raise');
      ctx.fillRect(tx - 4, p.y + 2, tw + 8, 15);
      ctx.fillStyle = col('--text');
      ctx.textBaseline = 'top';
      ctx.fillText(tip, tx, p.y + 4);
    }
  }
}

function timelineChoice() {
  const v = $('#time-scope').value;
  if (v === 'tagged') return { scope: 'tagged', key: 'tagged' };
  if (v === '' || S.activeId == null) return null;
  return { scope: 'volume', part: +v, ev: S.activeId,
           key: `ev${S.activeId}-p${+v}` };
}

function clearTimelinePanel() {
  S.timeline = null;
  const box = $('#time-results');
  if (box) box.innerHTML = '';
  const sum = $('#time-summary');
  if (sum) sum.hidden = true;
  const bar = $('#time-bar');
  if (bar) bar.hidden = true;
  const graph = $('#time-graph');
  if (graph) graph.hidden = true;
  timelineGraph?.reset();
  tabCount('time', null);
}

async function doTimeline() {
  const k = timelineChoice();
  if (!k) return toast(txt('messages.toast.filesystem_here_build_timeline'));
  $('#btn-timeline').disabled = true;
  try {
    const t = await api.post('timeline', {
      scope: k.scope, part: k.part, ev: k.ev,
      include_accessed: $('#time-accessed').checked,
      lists: $('#time-lists').checked });
    const r = await awaitTask(t, x => x.found
      ? txt('ui.timeline.building_n', { n: fmt.count(x.found) })
      : txt('ui.building_timeline'));
    if (!r) return;
    if (r.error) return toast(r.error);
    if (timelineChoice()?.key !== k.key) return;
    await showTimeline(k, r, []);
  } finally {
    $('#btn-timeline').disabled = false;
  }
}

async function loadStoredTimeline() {
  const k = timelineChoice();
  if (!k) return clearTimelinePanel();
  if (S.timeline?.key === k.key) return;
  const r = await api.get('timeline/summary', { key: k.key }).catch(() => null);
  if (timelineChoice()?.key !== k.key) return;
  if (!r || r.error || !r.exists) {
    clearTimelinePanel();
    $('#time-results').innerHTML =
      `<p class="empty">${txt('ui.timeline.none')}</p>`;
    return;
  }
  await showTimeline(k, r.summary, r.lists_since);
}

async function showTimeline(k, summary, since) {
  timelineGraph.reset();
  const lists = summary.lists || [];
  $('#time-only').hidden = !lists.length;
  $('#time-only').innerHTML = [['', txt('ui.timeline.everything')],
    ['files', txt('ui.timeline.files_only')],
    ...lists.filter(l => l.events).map(l => [l.kind, `${l.name} (${
      fmt.count(l.events)})`])].map(([value, label]) =>
      `<option value="${esc(value)}">${esc(label)}</option>`).join('');
  S.timeline = { ...k, summary, since: since || [], only: '', rows: [], cursor: null, done: false,
                 matched: null, loading: false, range: null,
                 q: $('#time-filter').value.trim(),
                 gone: $('#time-gone').value,
                 flagged: $('#time-flagged').checked };
  renderTimelineSummary();
  $('#time-graph').hidden = false;
  const box = $('#time-results');
  box.innerHTML = '';
  box.scrollTop = 0;
  tabCount('time', summary.count);
  timelineGraph.load();
  await loadTimelinePage();
}

function renderTimelineSummary() {
  const r = S.timeline.summary;
  const reason = code => ({
    not_found: txt('ui.timeline.reason.not_found'),
    ambiguous: txt('ui.timeline.reason.ambiguous'),
    exhibit_not_open: txt('ui.timeline.reason.exhibit_not_open'),
    volume_locked: txt('ui.timeline.reason.volume_locked'),
    volume_unreadable: txt('ui.timeline.reason.volume_unreadable'),
  })[code] || code;
  const lines = [
    txt('ui.timeline.summary', { events: fmt.count(r.count),
                                 files: fmt.count(r.files) })
      + (r.deleted_files
         ? ` · ${txt('ui.timeline.deleted', { n: fmt.count(r.deleted_files) })}`
         : ''),
    r.span ? `${esc(fmt.time(r.span.first))} → ${esc(fmt.time(r.span.last))}` : '',
    r.flagged
      ? `<span class="warn">${txt('ui.count.timeline_flagged',
                                  { count: r.flagged })}</span>` : '',
    r.truncated
      ? `<span class="warn">${txt('ui.timeline.truncated',
                                  { n: fmt.count(r.files) })}</span>` : '',
    r.too_deep
      ? `<span class="warn">${txt('ui.timeline.too_deep',
                                  { n: fmt.count(r.too_deep) })}</span>` : '',
    r.resolved_by_name
      ? txt('ui.timeline.by_name', { n: fmt.count(r.resolved_by_name) }) : '',
    txt('ui.timeline.built', { when: fmt.time(r.built_at),
                               who: esc(r.examiner || '—') }),
    ...(r.lists || []).filter(l => l.rows).map(l => esc([
      txt('ui.timeline.list', {
        name: l.name, events: fmt.count(l.events), rows: fmt.count(l.rows),
        when: fmt.time(l.read_at) }),
      l.untimed ? txt('ui.timeline.list_untimed',
                      { n: fmt.count(l.untimed) }) : '',
      l.unzoned ? txt('ui.timeline.list_unzoned',
                      { n: fmt.count(l.unzoned) }) : '',
    ].filter(Boolean).join('. '))),
    S.timeline.scope === 'volume' && !(r.lists || []).length
      ? esc(txt('ui.timeline.no_lists')) : '',
    S.timeline.since.length ? `<span class="warn">${esc(txt(
      'ui.timeline.lists_since', { names: S.timeline.since.join(', ') }))}</span>`
      : '',
    esc(r.note || ''),
  ].filter(Boolean);
  const miss = r.unresolved || [];
  const missed = miss.length ? `
    <details class="tl-miss">
      <summary class="warn">${txt('ui.count.timeline_unresolved',
                                  { count: r.unresolved_count || miss.length })}</summary>
      ${miss.map(m => `<div>${esc(m.path || m.name || '')} — ${esc(reason(m.reason))}${
        m.exhibit ? ` · ${esc(m.exhibit)}` : ''}</div>`).join('')}
    </details>` : '';
  const sum = $('#time-summary');
  sum.hidden = false;
  sum.innerHTML = lines.join('<br>') + missed;
  $('#time-bar').hidden = false;
}

async function loadTimelinePage() {
  const tl = S.timeline;
  if (!tl || tl.loading || tl.done) return;
  tl.loading = true;
  try {
    const r = await api.get('timeline/page', {
      key: tl.key, limit: PAGE_ROWS,
      cursor: tl.cursor ? JSON.stringify(tl.cursor) : undefined,
      q: tl.q || undefined, flagged: tl.flagged ? 1 : undefined,
      only: tl.only || undefined, gone: tl.gone || undefined,
      start: tl.range ? tl.range[0] : undefined,
      end: tl.range ? tl.range[1] : undefined });
    if (S.timeline !== tl) return;
    if (r.error) return toast(r.error);
    if (r.matched != null) tl.matched = r.matched;
    const from = tl.rows.length;
    tl.rows.push(...r.rows);
    tl.cursor = r.cursor;
    tl.done = r.done;
    appendTimelineRows(from);
  } finally {
    tl.loading = false;
  }
  const box = $('#time-results');
  if (S.timeline === tl && !tl.done
      && box.scrollHeight <= box.clientHeight + PAGE_AHEAD) {
    loadTimelinePage();
  }
}

function timelineRowHTML(e, i) {
  const acrossExhibits = S.timeline?.scope === 'tagged';
  return `
    <div class="result ${e.flagged ? 'flagged' : ''}" data-i="${i}">
      <div class="top">
        <span class="when">${esc(fmt.time(e.time))}</span>
        <span class="act ${e.source === '$FILE_NAME' ? 'fn' : ''}">${esc(e.action)}</span>
        ${e.deleted ? `<span class="flag warn">${txt('ui.timeline.deleted_flag')}</span>` : ''}
        ${e.partial ? `<span class="flag">${txt('ui.timeline.from_tag')}</span>` : ''}
        ${e.list ? `<span class="flag">${esc(e.source)}</span>` : ''}
        ${acrossExhibits && e.exhibit ? `<span class="flag">${esc(e.exhibit)}</span>` : ''}
      </div>
      ${e.list ? `<div class="name">${esc(e.name || '')}</div>` : ''}
      <div class="sub">${esc(e.path || e.name || '')}${
        e.list && e.detail ? ` · ${esc(e.detail)}` : ''}</div>
    </div>`;
}

function appendTimelineRows(from) {
  const tl = S.timeline;
  const box = $('#time-results');
  if (!tl.rows.length) {
    box.innerHTML = `<p class="empty">${txt('ui.timeline.none_match')}</p>`;
  } else {
    box.insertAdjacentHTML('beforeend', tl.rows.slice(from)
      .map((e, j) => timelineRowHTML(e, from + j)).join(''));
  }
  $('#time-count').textContent = txt('ui.timeline.shown', {
    shown: fmt.count(tl.rows.length),
    total: fmt.count(tl.matched ?? tl.summary.count) });
  timelineGraph.describe();
}

function redrawTimelineRows() {
  const tl = S.timeline;
  if (!tl) return;
  const box = $('#time-results');
  const top = box.scrollTop;
  box.innerHTML = '';
  appendTimelineRows(0);
  box.scrollTop = top;
}

let timelineFilterTimer = null;

function refilterTimeline() {
  const tl = S.timeline;
  if (!tl) return;
  S.timeline = { ...tl, rows: [], cursor: null, done: false, matched: null,
                 loading: false, range: timelineGraph.range(),
                 q: $('#time-filter').value.trim(),
                 only: $('#time-only').value, gone: $('#time-gone').value,
                 flagged: $('#time-flagged').checked };
  const box = $('#time-results');
  box.innerHTML = '';
  box.scrollTop = 0;
  loadTimelinePage();
}

function refilterTimelineAndGraph() {
  refilterTimeline();
  timelineGraph.load();
}

$('#time-filter')?.addEventListener('input', () => {
  clearTimeout(timelineFilterTimer);
  timelineFilterTimer = setTimeout(refilterTimelineAndGraph, 250);
});
$('#time-only')?.addEventListener('change', refilterTimelineAndGraph);
$('#time-gone')?.addEventListener('change', refilterTimelineAndGraph);
$('#time-flagged')?.addEventListener('change', refilterTimelineAndGraph);
$('#time-zoom')?.addEventListener('click', () => timelineGraph.zoomToSelection());
$('#time-clear')?.addEventListener('click', () => timelineGraph.select(null));
$('#time-out')?.addEventListener('click', () => timelineGraph.resetView());
$('#time-log')?.addEventListener('change', () => timelineGraph.draw());
$('#time-window')?.addEventListener('click', ev => {
  if (ev.target.closest('[data-act="all"]')) {
    ev.preventDefault();
    timelineGraph.showAll();
  }
});
$('#time-scope')?.addEventListener('change', () => loadStoredTimeline());
$('#btn-viewer-hide')?.addEventListener('click', hideViewer);
$('#time-results')?.addEventListener('scroll', ev => {
  const box = ev.currentTarget;
  if (box.scrollTop + box.clientHeight >= box.scrollHeight - PAGE_AHEAD) {
    loadTimelinePage();
  }
});
$('#time-results')?.addEventListener('click', ev => {
  const row = ev.target.closest('.result[data-i]');
  if (!row || !S.timeline) return;
  $$('#time-results .result.is-on').forEach(n => n.classList.remove('is-on'));
  row.classList.add('is-on');
  const e = S.timeline.rows[+row.dataset.i];
  timelineGraph.setMark(e && e.sort);
  openTimelineEvent(e);
});

async function openTimelineEvent(e) {
  if (!e) return;
  const tl = S.timeline;
  const part = partIn(e.ev, e.part);
  if (part && !await useOwner(part)) return;
  if (S.timeline !== tl) return;
  let flag = null;
  if (e.flagged) {
    const r = await api.get('timeline/flag', {
      key: tl.key, ev: e.ev ?? undefined, part: e.part ?? undefined,
      node: e.node ?? undefined }).catch(() => null);
    flag = r && r.flag;
  }
  const onMedia = !!part && (e.offset != null || e.node != null);
  showTimelineEvent(e, flag, onMedia);
  if (onMedia && $('.panel-hex').classList.contains('viewer-borrowed')) {
    showEventBytes(e);
  }
}

let eventBytesSeq = 0;

async function showEventBytes(e) {
  const part = partIn(e.ev, e.part);
  if (!part) return;
  const seq = ++eventBytesSeq;
  const entry = e.node == null || e.node === '' ? null
    : await entryOf({ name: e.name || '', path: e.path || '', size: e.size,
                      is_dir: !!e.is_dir, deleted: !!e.deleted,
                      node: e.node }, part);
  const st = !entry ? null
    : await api.get('stat', { part: partOffset(part),
                              entry: JSON.stringify(entry),
                              snap: snapParam(part) }).catch(() => null);
  if (seq !== eventBytesSeq) return;
  if (!scopedTo(part)) {
    setScope(partOffset(part), part.size ?? S.image.size, scopeLabel(part), null);
  }
  if (st && !st.error && gotoEntry(st, part, entry)) {
    if (!entry.is_dir) previewEntry(entry, part);
    syncBytesButton();
    return;
  }
  if (e.offset != null) await jumpTo(e.part, e.offset - e.part, 1, e.ev);
  syncBytesButton();
}

function showTimelineEvent(e, flag, onMedia = false) {
  if (!S.timeline) return;
  $('#inspect').innerHTML = `
    <div class="title">${esc(e.name || '')}</div>
    <div class="subtitle">${esc(e.path || '')}</div>
    ${kv([
      [txt('ui.kv.when'), fmt.time(e.time)],
      [txt('ui.kv.what'), e.action],
      [txt('ui.kv.recorded_in'), e.list
        ? e.source : e.source === '$FILE_NAME'
        ? '$FILE_NAME (kernel maintained)'
        : 'standard metadata (user writable)'],
      e.list && e.detail && [txt('ui.timeline.kv_record'), e.detail],
      !e.list && [txt('ui.kv.size'), fmt.bytes(e.size), true],
      e.offset != null && [txt('ui.kv.on_media'), `0x${fmt.hex(e.offset, 10)}`, true],
      [txt('ui.kv.state'), e.deleted ? 'deleted' : 'live'],
      e.exhibit && [txt('ui.timeline.kv_exhibit'), e.exhibit],
      e.tags && [txt('ui.timeline.kv_tags'), e.tags],
    ])}
    ${e.partial ? `<p class="notice">${txt('help.timeline.from_tag')}</p>` : ''}
    ${e.list ? `<p class="hint">${esc(txt('help.timeline.from_list'))}</p>` : ''}
    ${flag ? `<h3>Timestamp observations</h3>
      ${flag.observations.map(o => `<div class="obs">
        <span class="sev">${esc(o.severity)} confidence</span>${esc(o.detail)}</div>`)
        .join('')}
      ${kv([
        [txt('ui.kv.created_standard'), fmt.time(flag.created)],
        [txt('ui.kv.created_file_name'), fmt.time(flag.fn_created)],
        [txt('ui.kv.modified_standard'), fmt.time(flag.modified)],
        [txt('ui.kv.modified_file_name'), fmt.time(flag.fn_modified)],
      ])}` : ''}
    <div class="actions">
      ${onMedia ? '<button class="ghost" id="btn-time-bytes"></button>' : ''}
      <button class="ghost" id="btn-time-mark">${txt('ui.mark')}</button>
    </div>`;
  syncBytesButton();
  $('#btn-time-bytes')?.addEventListener('click', () => {
    if ($('.panel-hex').classList.contains('viewer-borrowed')) hideViewer();
    else showEventBytes(e);
  });
  $('#btn-time-mark')?.addEventListener('click', () =>
    saveMark(e.offset ?? e.part, 1,
             `${e.action} · ${e.name}`, 'timeline',
             `${hasZone(e.time) ? e.time.replace('T', ' ').replace('Z', '') + ' UTC'
               : e.time.replace('T', ' ')} — ${e.path}`, '', true, null,
             e.ev ?? S.activeId));
}

async function loadMarkCategories() {
  if (S.markCats.length) return S.markCats;
  const r = await api.get('bookmark/categories');
  S.markCats = r.categories || [];
  const sel = $('#mark-filter');
  if (sel) {
    sel.innerHTML = `<option value="">${txt('ui.load_mark_categories.all_categories')}</option>`
      + S.markCats.map(c => `<option value="${esc(c.name)}">${esc(c.name)}</option>`)
                  .join('')
      + `<option value="" data-none="1">${txt('ui.load_mark_categories.no_category')}</option>`;
  }
  return S.markCats;
}

function markColour(m) {
  if (m.colour) return m.colour;
  const c = S.markCats.find(x => x.name === m.category);
  return c ? c.colour : '';
}

function renderMarks() {
  const box = $('#mark-results');
  const sel = $('#mark-filter');
  const cat = sel?.value || '';
  const wantNone = sel?.selectedOptions?.[0]?.dataset.none === '1';
  const rep = $('#mark-report-filter')?.value ?? '';
  let list = S.marks;
  if (wantNone) list = list.filter(m => !m.category);
  else if (cat) list = list.filter(m => m.category === cat);
  if (rep !== '') list = list.filter(m => !!m.in_report === (rep === '1'));

  if (!S.marks.length) {
    box.innerHTML = `<p class="empty">${esc(emptyHere(
      txt('help.marks_yet_select_bytes_hex_view_press'), 'marks'))}</p>`;
    return;
  }
  if (!list.length) {
    box.innerHTML = `<p class="empty">${
      txt('help.marks.none_match_filter', { count: S.marks.length })}</p>`;
    return;
  }
  box.innerHTML = alsoElsewhere('marks') + list.map(m => {
    const col = markColour(m);
    return `
      <div class="result mark-row" data-off="${m.offset}" data-len="${m.length}"
           data-id="${m.id}" data-frame="${esc(m.frame || 'media')}"
           data-part="${m.part ?? ''}" data-node="${esc(m.node ?? '')}"
           data-stream="${esc(m.stream || '')}"
           data-snap="${esc(m.snap ?? '')}"
           data-snap-name="${esc(m.snap_name || '')}"${
             col ? ` style="--mk:${esc(col)}"` : ''}>
        <div class="top">
          ${col ? '<span class="mk-dot" aria-hidden="true"></span>' : ''}
          <span class="kind">${esc(m.label || 'mark')}</span>
          ${m.category ? `<span class="mk-cat">${esc(m.category)}</span>` : ''}
          ${m.in_report ? '' : '<span class="mk-off-report">not in report</span>'}
          ${                                                            
                                                                        
                                                                  ''}
          <span class="off">0x${fmt.hex(m.offset, 8)}${
            m.frame === 'file' ? ' in file'
              : m.frame === 'volume' ? ` in ${esc(m.mark_in || '')}` : ''}</span>
        </div>
        ${m.snap_name ? `<div class="sub">${esc(txt('ui.snaps.in',
          { name: m.snap_name }))}</div>` : ''}
        <div class="sub">${esc(m.note || '')} · ${esc(fmt.time(m.created_at))} · ${
          esc(m.examiner)}</div></div>`;
  }).join('');
  bindResults(box, el => openMark(el.dataset),
    // An offset inside a file is no place on the disk to export or mark.
    el => el.dataset.frame === 'file' ? [
      { label: txt('ui.show_bytes'), action: () => openMark(el.dataset) },
      { label: txt('ui.copy_offset'),
        action: () => copyText('0x' + fmt.hex(+el.dataset.off, 8)) },
    ] : rangeMenu({ offset: +el.dataset.off, length: +el.dataset.len,
                      part: el.dataset.frame !== 'media'
                        ? (el.dataset.part === '' ? null : +el.dataset.part)
                        : null,
                      label: 'Bookmark' }));
}

async function openMark(d) {
  if (d?.frame === 'volume') return jumpTo(+d.part, +d.off, +d.len);
  if (!d || d.frame !== 'file') {
    return jumpTo(null, +d.off, +d.len);
  }
  const part = d.part === '' ? null : +d.part;
  const p = inSnapshot(partIn(S.activeId, part),
                       { snap: d.snap, snap_name: d.snapName });
  if (!p) return toast(txt('messages.mark_file_not_in_this_exhibit'));
  const node = d.node;
  const entry = await entryOf({ name: '', path: '', node }, p);
  if (!entry) return;
  const st = await api.get('stat', { part: partOffset(p),
                                     entry: JSON.stringify(entry),
                                     stream: d.stream || undefined,
                                     snap: snapParam(p) });
  if (!st || st.error) return toast(txt('messages.mark_file_not_readable'));
  const bytes = st.size != null ? st.size : null;
  if (!bytes) return toast(txt('messages.mark_file_not_readable'));
  const chunkMap = st.chunk_map && st.chunk_map.length
    ? { size: st.chunk_size, offsets: st.chunk_map } : null;
  setFileScope(entry, p, bytes,
               `${st.name || 'file'}${d.stream ? ':' + d.stream : ''}`
               + ` \u00b7 file offsets`,
               d.stream || null, runExtents(st, p), chunkMap);
  revealViewer();
  S.cursor = hex.clamp(+d.off);
  S.selection = { start: +d.off, length: Math.max(1, +d.len || 1) };
  hex.reveal(S.cursor);
  updateStatus();
}

async function loadMarks() {
  await loadMarkCategories();
  const [r] = await Promise.all([ofChosen(api.get('bookmarks')),
                                 loadElsewhere()]);
  if (!r) return;
  S.marks = Array.isArray(r) ? r : [];
  renderMarks();
  tabCount('marks', S.marks.length);
  core.draw();
  hex.draw();
}

// Case notes: each version names who wrote it. An edit is a new version and
// a withdrawal is a flag; nothing is changed in place, so the record keeps
// what was said, by whom, and when.
// The same formatter as every other timestamp, so notes follow the case's
// time zone and the UTC / local / both setting, as the report does.
const noteTime = t => fmt.time(t);

async function loadNotes() {
  const box = $('#note-results');
  if (!S.casePath) {
    S.notes = [];
    S.notesCase = null;
    S.noteEdit = null;
    if (box) box.innerHTML = `<p class="empty">${txt('ui.notes.no_case')}</p>`;
    tabCount('notes', null);
    return;
  }
  const r = await api.get('notes', {
    retracted: $('#note-show-retracted')?.checked ? 1 : undefined,
  }).catch(() => null);
  if (!r || r.error) {
    // Not "no notes": the case's notes could not be read.
    S.notes = [];
    S.notesCase = null;
    if (box) box.innerHTML = `<p class="empty">${esc(r?.error || '')}</p>`;
    return;
  }
  if ((r.case || null) !== (S.notesCase || null)) S.noteEdit = null;
  S.notes = r.notes || [];
  S.notesCase = r.case || null;
  renderNotes();
}

function renderNotes() {
  const box = $('#note-results');
  if (!box) return;
  const live = S.notes.filter(n => !n.retracted_at);
  tabCount('notes', live.length || null);
  if (!S.notes.length) {
    box.innerHTML = `<p class="empty">${txt('ui.notes.none')}</p>`;
    return;
  }
  box.innerHTML = S.notes.map((n, i) => {
    const hist = n.history || [];
    const edited = n.examiner !== n.author || hist.length
      ? `<div class="meta">${esc(txt('ui.notes.edited_by',
          { who: n.examiner || '—', when: noteTime(n.at) }))}</div>` : '';
    const gone = n.retracted_at
      ? `<div class="meta">${esc(txt('ui.notes.withdrawn_by',
          { who: n.retracted_by || '—', when: noteTime(n.retracted_at) }))}</div>`
      : '';
    const older = hist.length ? `<details class="note-history"><summary>${
        esc(txt('ui.notes.history', { count: hist.length }))}</summary>${
        hist.map(h => `<div class="note-version"><div class="meta">${
          esc(h.examiner || '—')} · ${esc(noteTime(h.at))}</div>
          <div class="note-body">${escText(h.body)}</div></div>`).join('')}
      </details>` : '';
    const actions = n.retracted_at ? '' : `<div class="note-actions">
        <button class="ghost" data-note-edit="${i}">${txt('ui.notes.edit')}</button>
        <button class="ghost" data-note-withdraw="${i}">${txt('ui.notes.withdraw')}</button>
      </div>`;
    return `<div class="result note${n.retracted_at ? ' is-withdrawn' : ''}"
        data-i="${i}">
      <div class="top"><span class="kind">${esc(n.author || '—')}</span>
        <span class="off">${esc(noteTime(n.created_at))}</span></div>
      <div class="note-body">${escText(n.body)}</div>
      ${edited}${gone}${older}${actions}
    </div>`;
  }).join('');
  box.querySelectorAll('[data-note-edit]').forEach(b =>
    b.addEventListener('click', () => editNote(+b.dataset.noteEdit)));
  box.querySelectorAll('[data-note-withdraw]').forEach(b =>
    b.addEventListener('click', () => withdrawNote(+b.dataset.noteWithdraw)));
  // A refresh (a colleague's note arriving, or this examiner's own add)
  // must not throw away an edit in progress.
  const open = S.noteEdit;
  if (open) {
    const i = S.notes.findIndex(n => n.id === open.id && !n.retracted_at);
    if (i >= 0) {
      editNote(i, open.draft);
    } else {
      S.noteEdit = null;
      const box2 = $('#note-body');
      if (box2 && !box2.value.trim()) box2.value = open.draft;
      toast(txt('ui.notes.changed_while_editing'));
    }
  }
}

async function noteResult(r) {
  if (!r || r.error) {
    toast(r?.error || txt('ui.notes.none'));
    await loadNotes();
    return false;
  }
  S.notes = r.notes || [];
  if ($('#note-show-retracted')?.checked) await loadNotes();
  else renderNotes();
  return true;
}

async function addNote() {
  const el = $('#note-body');
  const body = (el.value || '').trim();
  if (!body) return el.focus();
  if (await noteResult(await api.post('note', { body, case: S.notesCase }))) {
    el.value = '';
  }
}

function editNote(i, draft = null) {
  const n = S.notes[i];
  const card = $(`#note-results .note[data-i="${i}"]`);
  if (!n || !card) return;
  const body = card.querySelector(':scope > .note-body');
  const actions = card.querySelector('.note-actions');
  if (!body || !actions) return;
  const area = document.createElement('textarea');
  area.value = draft ?? n.body;
  area.rows = Math.min(12, Math.max(3, area.value.split('\n').length + 1));
  S.noteEdit = { id: n.id, draft: area.value };
  area.addEventListener('input', () => { S.noteEdit.draft = area.value; });
  body.replaceWith(area);
  actions.innerHTML = `<button class="solid" data-save>${txt('ui.notes.save')}</button>
    <button class="ghost" data-cancel>${txt('ui.notes.cancel')}</button>`;
  actions.querySelector('[data-cancel]').addEventListener('click', () => {
    S.noteEdit = null;
    renderNotes();
  });
  actions.querySelector('[data-save]').addEventListener('click', async () => {
    const text = area.value.trim();
    if (!text) return area.focus();
    const r = await api.post('note/edit',
                             { id: n.id, body: text, case: S.notesCase });
    if (r && !r.error) S.noteEdit = null;
    await noteResult(r);
  });
  if (draft === null) area.focus();
}

async function withdrawNote(i) {
  const n = S.notes[i];
  if (!n || !window.confirm(txt('ui.notes.confirm_withdraw'))) return;
  await noteResult(await api.post('note/retract',
                                  { id: n.id, case: S.notesCase }));
}

$('#btn-note-add')?.addEventListener('click', addNote);
$('#note-body')?.addEventListener('keydown', e => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) addNote();
});
$('#note-show-retracted')?.addEventListener('change', loadNotes);

// Structure templates: rows of (offset, size, name, kind, note) an examiner
// writes in the interface and keeps in the case. The server validates every
// field again; this only shapes the form and shows what it sends back.
const TPL = {
  case: null, list: [], kinds: [], limits: {},
  sel: null,          // a saved template's id, 'new', or null
  draft: null,        // {name, description, fields: [{offset, size, ...}]}
  revision: null,     // the saved revision the draft started from
  dirty: false, error: '', preview: null, previewAt: '', previewBase: 0,
};

const TPL_FIXED = { u8: 1, u16: 2, u32: 4, u64: 8, i8: 1, i16: 2, i32: 4,
                    i64: 8, guid: 16 };

const tplBlankField = () => ({ offset: '', size: '', name: '', kind: 'u32',
                               note: '' });

function tplDraftFrom(t) {
  return {
    name: t.name, description: t.description || '',
    fields: t.fields.map(f => ({ offset: String(f.offset),
                                 size: String(f.size), name: f.name,
                                 kind: f.kind, note: f.note || '' })),
  };
}

// "28", "0x1C" or "1C" (with an 0x) as a whole number; anything else is null,
// which the server answers with a message naming the field.
function tplNumber(text) {
  const t = String(text ?? '').trim();
  if (/^0x[0-9a-f]+$/i.test(t)) return parseInt(t, 16);
  if (/^\d+$/.test(t)) return parseInt(t, 10);
  return null;
}

function tplBody() {
  const d = TPL.draft;
  return {
    name: d.name, description: d.description,
    fields: d.fields.map(f => ({ offset: tplNumber(f.offset),
                                 size: tplNumber(f.size), name: f.name,
                                 kind: f.kind, note: f.note })),
  };
}

const tplSelected = () => TPL.list.find(t => t.id === TPL.sel) || null;

async function loadTemplates() {
  if (!S.casePath) {
    Object.assign(TPL, { case: null, list: [], sel: null, draft: null,
                         revision: null, dirty: false, error: '',
                         preview: null });
    return renderTemplates();
  }
  const r = await api.get('case/templates').catch(() => null);
  if (!r || r.error) {
    TPL.error = r?.error || '';
    return renderTemplates();
  }
  if (TPL.case && TPL.case !== r.case) {
    Object.assign(TPL, { sel: null, draft: null, revision: null,
                         dirty: false, preview: null });
  }
  TPL.case = r.case;
  TPL.list = r.templates || [];
  TPL.kinds = r.kinds || [];
  TPL.limits = r.limits || {};
  TPL.error = '';
  // What is being edited was deleted elsewhere: keep the form so the work
  // is not lost, but it can only be saved as a new template.
  if (TPL.sel !== null && TPL.sel !== 'new' && !tplSelected()) {
    TPL.sel = 'new';
    TPL.revision = null;
  }
  renderTemplates();
}

function tplDiscardOk() {
  return !TPL.dirty || window.confirm(txt('ui.templates.confirm_discard'));
}

function tplChoose(id) {
  if (id === TPL.sel && TPL.draft) return;
  if (!tplDiscardOk()) return;
  const t = id === 'new' ? null : TPL.list.find(x => x.id === id);
  TPL.sel = t ? t.id : 'new';
  TPL.draft = t ? tplDraftFrom(t)
    : { name: '', description: '', fields: [tplBlankField()] };
  TPL.revision = t ? t.revision : null;
  TPL.dirty = false;
  TPL.preview = null;
  renderTemplates();
}

function tplKindOptions(cur) {
  const ints = TPL.kinds.filter(k => k in TPL_FIXED && k !== 'guid');
  const rest = TPL.kinds.filter(k => !ints.includes(k));
  const opt = k => `<option value="${esc(k)}"${k === cur ? ' selected' : ''}>${
    esc(k)}</option>`;
  return `<optgroup label="${esc(txt('ui.templates.kind_group_int'))}">${
    ints.map(opt).join('')}</optgroup><optgroup label="${
    esc(txt('ui.templates.kind_group_other'))}">${rest.map(opt).join('')}</optgroup>`;
}

function renderTemplates() {
  const list = $('#tpl-list');
  const ed = $('#tpl-editor');
  const out = $('#tpl-results');
  if (!list || !ed || !out) return;
  $('#btn-tpl-new').disabled = !S.casePath;
  if (!S.casePath) {
    list.innerHTML = '';
    ed.innerHTML = `<p class="empty">${esc(txt('ui.templates.no_case'))}</p>`;
    out.innerHTML = '';
    return;
  }
  if (TPL.error) {
    ed.innerHTML = `<p class="empty">${esc(TPL.error)}</p>`;
    return;
  }
  list.innerHTML = TPL.list.length
    ? `<div class="tpl-items" role="listbox" aria-label="${
        esc(txt('ui.templates.list_label'))}">${TPL.list.map(t => `
        <button class="tpl-item${t.id === TPL.sel ? ' is-on' : ''}${
          t.damaged ? ' is-bad' : ''}" data-id="${t.id}" role="option"
          aria-selected="${t.id === TPL.sel}">${esc(t.name)}${
          t.damaged ? ' ⚠' : ''}</button>`).join('')}</div>`
    : `<p class="empty">${esc(txt('ui.templates.none'))}</p>`;
  $$('#tpl-list .tpl-item').forEach(b =>
    b.addEventListener('click', () => tplChoose(+b.dataset.id)));

  const d = TPL.draft;
  if (!d) {
    ed.innerHTML = '';
    out.innerHTML = `<p class="empty">${esc(txt('ui.templates.preview_empty'))}</p>`;
    return;
  }
  const saved = tplSelected();
  const max = TPL.limits;
  const meta = saved
    ? `<p class="hint">${esc(txt('ui.templates.saved_by', {
        who: saved.examiner || '—', when: fmt.time(saved.updated_at),
        revision: saved.revision }))}</p>` : '';
  const damaged = saved?.damaged
    ? `<p class="hint is-warn">${esc(txt('ui.templates.damaged',
        { why: saved.damaged }))}</p>` : '';
  ed.innerHTML = `
    ${meta}${damaged}
    <label class="field"><span>${esc(txt('ui.templates.name'))}</span>
      <input type="text" id="tpl-name" maxlength="${max.name || 80}"
             value="${esc(d.name)}"></label>
    <label class="field"><span>${esc(txt('ui.templates.description'))}</span>
      <textarea id="tpl-desc" rows="2"
        maxlength="${max.description || 500}">${esc(d.description)}</textarea></label>
    <table class="tpl-fields">
      <thead><tr>
        <th>${esc(txt('ui.templates.col_offset'))}</th>
        <th>${esc(txt('ui.templates.col_size'))}</th>
        <th>${esc(txt('ui.templates.col_name'))}</th>
        <th>${esc(txt('ui.templates.col_kind'))}</th>
        <th>${esc(txt('ui.templates.col_note'))}</th><th></th></tr></thead>
      <tbody>${d.fields.map((f, i) => `
        <tr data-i="${i}">
          <td><input type="text" data-k="offset" value="${esc(f.offset)}"
               placeholder="${esc(txt('ui.templates.offset_hint'))}"
               inputmode="text"></td>
          <td><input type="text" data-k="size" value="${esc(f.size)}"
               ${f.kind in TPL_FIXED ? 'readonly' : ''}></td>
          <td><input type="text" data-k="name" value="${esc(f.name)}"
               maxlength="${max.name || 80}"></td>
          <td><select data-k="kind">${tplKindOptions(f.kind)}</select></td>
          <td><input type="text" data-k="note" value="${esc(f.note)}"
               maxlength="${max.note || 200}"></td>
          <td><button class="ghost" data-remove
               title="${esc(txt('ui.templates.remove_field'))}"
               aria-label="${esc(txt('ui.templates.remove_field'))}">✕</button></td>
        </tr>`).join('')}</tbody></table>
    <div class="row">
      <button class="ghost" id="tpl-add-field">${esc(txt('ui.templates.add_field'))}</button>
      <span class="hint">${d.fields.length}/${max.fields || 512}</span>
    </div>
    <div class="row tpl-actions">
      <button class="solid" id="tpl-save">${esc(txt('ui.templates.save'))}</button>
      ${saved ? `<button class="ghost" id="tpl-copy">${
        esc(txt('ui.templates.save_copy'))}</button>
        <button class="ghost" id="tpl-delete">${
        esc(txt('ui.templates.delete'))}</button>` : ''}
      <button class="ghost" id="tpl-revert"${TPL.dirty ? '' : ' disabled'}>${
        esc(txt('ui.templates.revert'))}</button>
      <span class="hint" id="tpl-dirty">${
        TPL.dirty ? esc(txt('ui.templates.unsaved')) : ''}</span>
    </div>
    <div class="tpl-try">
      <h4>${esc(txt('ui.templates.preview_heading'))}</h4>
      <div class="row">
        <label class="row"><span>${esc(txt('ui.templates.preview_from'))}</span>
          <select id="tpl-base">${tplBaseOptions()}</select></label>
        <label class="row"><span>${esc(txt('ui.templates.preview_at'))}</span>
          <input type="text" id="tpl-at" value="${esc(TPL.previewAt)}"
                 placeholder="${esc(txt('ui.templates.preview_offset_hint'))}"></label>
        <button class="solid" id="tpl-preview">${esc(txt('ui.templates.preview'))}</button>
      </div>
    </div>`;
  wireTemplateEditor();
  renderTemplatePreview();
}

// Where an offset is counted from: the start of the image, or the start of
// one of its partitions.
function tplBaseOptions() {
  const parts = (S.volumes?.partitions || []);
  return [`<option value="0"${TPL.previewBase === 0 ? ' selected' : ''}>${
    esc(txt('ui.templates.from_image'))}</option>`].concat(parts.map((p, i) =>
    `<option value="${p.offset}"${TPL.previewBase === p.offset ? ' selected' : ''}>${
      esc(txt('ui.templates.from_partition', {
        name: p.slot || `#${i + 1}`, offset: '0x' + fmt.hex(p.offset, 8) }))
    }</option>`)).join('');
}

function tplMarkDirty() {
  TPL.dirty = true;
  const el = $('#tpl-dirty');
  if (el) el.textContent = txt('ui.templates.unsaved');
  const rv = $('#tpl-revert');
  if (rv) rv.disabled = false;
}

function wireTemplateEditor() {
  $('#tpl-name').addEventListener('input', e => {
    TPL.draft.name = e.target.value; tplMarkDirty();
  });
  $('#tpl-desc').addEventListener('input', e => {
    TPL.draft.description = e.target.value; tplMarkDirty();
  });
  $$('#tpl-editor .tpl-fields tbody tr').forEach(tr => {
    const f = TPL.draft.fields[+tr.dataset.i];
    tr.querySelectorAll('[data-k]').forEach(inp => {
      const k = inp.dataset.k;
      inp.addEventListener(k === 'kind' ? 'change' : 'input', () => {
        f[k] = inp.value;
        tplMarkDirty();
        if (k === 'kind') {
          // A kind with a fixed width sets the size, so it cannot disagree.
          if (f.kind in TPL_FIXED) f.size = String(TPL_FIXED[f.kind]);
          renderTemplates();
        }
      });
    });
    tr.querySelector('[data-remove]').addEventListener('click', () => {
      TPL.draft.fields.splice(+tr.dataset.i, 1);
      if (!TPL.draft.fields.length) TPL.draft.fields.push(tplBlankField());
      tplMarkDirty();
      renderTemplates();
    });
  });
  $('#tpl-add-field').addEventListener('click', () => {
    TPL.draft.fields.push(tplBlankField());
    tplMarkDirty();
    renderTemplates();
    const rows = $$('#tpl-editor .tpl-fields tbody tr');
    rows[rows.length - 1]?.querySelector('[data-k="offset"]')?.focus();
  });
  $('#tpl-save').addEventListener('click', () => saveTemplate(false));
  $('#tpl-copy')?.addEventListener('click', () => saveTemplate(true));
  $('#tpl-delete')?.addEventListener('click', deleteTemplate);
  $('#tpl-revert').addEventListener('click', () => {
    if (!window.confirm(txt('ui.templates.confirm_discard'))) return;
    // The current saved version, which after a conflict is the other
    // examiner's, so the revision moves with it.
    const t = tplSelected();
    TPL.draft = t ? tplDraftFrom(t)
      : { name: '', description: '', fields: [tplBlankField()] };
    TPL.revision = t ? t.revision : null;
    TPL.dirty = false;
    $('#tpl-results').innerHTML = '';
    renderTemplates();
  });
  $('#tpl-base').addEventListener('change', e => { TPL.previewBase = +e.target.value; });
  $('#tpl-at').addEventListener('input', e => { TPL.previewAt = e.target.value; });
  $('#tpl-at').addEventListener('keydown', e => {
    if (e.key === 'Enter') previewTemplate();
  });
  $('#tpl-preview').addEventListener('click', previewTemplate);
}

async function saveTemplate(asCopy) {
  const editing = !asCopy && TPL.sel !== 'new' && tplSelected();
  const body = { case: TPL.case, template: tplBody() };
  if (asCopy) {
    // A copy is a new template: it keeps the fields, and needs its own name.
    body.template.name = (TPL.draft.name || '').trim()
      + txt('ui.templates.copy_suffix');
  } else if (editing) {
    body.id = TPL.sel;
    body.revision = TPL.revision;
  }
  const r = await api.post('case/template', body).catch(() => null);
  if (!r) return toast(txt('messages.templates_conflict'));
  if (r.templates) TPL.list = r.templates;
  if (r.error) {
    // The form stays as it was, so nothing typed is lost.
    if (r.templates) toast(txt('messages.templates_conflict'));
    TPL.error = '';
    renderTemplates();
    $('#tpl-results').innerHTML = `<p class="empty is-warn">${esc(r.error)}</p>`;
    return;
  }
  TPL.sel = r.id;
  TPL.draft = tplDraftFrom(r.template);
  TPL.revision = r.template.revision;
  TPL.dirty = false;
  renderTemplates();
  toast(txt('messages.templates_saved'), 'action');
  if (TPL.previewAt.trim()) previewTemplate();
}

async function deleteTemplate() {
  const t = tplSelected();
  if (!t || !window.confirm(txt('ui.templates.confirm_delete', { name: t.name }))) return;
  const r = await api.post('case/template/delete',
                           { case: TPL.case, id: t.id,
                             revision: TPL.revision }).catch(() => null);
  if (r?.templates) TPL.list = r.templates;
  if (!r || r.error) {
    toast(r?.error || txt('messages.templates_conflict'));
    return renderTemplates();
  }
  Object.assign(TPL, { sel: null, draft: null, revision: null,
                       dirty: false, preview: null });
  renderTemplates();
  toast(txt('messages.templates_deleted'), 'action');
}

async function previewTemplate() {
  if (!S.open) return toast(txt('messages.templates_need_evidence'));
  const at = tplNumber(TPL.previewAt);
  const r = await api.post('structure/preview', {
    template: tplBody(), offset: at === null ? -1 : at,
    part: TPL.previewBase || undefined,
  }).catch(() => null);
  TPL.preview = r && !r.error ? r : { error: r?.error || '' };
  renderTemplatePreview();
}

function renderTemplatePreview() {
  const out = $('#tpl-results');
  if (!out) return;
  const p = TPL.preview;
  if (!p) {
    out.innerHTML = `<p class="empty">${esc(txt('ui.templates.preview_empty'))}</p>`;
    return;
  }
  if (p.error !== undefined) {
    out.innerHTML = `<p class="empty is-warn">${esc(p.error)}</p>`;
    return;
  }
  const total = p.fields.length + p.skipped;
  out.innerHTML = `
    <div class="results-head">${esc(txt('ui.templates.preview_title', {
      name: TPL.draft?.name || '', offset: fmt.hex(p.offset, 8) }))}</div>
    ${p.skipped ? `<p class="hint is-warn">${esc(txt('ui.templates.preview_short',
      { skipped: p.skipped, total }))}</p>` : ''}
    <table class="tpl-out">
      <thead><tr><th>${esc(txt('ui.templates.col_name'))}</th>
        <th>${esc(txt('ui.templates.col_value'))}</th>
        <th>${esc(txt('ui.templates.col_raw'))}</th>
        <th>${esc(txt('ui.templates.col_at'))}</th>
        <th>${esc(txt('ui.templates.col_note'))}</th></tr></thead>
      <tbody>${p.fields.map((f, i) => `
        <tr data-i="${i}" title="${esc(f.note || '')}">
          <td>${esc(f.name)}</td>
          <td class="mono">${esc(String(f.value))}</td>
          <td class="mono dim">${esc(f.raw)}</td>
          <td class="mono dim">0x${fmt.hex(f.offset, 8)} · ${f.size}B</td>
          <td class="dim">${esc(f.note || '')}</td></tr>`).join('')}</tbody></table>`;
}

$('#btn-tpl-new')?.addEventListener('click', () => tplChoose('new'));

function markFrame() {
  if (!S.scope.file && inPieces()) return volumeFrame(S.scope.part);
  if (!S.scope.file || !S.scope.entry) return { frame: 'media' };
  const e = S.scope.entry;
  return {
    frame: 'file',
    part: S.scope.part,
    node: String(nodeValue(e) ?? e.path ?? ''),
    stream: S.scope.stream || null,
    snap: S.scope.snap ?? null,
    name: e.name || '',
  };
}

// A mark on bytes of a volume that are not in the image at its start plus
// their offset counts from the volume, and says which.
function volumeFrame(part) {
  const p = partIn(S.activeId, part);
  return { frame: 'volume', part, name: partName(p) };
}

function markIn(part, offset, length, label, source, note = '') {
  const apart = displaced(partIn(S.activeId, part));
  return saveMark(offset + (apart ? 0 : (part || 0)), length, label, source,
                  note, '', true, apart ? volumeFrame(part) : null);
}

async function saveMark(absOffset, length, label, source, note = '',
                        category = '', inReport = true, where = null,
                        exhibit = S.activeId) {
  const frame = where || { frame: 'media' };
  await api.post('bookmark', {
    offset: absOffset, length, label, note, source, category,
    colour: (S.markCats.find(c => c.name === category) || {}).colour || '',
    in_report: inReport,
    frame: frame.frame,
    part: frame.part ?? null,
    node: frame.node ?? null,
    stream: frame.stream ?? null,
    mark_in: frame.name ?? null,
    snap: frame.snap ?? undefined,
  }, exhibit);
  await loadMarks();
  toast(inReport ? txt('messages.mark_saved_case')
                 : txt('messages.mark_saved_working_mark_kept_out_report'));
}

async function openDocument(e, part) {
  const token = (pvToken = Symbol());
  pvSet(e.name, 'document', `<p class="empty">${txt('ui.preview_entry.reading')}</p>`);
  const d = await api.get('document', { part: partOffset(part),
                                       entry: JSON.stringify(e),
                                       snap: snapParam(part) });
  if (pvToken !== token) return;
  if (d.error) return pvSet(e.name, 'document',
    `<div class="notice bad">${esc(d.error)}</div>`);
  if (!d.document) {
    return pvSet(e.name, 'document',
      `<p class="empty">${esc(d.note)}</p>
       <div class="actions">
         <button class="ghost" id="doc-as-zip">${txt('ui.open_archive')}</button>
       </div>`) || bindDocZip(e, part);
  }

  const meta = Object.entries(d.metadata || {});
  const secs = (d.sections || []).map((sec, i) => `
    <details class="docsec"${i === 0 ? ' open' : ''}>
      <summary>${esc(sec.name)} <span class="dq">${
        sec.text.length.toLocaleString()}</span></summary>
      <pre class="doctext">${escText(sec.text)}</pre>
    </details>`).join('');

  pvSet(e.name, d.kind, `
    ${(d.findings || []).map(f =>
        `<div class="notice bad">${esc(f)}</div>`).join('')}
    ${meta.length ? `<h3>Document properties</h3>
      ${kv(meta.map(([k, v]) => [k, String(v)]))}
      <p class="hint">${esc(d.note)}</p>` : ''}
    ${secs || '<p class="empty">The document carries no text.</p>'}
    <div class="actions">
      <button class="ghost" id="doc-as-zip">${txt('ui.open_archive')}</button>
    </div>`);
  bindDocZip(e, part);
}

function bindDocZip(e, part) {
  $('#doc-as-zip')?.addEventListener('click', () => openArchive(e, part));
}

function applyReadOnly() {
  // Server-side is authoritative (engine.server refuses these routes
  // regardless of what the UI shows); this only keeps read-only examiners
  // from reaching for a control that would just be refused.
  const btn = $('#btn-tag-export');
  if (btn) btn.disabled = S.readOnly;
}

function applyEmptyCase(r) {
  const next = r.case_path || r.case?.path || null;
  enterCase(next);
  S.open = false;
  S.image = null;
  S.volumes = null;
  S.caseInfo = r.case;
  S.casePath = next;
  loadCasePrefs();
  S.exhibits = [];
  S.activeId = null;
  startPulse();
  const caseFile = S.casePath ? S.casePath.replace(/^.*[\\/]/, '') : null;
  $('#evidence-bar').innerHTML = `
    <span class="name">${esc(caseFile || r.case?.name || 'No case file')}</span>
    <span class="meta">no evidence · ${
      esc(r.case?.examiner || 'unattributed')}</span>
    <button class="ghost" id="btn-add">${txt('ui.apply_empty_case.add_evidence')}</button>
    <button class="ghost" id="btn-case">${txt('ui.app.case')}</button>`;
  $('#btn-add').addEventListener('click', () => openDialog({ add: true }));
  $('#btn-case').addEventListener('click', () => caseDialog());
  $('#btn-audit').hidden = false;
  $('#btn-report').hidden = S.readOnly;
  $('#integrity').hidden = true;
  if ($('.view[data-view="cases"]')?.classList.contains('is-on')) {
    renderCases();
  }
  $('#tree').innerHTML =
    `<p class="empty">${txt('ui.case_evidence_use')} <strong>Add `
    + 'evidence</strong> to put an image in it — its bookmarks, tags and '
    + 'audit trail are still here.</p>';
  previewNone(txt('messages.case_evidence_yet'));
  setEmptyScope(caseFile || r.case?.name || txt('ui.cases.no_case'), null);
  S.noteEdit = null;
  loadNotes();
  loadTemplates();
}

function examinerName() {
  const raw = (S.examiner || S.caseInfo?.examiner || "").trim();
  return (!raw || raw.toLowerCase() === "unattributed") ? null : raw;
}

async function loadWho() {
  const r = await api.get('whoami');
  S.examiner = r.name || null;
  const el = $('#who-name');
  if (el) el.textContent = r.name || 'Set name';
  $('#btn-who')?.classList.toggle('is-unset', !r.name);
  return r.name;
}

async function setWho(name) {
  const r = await api.post('whoami', { name });
  if (r.error) return toast(r.error);
  await loadWho();
  if ($('.view[data-view="cases"]')?.classList.contains('is-on')) renderCases();
  toast(txt('messages.toast.work_now_recorded_name', { name: name }));
}

async function openWho() {
  await loadWho();
  $('#who-input').value = S.examiner || '';
  const who = await api.get('analysts');
  const others = (who.analysts || []).filter(a => a.name !== S.examiner);
  const idle = who.unnamed || 0;
  const tail = !idle ? '' :
    `<p class="hint">${txt('help.who.idle_browsers',
                          { count: idle })}</p>`;
  $('#who-others').innerHTML = (!others.length && !idle) ? '' : `
    <h3>${txt('ui.also_working_here')}</h3>
    ${others.length ? kv(others.map(a => [a.name, a.case || 'no case open']))
                    : ''}
    ${tail}
    <p class="hint">${esc(who.note)}</p>`;
  $('#dlg-who').showModal();
  $('#who-input').focus();
}

let pickerRows = [];
const picked = new Set();

const COST_RANK = { instant: 0, quick: 1, minutes: 2, long: 3 };

let pickerPresence = {};

async function openPicker() {
  if (!S.open) return toast(txt('messages.toast.open_evidence_first'));
  const [r, presence] = await Promise.all([
    api.get('artifacts'), api.get('artifacts/presence')]);
  pickerRows = r.artifacts || [];
  pickerPresence = presence || {};
  if (!picked.size) {
    const ok = new Set(pickerRows.filter(a => a.available !== false)
                                 .map(a => a.id));
    (r.triage || []).filter(id => ok.has(id)).forEach(id => picked.add(id));
  }
  renderPicker();
  $('#dlg-picker').showModal();
}

function presenceHint(id) {
  const p = pickerPresence;
  if (id === 'recyclebin' && p.recyclebin?.found) {
    return txt('ui.presence.recyclebin_found', { count: p.recyclebin.count });
  }
  if (id === 'prefetch' && p.prefetch?.found) {
    return txt('ui.presence.prefetch_found', { count: p.prefetch.count });
  }
  if (id === 'browser' && p.browser?.found) {
    return txt('ui.presence.browser_found', { count: p.browser.profiles.length });
  }
  return null;
}

function renderPicker() {
  const groups = {};
  for (const a of pickerRows) (groups[a.cost] = groups[a.cost] || []).push(a);
  const order = Object.keys(groups).sort((x, y) => COST_RANK[x] - COST_RANK[y]);

  $('#picker-list').innerHTML = order.map(cost => `
    <div class="pick-group">
      <div class="pick-cost">${esc(cost)}
        <span class="pick-costnote">${esc(groups[cost][0].cost_note)}</span></div>
      ${groups[cost].map(a => {
        const off = a.available === false;
        const hint = !off && presenceHint(a.id);
        return `
        <label class="pick${off ? ' is-off' : ''}">
          <input type="checkbox" data-id="${esc(a.id)}"
                 ${picked.has(a.id) && !off ? 'checked' : ''}
                 ${off ? 'disabled' : ''}>
          <span class="pick-body">
            <span class="pick-label">${esc(a.label)}</span>
            <span class="pick-answers">${esc(a.answers)}</span>
            ${hint ? `<span class="pick-presence">${esc(hint)}</span>` : ''}
            ${off ? `<span class="pick-why">${
              esc(a.unavailable_because || 'Not available for this image.')
            }</span>` : ''}
          </span>
        </label>`;
      }).join('')}
    </div>`).join('');

  $$('#picker-list input[type=checkbox]').forEach(el =>
    el.addEventListener('change', () => {
      el.checked ? picked.add(el.dataset.id) : picked.delete(el.dataset.id);
      updateSelection();
    }));
  updateSelection();
}

function updateSelection() {
  const runnable = new Set(pickerRows.filter(a => a.available !== false)
                                     .map(a => a.id));
  const n = [...picked].filter(id => runnable.has(id)).length;
  $('#pick-run').disabled = n === 0;
  $('#pick-run').textContent = n ? `Run ${n} selected` : 'Run selected';
}

async function runSelection(ids) {
  const rows = pickerRows.filter(a => ids.includes(a.id) && a.available !== false);
  rows.sort((a, b) => COST_RANK[a.cost] - COST_RANK[b.cost]);
  const parts = (S.volumes?.partitions || [])
    .filter(p => p.allocated && p.detected);

  // Every one of them is for this exhibit, whatever is chosen meanwhile.
  const exhibit = S.activeId;
  let ran = 0, failed = 0, skipped = 0;

  const jobs = [];
  for (const a of rows) {
    if (!a.route) { skipped++; continue; }
    for (const p of (a.per_volume ? parts : [null])) jobs.push({ a, p });
  }

  const RUN_AT_ONCE = 4;
  let next = 0;

  async function worker() {
    while (next < jobs.length) {
      const { a, p } = jobs[next++];
      const body = p ? { part: p.offset } : {};
      try {
        let r;
        if (a.method === 'GET') {
          r = await api.get(a.route, body, exhibit);
        } else {
          r = await api.post(a.route, body, exhibit);
          if (r && r.id && r.state) r = await awaitTask(r, a.label, { anyExhibit: true });
        }
        if (r && r.error) { failed++; } else { ran++; }
      } catch (err) {
        failed++;
      }
      pollTasks();
    }
  }

  await Promise.all(Array.from({ length: Math.min(RUN_AT_ONCE, jobs.length) },
                               worker));
  await loadTriage();
  if (S.activeId === exhibit) await loadSavedArtefacts();
  const where = nameIfSeveral(exhibit);
  toast((where ? where + ': ' : '')
        + txt('messages.artefacts.runs_finished', { count: ran })
        + (failed ? `, ${failed} failed` : '')
        + (skipped ? txt('ui.skipped_already_known', { skipped: skipped }) : '') + '.');
}

function initPlatformKeys() {
  const pal = $('#btn-palette');
  if (pal) {
    pal.textContent = MOD_LABEL('K');
    pal.title = 'Commands — ' + MOD_LABEL('K');
  }
  $$('kbd.mod').forEach(k => { k.textContent = MOD_KEY; });
}

const NO_CLOSE_BUTTON = ['dlg-busy', 'dlg-palette'];

function initDialogClose() {
  $$('dialog').forEach(dlg => {
    if (NO_CLOSE_BUTTON.includes(dlg.id)) return;
    if (dlg.querySelector(':scope > .dlg-x, :scope > * > .dlg-x')) return;
    const x = document.createElement('button');
    x.type = 'button';
    x.className = 'dlg-x';
    x.title = 'Close (Esc)';
    x.setAttribute('aria-label', 'Close');
    x.innerHTML = '&times;';
    x.addEventListener('click', () => dlg.close('cancel'));
    (dlg.querySelector(':scope > .dlg') || dlg).prepend(x);
  });
}

function initPicker() {
  $('#btn-picker')?.addEventListener('click', openPicker);
  $('#pick-triage')?.addEventListener('click', () => {
    picked.clear();
    pickerRows.filter(a => a.in_triage && a.available !== false)
              .forEach(a => picked.add(a.id));
    renderPicker();
  });
  $('#pick-all')?.addEventListener('click', () => {
    picked.clear();
    pickerRows.filter(a => a.available !== false).forEach(a => picked.add(a.id));
    renderPicker();
  });
  $('#pick-none')?.addEventListener('click', () => {
    picked.clear();
    renderPicker();
  });
  $('#dlg-picker')?.addEventListener('close', () => {
    const dlg = $('#dlg-picker');
    const go = dlg.returnValue === 'ok' && picked.size;
    dlg.returnValue = '';
    if (go) {
      runSelection([...picked]);
    }
  });
}

let usnPage = 0, usnQuery = '', usnReason = '';
const USN_PER_PAGE = 200;

async function loadUsn(part) {
  const r = await ofChosen(api.get('usn', {
    part, offset: usnPage * USN_PER_PAGE, limit: USN_PER_PAGE,
    q: usnQuery || undefined, reason: usnReason || undefined,
  }));
  if (!r) return;
  if (!r.loaded) {
    $('#art-results').innerHTML =
      `<p class="empty">${txt('ui.change_journal_been_read_yet')}</p>`;
    return;
  }
  renderUsn(r, part);
}

function renderUsn(r, part) {
  const st = r.stats || {}, j = r.journal || {};
  const pages = Math.max(1, Math.ceil(r.total / USN_PER_PAGE));
  const notes = [];
  if (st.resyncs) {
    notes.push(`<p class="notice bad">${txt('help.resyncs_point_s_journal_could_followed_skipped', { resyncs: st.resyncs.toLocaleString(), resync_bytes: st.resync_bytes.toLocaleString() })}</p>`);
  }
  if (st.sparse_skipped) {
    notes.push(`<p class="notice">${txt('help.sparse_skipped_stream_unallocated_windows_purges_head', { sparse_skipped: fmt.bytes(st.sparse_skipped) })}</p>`);
  }
  if (j.readable) {
    notes.push(`<p class="hint">${txt('help.journal_journal_id_cap_max_size_lowest', { journal_id: esc(j.journal_id), max_size: fmt.bytes(j.max_size), lowest_valid_usn: (j.lowest_valid_usn || 0).toLocaleString() })}</p>`);
  }

  const rows = (r.records || []).map(x => `
    <tr data-mft="${x.mft ?? ''}">
      <td class="dv">${esc(fmt.time(x.timestamp))}</td>
      <td class="dv">${esc(x.name || '—')}</td>
      <td class="dv">${esc((x.reasons || []).join(', '))}</td>
      <td class="dv">${x.is_dir ? 'dir' : 'file'}</td>
      <td class="dv">${x.mft ?? '—'}</td>
      <td class="dv">${x.parent_mft ?? '—'}</td>
      <td class="dv">${(x.usn ?? 0).toLocaleString()}</td>
    </tr>`).join('');

  $('#art-results').innerHTML = `
    ${notes.join('')}
    <div class="runbar">
      <input type="text" id="usn-q" class="dv-filter" placeholder="${txt('ui.name_placeholder')}"
             value="${esc(usnQuery)}">
      <select id="usn-reason">
        <option value="">${txt('ui.every_change')}</option>
        ${(r.reasons || []).map(x =>
          `<option value="${esc(x)}"${x === usnReason ? ' selected' : ''}>${esc(x)}</option>`
        ).join('')}
      </select>
      <button class="ghost" id="usn-prev"${usnPage ? '' : ' disabled'}>${txt('ui.render_usn.prev')}</button>
      <span class="len">${txt('ui.render_usn.pager', {
        page: (usnPage + 1).toLocaleString(),
        pages: pages.toLocaleString(),
        count: r.total, n: r.total.toLocaleString() })}</span>
      <button class="ghost" id="usn-next"${
        usnPage + 1 >= pages ? ' disabled' : ''}>${txt('ui.render_usn.next')}</button>
    </div>
    <table class="dv-list">
      <thead><tr><th>${txt('ui.render_usn.when')}</th><th>${txt('ui.render_registry.name')}</th><th>${txt('ui.happened')}</th><th>${txt('ui.render_usn.kind')}</th>
        <th>${txt('ui.render_usn.mft')}</th><th>${txt('ui.render_usn.parent')}</th><th>${txt('ui.render_usn.usn')}</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;

  $('#usn-prev').addEventListener('click', () => {
    if (usnPage) { usnPage--; loadUsn(part); }
  });
  $('#usn-next').addEventListener('click', () => {
    if (usnPage + 1 < pages) { usnPage++; loadUsn(part); }
  });
  $('#usn-reason').addEventListener('change', e => {
    usnReason = e.target.value; usnPage = 0; loadUsn(part);
  });
  let t;
  $('#usn-q').addEventListener('input', e => {
    clearTimeout(t);
    const v = e.target.value;
    t = setTimeout(() => { usnQuery = v; usnPage = 0; loadUsn(part); }, 250);
  });
  initColumnResize();
}

let logPage = 0, logQuery = '', logOp = '';
const LOG_PER_PAGE = 200;

async function loadLogfile(part) {
  const r = await ofChosen(api.get('logfile', {
    part, offset: logPage * LOG_PER_PAGE, limit: LOG_PER_PAGE,
    q: logQuery || undefined, op: logOp || undefined,
  }));
  if (!r) return;
  if (!r.loaded) {
    $('#art-results').innerHTML =
      `<p class="empty">${txt('ui.logfile.not_read_yet')}</p>`;
    return;
  }
  renderLogfile(r, part);
}

function renderLogfile(r, part) {
  const rep = r.report || {}, st = rep.stats || {};
  const newest = (rep.restart || []).find(x => x.page === rep.newest_restart) || {};
  const pages = Math.max(1, Math.ceil(r.total / LOG_PER_PAGE));
  const yesno = v => txt(v ? 'ui.logfile.yes' : 'ui.logfile.no');
  const notes = [
    `<p class="hint">${esc(txt('ui.logfile.summary', {
      restarts: st.restart_pages, records: (st.records || 0).toLocaleString(),
      pages: (st.log_pages || 0).toLocaleString(),
      clean: yesno(newest.clean_shutdown), version: newest.version,
      size: (rep.size || 0).toLocaleString() }))}</p>`,
    `<p class="hint">${esc(txt('ui.logfile.caveat'))}</p>`,
  ];
  for (const f of rep.findings || []) {
    notes.push(`<p class="notice bad">${esc(f)}</p>`);
  }
  const rows = (r.records || []).map(x => {
    const ops = x.redo_name
      ? `${esc(x.redo_name)} <small>(0x${x.redo_op.toString(16)})</small> / ${
          esc(x.undo_name)} <small>(0x${x.undo_op.toString(16)})</small>`
      : esc(x.type);
    const tgt = x.redo_name
      ? `attr ${x.target_attribute}, vcn ${x.target_vcn}${
          (x.lcns || []).length ? ', lcn ' + x.lcns.join(',') : ''}`
      : '—';
    const names = (x.names || []).map(n => {
      const t = n.times || {};
      const tip = ['created', 'modified', 'mft_modified', 'accessed']
        .map(k => `${k}: ${t[k] ? fmt.time(t[k]) : '—'}`).join('\n');
      return `<span title="${esc(tip)}">${esc(n.name)}</span> <small>(${
        esc(n.from)} ${esc(n.source)}${
        n.file_reference != null ? ', file ' + n.file_reference : ''}, parent ${
        n.parent_reference})</small>`;
    }).join('<br>');
    return `<tr>
      <td class="dv">${x.lsn.toLocaleString()}</td>
      <td class="dv">${x.transaction || '—'}</td>
      <td class="dv">${ops}</td>
      <td class="dv">${esc(tgt)}</td>
      <td class="dv">${names || '—'}</td>
      <td class="dv">${x.offset.toLocaleString()}</td>
    </tr>`;
  }).join('');
  $('#art-results').innerHTML = `
    ${notes.join('')}
    <div class="runbar">
      <input type="text" id="log-q" class="dv-filter"
             placeholder="${esc(txt('ui.logfile.name_placeholder'))}" value="${esc(logQuery)}">
      <select id="log-op">
        <option value="">${txt('ui.logfile.every_operation')}</option>
        ${(r.operations || []).map(x =>
          `<option value="${esc(x)}"${x === logOp ? ' selected' : ''}>${esc(x)}</option>`
        ).join('')}
      </select>
      <button class="ghost" id="log-prev"${logPage ? '' : ' disabled'}>${txt('ui.logfile.prev')}</button>
      <span class="len">${esc(txt('ui.logfile.pager', {
        page: (logPage + 1).toLocaleString(), pages: pages.toLocaleString(),
        n: r.total.toLocaleString() }))}</span>
      <button class="ghost" id="log-next"${
        logPage + 1 >= pages ? ' disabled' : ''}>${txt('ui.logfile.next')}</button>
    </div>
    <table class="dv-list">
      <thead><tr><th>${txt('ui.logfile.lsn')}</th><th>${txt('ui.logfile.transaction')}</th>
        <th>${txt('ui.logfile.operation')}</th><th>${txt('ui.logfile.target')}</th>
        <th>${txt('ui.logfile.name')}</th><th>${txt('ui.logfile.position')}</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  $('#log-prev').addEventListener('click', () => {
    if (logPage) { logPage--; loadLogfile(part); }
  });
  $('#log-next').addEventListener('click', () => {
    if (logPage + 1 < pages) { logPage++; loadLogfile(part); }
  });
  $('#log-op').addEventListener('change', e => {
    logOp = e.target.value; logPage = 0; loadLogfile(part);
  });
  let t;
  $('#log-q').addEventListener('input', e => {
    clearTimeout(t);
    const v = e.target.value;
    t = setTimeout(() => { logQuery = v; logPage = 0; loadLogfile(part); }, 250);
  });
  initColumnResize();
}

let toastTimer;
function noticeWanted(channel) {
  if (!channel || channel === 'problem') return true;
  const set = (S.prefs && S.prefs.notify) || {};
  return set[channel] !== false;
}

function toast(msg, channel = 'problem') {
  if (!noticeWanted(channel)) return;
  const el = $('#stat-context');
  el.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(updateStatus, 6000);
}

const OPEN_STAGES = [
  ['bookmarks…', () => loadMarks()],
  [txt('ui.app.notes'), () => loadNotes()],
  [txt('ui.app.templates'), () => loadTemplates()],
  [txt('ui.tagged_items_2'), () => loadTags()],
  [txt('ui.saved_searches_2'), () => loadSavedSearches()],
  [txt('ui.hash_sets'), () => loadHashSets()],
  [txt('ui.index_state'), () => refreshIndexState()],
];

function adoptOpened(state) {
  dirCache.clear();
  walkCache.clear();
  artCache.clear();
  profileCache.clear(); profiling.clear();
  volmapCache.clear();
  applyOpened(state);
}

$('#password-cancel')?.addEventListener('click', () => $('#dlg-password').close(''));
$('#password-show')?.addEventListener('change', e => {
  $('#password-secret').type = e.target.checked ? 'text' : 'password';
});

/** Ask for the password of an encrypted disk image; null if none is given. */
function askPassword(path, wrong) {
  const dlg = $('#dlg-password');
  $('#password-path').textContent = path;
  $('#password-secret').value = '';
  $('#password-secret').type = 'password';
  $('#password-show').checked = false;
  $('#password-error').textContent = wrong || '';
  $('#password-error').hidden = !wrong;
  dlg.returnValue = '';
  dlg.showModal();
  setTimeout(() => $('#password-secret').focus(), 30);
  return new Promise(resolve => dlg.addEventListener('close', () => {
    const secret = $('#password-secret').value;
    $('#password-secret').value = '';
    resolve(dlg.returnValue === 'ok' ? secret : null);
  }, { once: true }));
}

/** Open an exhibit, asking for a password for as long as it needs one.
    null when the examiner gives none. */
async function postOpen(body) {
  let r = await api.post('open', body);
  while (r.needs_password) {
    const password = await askPassword(body.path, r.wrong ? r.error : '');
    if (password === null) return null;
    r = await api.post('open', { ...body, password });
  }
  return r;
}

async function openImage(path, examiner, casePath,
                         { add = false, kind = 'image' } = {}) {
  busy.open(add ? txt('ui.adding_evidence') : txt('ui.opening_evidence'), path);
  busy.waiting(txt('ui.reading_container'));
  let r;
  try {
    r = await postOpen({ path, examiner, case: casePath, add, kind });
    if (!r) return;
    if (r.error) return toast(r.error);
    busy.waiting(txt('ui.reading_volume_layout'));
    adoptOpened(r);
    for (const [label, fn] of OPEN_STAGES) {
      busy.waiting(label);
      await fn();
    }
  } finally {
    busy.close();
  }
  pollTasks();
  loadSavedArtefacts();
  if (r.index_reset) {
    toast(txt('messages.toast.content_index_reset_schema_update_needs_rebuilding'));
  }
  loadTimezone(true);
  if (add) {
    toast(txt('messages.added_path_exhibits_exhibits_case', { path: path.replace(/^.*[\\/]/, ''), exhibits: S.exhibits.length }));
  }
}

function applyOpened(r, { tree = true } = {}) {
  if (!r.open) return applyEmptyCase(r);
  enterCase(r.case_path || null);
  S.open = true;
  S.image = r.image;
  S.volumes = r.volumes;
  S.caseInfo = r.case;
  S.casePath = r.case_path || null;
  loadCasePrefs();
  S.exhibits = r.evidence || [];
  S.activeId = r.active_id ?? null;
  // Whatever opened this is newer than a choice still waiting for its answer.
  if (choosing.engine !== S.activeId) choosing.turn++;
  choosing.engine = S.activeId;
  S.evidenceId = r.evidence_id ?? null;
  startPulse();
  relocateIndex(r.index_pending);

  for (const ex of S.exhibits) {
    for (const p of (ex.volumes || {}).partitions || []) {
      p.ev_id = ex.evidence_id;
    }
  }
  for (const p of (S.volumes || {}).partitions || []) p.ev_id = S.activeId;

  const caseFile = S.casePath ? S.casePath.replace(/^.*[\\/]/, '') : null;
  const exhibits = S.exhibits.length;
  $('#evidence-bar').innerHTML = `
    <span class="name">${esc(caseFile || r.case?.name || 'No case file')}</span>
    <span class="meta">${exhibits
        ? txt('ui.count.exhibits', { count: exhibits }) + ' · ' : ''}${
      esc(r.case?.examiner || txt('ui.unattributed'))}</span>
    ${nameIfSeveral(S.activeId) ? `<span class="meta" id="exhibit-now" title="${
      esc(exhibitName(S.activeId))}">${txt('ui.exhibit_now')} <b>${esc(exhibitName(S.activeId))}</b></span>` : ''}
    <button class="ghost" id="btn-add">${txt('ui.apply_empty_case.add_evidence')}</button>
    <button class="ghost" id="btn-case">${txt('ui.app.case')}</button>`;
  $('#btn-add').addEventListener('click', () => openDialog({ add: true }));
  $('#btn-case').addEventListener('click', () => caseDialog());
  $('#btn-audit').hidden = false;
  $('#btn-report').hidden = S.readOnly;
  showIntegrity(S.caseInfo?.evidence?.find(e => e.id === S.activeId));
  scopeOptions();
  if ($('.view[data-view="cases"]')?.classList.contains('is-on')) {
    renderCases();
  }
  if (!tree) return;
  renderTree();
  setScope(null, r.image.size,
           S.exhibits.find(e => e.evidence_id === S.activeId)?.label
           || r.image.segments[0], S.image);
  previewNone(txt('messages.select_file_folder_preview'));
}

async function browse(path, { into = '#browser', target = '#open-path',
                              kind = 'image', onPick = null,
                              onDir = null } = {}) {
  const r = await api.get('browse', { path, for: kind });
  onDir?.(r.path);
  $(into).dataset.at = r.path;
  $(into).innerHTML = `
    <div class="item dir" data-path="${esc(r.parent)}" data-dir="1">.. </div>
    ${r.items.map(i => `<div class="item ${i.dir ? 'dir' : ''}${
         i.case ? ' is-case' : ''}"
       data-path="${esc(i.path)}" data-dir="${i.dir ? 1 : 0}">
       ${i.dir ? '▸' : (i.case ? '▣' : ' ')} ${esc(i.name)}
       <span class="sz">${i.dir || i.case || i.size == null ? '' : fmt.bytes(i.size)}</span></div>`).join('')}`;
  $$(into + ' .item').forEach(el => el.addEventListener('click', () => {
    if (el.dataset.dir === '1') {
      browse(el.dataset.path, { into, target, kind, onPick, onDir });
    } else { $(target).value = el.dataset.path; onPick?.(el.dataset.path); }
  }));
}

// -- Assembling a RAID set -----------------------------------------------------
// The definition is typed here, checked by the engine, and stored in the case;
// the members are picked from the same file browser the Open dialog uses.
const RAID_CHUNKS = [4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288,
                     1048576];
const RAID_LAYOUTS = ['left-symmetric', 'left-asymmetric', 'right-symmetric',
                      'right-asymmetric'];
const RAID_5_LAYOUTS = [...RAID_LAYOUTS, 'parity-last', 'parity-first'];
const RAID_6_LAYOUTS = [...RAID_LAYOUTS, 'ddf-zero-restart', 'ddf-N-restart',
                         'ddf-N-continue', ...RAID_5_LAYOUTS.map(l => `${l}-6`)];
const RAID_10_LAYOUTS = ['near', 'far', 'offset'].flatMap(
  k => [2, 3, 4].map(n => `${k}=${n}`));
const RAID = { members: [], focus: 0, primary: 0, dir: '/', add: false,
               zones: null, size: null };

const raidBlank = () => ({ path: '', offset: '', missing: false });
const raidLevel = () => (Number.isNaN(+$('#raid-level').value)
  ? $('#raid-level').value : +$('#raid-level').value);
// These say on each disk how they go together, so only the images are asked.
const raidJoined = level => ['lvm', 'ldm', 'btrfs'].includes(level);
const raidOwnWord = level => level === 'zfs' || raidJoined(level);
const raidNoneMissing = level => [0, 'linear'].includes(level) || raidOwnWord(level);
const raidMin = level => ({ zfs: 1, lvm: 1, ldm: 1, btrfs: 1, 4: 3, 5: 3, 6: 4 })[level] || 2;

function raidDialog() {
  const dlg = $('#dlg-raid');
  RAID.add = !!S.casePath;
  RAID.dir = (S.casePath || '').replace(/[\\/][^\\/]*$/, '') || '/';
  RAID.members = [raidBlank(), raidBlank(), raidBlank()];
  RAID.focus = 0;
  RAID.primary = 0;
  RAID.zones = null;
  RAID.size = null;
  $('#raid-name').value = '';
  $('#raid-level').value = '5';
  $('#raid-chunk').innerHTML = RAID_CHUNKS.map(c =>
    `<option value="${c}"${c === 65536 ? ' selected' : ''}>${
      fmt.bytes(c)}</option>`).join('')
    + `<option value="other">${esc(txt('ui.raid.chunk_other'))}</option>`;
  $('#raid-chunk-custom').value = '';
  $('#raid-check').innerHTML = '';
  const known = examinerName();
  $('#raid-examiner').value = known || '';
  $('#raid-examiner-field').hidden = RAID.add && !!known;
  $('#raid-case-field').hidden = RAID.add;
  $('#raid-case').value = '';
  $('#raid-add-note').hidden = !RAID.add;
  if (RAID.add) {
    $('#raid-add-note').textContent = txt('ui.raid.add_note', {
      case: S.casePath.replace(/^.*[\\/]/, ''), exhibits: S.exhibits.length });
  }
  raidSync();
  renderRaidMembers();
  browse(RAID.dir, { into: '#raid-browser', target: '#raid-pick',
                     kind: 'any', onPick: raidPicked,
                     onDir: d => { RAID.dir = d; } });
  dlg.showModal();
}

// What applies to the chosen level: mirrors have no chunk or layout, only
// 5, 6 and 10 have a layout, and a set needs enough members for its level.
function raidSync() {
  const level = raidLevel();
  $('#raid-chunk-field').hidden = ![0, 4, 5, 6, 10].includes(level);
  $('#raid-layout-field').hidden = ![5, 6, 10].includes(level);
  const layouts = level === 10 ? RAID_10_LAYOUTS
    : level === 5 ? RAID_5_LAYOUTS : RAID_6_LAYOUTS;
  if ($('#raid-layout').options.length !== layouts.length
      || !layouts.includes($('#raid-layout').value)) {
    const was = $('#raid-layout').value;
    $('#raid-layout').innerHTML = layouts.map(l => `<option value="${l}">${
      esc(level === 10 ? l : txt('ui.raid.layout_' + l))}</option>`).join('');
    if (layouts.includes(was)) $('#raid-layout').value = was;
  }
  $('#raid-chunk-custom').hidden = $('#raid-chunk').value !== 'other';
  $('#raid-layout-hint').textContent = txt('ui.raid.layout_hint_' + level);
  while (RAID.members.length < raidMin(level)) RAID.members.push(raidBlank());
  if (raidNoneMissing(level)) RAID.members.forEach(m => { m.missing = false; });
  // A volume group or a RAID set can have a whole RAID set as one of its disks.
  if (level !== 'lvm' && raidOwnWord(level)) RAID.members = RAID.members.map(m => (m.set ? raidBlank() : m));
}

function raidPicked(path) {
  const m = RAID.members[RAID.focus];
  if (!m) return;
  m.path = path;
  m.set = null;
  m.missing = false;
  m.length = null;                      // said of the disk it was
  if (!$('#raid-name').value.trim()) {
    $('#raid-name').value = path.replace(/^.*[\\/]/, '').replace(/\.[^.]*$/, '')
      .replace(/[-_ ]*\d+$/, '') || path.replace(/^.*[\\/]/, '');
  }
  const next = RAID.members.findIndex((x, i) => i > RAID.focus && !x.path
                                                 && !x.set && !x.missing);
  if (next >= 0) RAID.focus = next;
  renderRaidMembers();
}

function renderRaidMembers() {
  const level = raidLevel();
  const box = $('#raid-members');
  const n = RAID.members.length;
  box.innerHTML = RAID.members.map((m, i) => `
    <div class="raid-row${i === RAID.focus ? ' is-focus' : ''}" data-i="${i}">
      <span class="raid-slot">${esc(txt('ui.raid.member', { n: i + 1 }))}</span>
      <input type="text" data-k="path" value="${esc(m.set ? txt('ui.raid.member_set', { name: m.set.name,
          members: m.set.members.map(x => (x.set ? x.set.name : x.path || '')
            .replace(/^.*[\\/]/, '')).filter(Boolean).join(', ') }) : m.path)}"
        aria-label="${esc(txt('ui.raid.member_path'))}"
        ${m.missing || m.set ? 'disabled' : ''}>
      <input type="text" data-k="offset" size="9" value="${esc(m.offset)}"
        ${raidJoined(level) ? 'hidden' : ''}
        placeholder="${level === 'zfs' ? esc(txt('ui.raid.offset_found')) : 0}" title="${esc(txt('ui.raid.member_offset_title'))}"
        aria-label="${esc(txt('ui.raid.member_offset'))}">
      ${!raidNoneMissing(level) ? `<label class="check" title="${
        esc(txt('ui.raid.missing_title'))}"><input type="checkbox"
        data-k="missing" ${m.missing ? 'checked' : ''}><span>${
        esc(txt('ui.raid.missing'))}</span></label>` : ''}
      ${level === 1 ? `<label class="check" title="${
        esc(txt('ui.raid.read_from_title'))}"><input type="radio"
        name="raid-primary" data-k="primary" ${i === RAID.primary ? 'checked' : ''}
        ${m.missing ? 'disabled' : ''}><span>${
        esc(txt('ui.raid.read_from'))}</span></label>` : ''}
      <span class="raid-move">
        <button type="button" class="ghost" data-up ${i ? '' : 'disabled'}
          title="${esc(txt('ui.raid.up'))}">↑</button>
        <button type="button" class="ghost" data-down ${i < n - 1 ? '' : 'disabled'}
          title="${esc(txt('ui.raid.down'))}">↓</button>
        <button type="button" class="ghost" data-remove
          ${n > raidMin(level) ? '' : 'disabled'}
          title="${esc(txt('ui.raid.remove'))}">✕</button>
      </span>
    </div>`).join('');
  $$('#raid-members .raid-row').forEach(row => {
    const i = +row.dataset.i;
    const m = RAID.members[i];
    const focus = () => {
      RAID.focus = i;
      $$('#raid-members .raid-row').forEach(r =>
        r.classList.toggle('is-focus', +r.dataset.i === i));
    };
    row.addEventListener('focusin', focus);
    row.addEventListener('click', focus);
    row.querySelector('[data-k="path"]').addEventListener('input', e => {
      m.path = e.target.value;
      m.length = null;
    });
    row.querySelector('[data-k="offset"]').addEventListener('input', e => {
      m.offset = e.target.value;
      m.length = null;
    });
    row.querySelector('[data-k="missing"]')?.addEventListener('change', e => {
      m.missing = e.target.checked;
      if (m.missing && RAID.primary === i) {
        RAID.primary = RAID.members.findIndex(x => !x.missing);
      }
      renderRaidMembers();
    });
    row.querySelector('[data-k="primary"]')?.addEventListener('change', () => {
      RAID.primary = i;
    });
    const move = by => {
      const j = i + by;
      if (j < 0 || j >= RAID.members.length) return;
      [RAID.members[i], RAID.members[j]] = [RAID.members[j], RAID.members[i]];
      if (RAID.primary === i) RAID.primary = j;
      else if (RAID.primary === j) RAID.primary = i;
      RAID.focus = j;
      renderRaidMembers();
    };
    row.querySelector('[data-up]').addEventListener('click', () => move(-1));
    row.querySelector('[data-down]').addEventListener('click', () => move(1));
    row.querySelector('[data-remove]').addEventListener('click', () => {
      RAID.members.splice(i, 1);
      RAID.focus = Math.min(RAID.focus, RAID.members.length - 1);
      RAID.primary = Math.min(RAID.primary, RAID.members.length - 1);
      renderRaidMembers();
    });
  });
}

// The definition as the form has it, or an error naming what is missing; the
// engine checks the rest and answers with a message for anything it refuses.
function raidDefinition() {
  const level = raidLevel();
  const members = [];
  for (const [i, m] of RAID.members.entries()) {
    if (m.set) {
      members.push({ set: m.set, offset: raidJoined(level) || !m.offset.trim()
        ? 0 : tplNumber(m.offset), ...(m.length ? { length: m.length } : {}) });
      continue;
    }
    const path = m.missing ? null : m.path.trim();
    if (raidOwnWord(level) && !path) continue;
    if (!m.missing && !path) {
      return { error: txt('ui.raid.member_no_path', { n: i + 1 }) };
    }
    const off = raidJoined(level) ? 0 : m.offset.trim() ? tplNumber(m.offset)
      : level === 'zfs' ? null : 0;
    members.push({ path: path || null, offset: off,
                   ...(path && m.length ? { length: m.length } : {}) });
  }
  const d = { name: $('#raid-name').value, level, members };
  if ([0, 4, 5, 6, 10].includes(level)) {
    d.chunk = $('#raid-chunk').value === 'other'
      ? tplNumber($('#raid-chunk-custom').value) : +$('#raid-chunk').value;
  }
  if ([5, 6, 10].includes(level)) d.layout = $('#raid-layout').value;
  if (level === 1) d.primary = RAID.primary;
  if (level === 0 && RAID.zones && members.every(m => m.length)) {
    d.zones = RAID.zones;
  }
  // As long as the disks' own records say, unless a member was changed.
  if (RAID.size && members.every(m => m.length || !(m.path || m.set))) {
    d.size = RAID.size;
  }
  return { definition: d };
}

// A Linux RAID set says on each of its disks how it goes together. Whatever
// images have been chosen are asked, in any order, and a set found is put in
// the form for the examiner to check.
async function raidReadSets() {
  const box = $('#raid-check');
  const inside = m => (m.set ? m.set.members.flatMap(inside)
    : [(m.path || '').trim()]);
  const paths = [...new Set(RAID.members.flatMap(inside).filter(Boolean))];
  if (!paths.length) {
    box.innerHTML = `<p class="is-warn">${esc(txt('ui.raid.no_paths'))}</p>`;
    return;
  }
  box.innerHTML = `<p class="hint">${esc(txt('ui.raid.reading_sets'))}</p>`;
  const r = await api.post('raid/sets', { paths }).catch(() => null);
  if (!r || r.error) {
    box.innerHTML = `<p class="is-warn">${esc(r?.error || '')}</p>`;
    return;
  }
  box.innerHTML = r.notes.map(n => `<p class="is-warn">${esc(n)}</p>`).join('')
    + r.sets.map((s, i) => `
      <div class="results-head">${esc(s.title)}</div>
      ${s.notes.map(n => `<p class="hint is-warn">${esc(n)}</p>`).join('')}
      ${s.definition ? `<button type="button" class="ghost" data-set="${i}">${
        esc(txt('ui.raid.use_set'))}</button>` : ''}`).join('');
  $$('#raid-check [data-set]').forEach(b => b.addEventListener('click', () =>
    raidUseSet(r.sets[+b.dataset.set].definition)));
}

function raidUseSet(d) {
  $('#raid-name').value = d.name;
  $('#raid-level').value = String(d.level);
  if (d.chunk) {
    const listed = RAID_CHUNKS.includes(d.chunk);
    $('#raid-chunk').value = listed ? String(d.chunk) : 'other';
    $('#raid-chunk-custom').value = listed ? '' : String(d.chunk);
  }
  RAID.members = d.members.map(m => ({
    path: m.path || '', offset: m.path || m.set ? String(m.offset || 0) : '',
    missing: !m.path && !m.set, length: m.length || null, set: m.set || null }));
  RAID.zones = d.zones || null;
  RAID.size = d.size || null;
  RAID.focus = 0;
  RAID.primary = Math.max(0, d.members.findIndex(m => m.path || m.set));
  raidSync();
  if (d.layout) $('#raid-layout').value = d.layout;
  renderRaidMembers();
  $('#raid-check').innerHTML =
    `<p class="hint">${esc(txt('ui.raid.set_filled'))}</p>`;
}

async function raidCheck() {
  const box = $('#raid-check');
  const got = raidDefinition();
  if (got.error) { box.innerHTML = `<p class="is-warn">${esc(got.error)}</p>`; return null; }
  box.innerHTML = `<p class="hint">${esc(txt('ui.raid.checking'))}</p>`;
  const r = await api.post('raid/check', { definition: got.definition })
    .catch(() => null);
  if (!r || r.error) {
    box.innerHTML = `<p class="is-warn">${esc(r?.error || '')}${
      r?.advice ? ' ' + esc(r.advice) : ''}</p>`;
    return null;
  }
  const scheme = ['MBR', 'GPT'].includes(r.scheme) ? r.scheme : null;
  const found = r.recognised || !!scheme;
  const what = [scheme, ...r.volumes.filter(v => v.fs).map(v =>
    `${v.fs} at 0x${fmt.hex(v.offset, 8)}`)].filter(Boolean).join(', ');
  box.innerHTML = `
    <div class="results-head">${esc(txt('ui.raid.result_heading', {
      format: r.info.format, size: fmt.bytes(r.info.size) }))}</div>
    ${(r.info.findings || []).map(f => `<p class="hint is-warn">${esc(f)}</p>`).join('')}
    <p class="hint${found ? '' : ' is-warn'}">${esc(
      found ? txt('ui.raid.recognised', { what })
            : txt('ui.raid.not_recognised'))}</p>`;
  return got.definition;
}

// The first image of a set, inside the sets it is made of too.
const raidFirst = def => def.members.map(m => (m.set ? raidFirst(m.set) : m))
  .find(m => m && m.path);

async function raidAssemble() {
  const def = await raidCheck();
  if (!def) return;
  let casePath = null;
  if (!RAID.add) {
    casePath = $('#raid-case').value.trim();
    if (!casePath) {
      const first = raidFirst(def);
      casePath = first.path.replace(/[\\/][^\\/]*$/, '') + '/'
        + (def.name.replace(/[^\w.-]+/g, '_') || 'raid') + '.strata';
      $('#raid-case').value = casePath;
    }
  }
  const examiner = $('#raid-examiner').value.trim() || examinerName();
  $('#dlg-raid').close();
  await openDefinition(def, { examiner, casePath, add: RAID.add,
                              detail: txt('ui.raid.assembling_detail') });
}

async function openDefinition(def, { examiner, casePath = null, add, detail }) {
  busy.open(txt(detail ? 'ui.raid.assembling' : 'ui.adding_evidence'), def.name);
  busy.waiting(detail || txt('ui.reading_container'));
  let r;
  try {
    r = await api.post('raid/open', { definition: def, examiner,
                                      case: casePath, add });
    if (r.error) return toast(r.error);
    adoptOpened(r);
    for (const [label, fn] of OPEN_STAGES) {
      busy.waiting(label);
      await fn();
    }
  } finally {
    busy.close();
  }
  pollTasks();
  loadSavedArtefacts();
  loadTimezone(true);
}

$('#open-raid')?.addEventListener('click', () => {
  $('#dlg-open').close();
  raidDialog();
});
$('#raid-level')?.addEventListener('change', () => { raidSync(); renderRaidMembers(); });
$('#raid-chunk')?.addEventListener('change', raidSync);
$('#raid-add-member')?.addEventListener('click', () => {
  RAID.members.push(raidBlank());
  RAID.focus = RAID.members.length - 1;
  renderRaidMembers();
});
$('#raid-cancel')?.addEventListener('click', () => $('#dlg-raid').close());
$('#raid-test')?.addEventListener('click', raidCheck);
$('#raid-read-sets')?.addEventListener('click', raidReadSets);
$('#raid-open')?.addEventListener('click', raidAssemble);

function openDialog({ add = false, kind = 'image' } = {}) {
  const dlg = $('#dlg-open');
  dlg.dataset.add = add ? '1' : '';
  const known = examinerName();
  $('#open-examiner').value = known || '';
  $('#open-examiner-field').hidden = add && !!known;
  $('#open-title').textContent = add ? 'Add evidence' : txt('ui.app.open');
  $('#open-confirm').textContent = add ? 'Add' : 'Open';
  $('#open-case-field').hidden = add;
  $('#open-add-note').hidden = !add;
  if (add && S.casePath) {
    $('#open-add-note').textContent =
      txt('messages.added_alongside_exhibits_already_open_casepath', { exhibits: S.exhibits.length, casePath: S.casePath.replace(/^.*[\\/]/, '') })
      + (known ? txt('messages.recorded_known', { known: known })
               : txt('help.nobody_recorded_examining_case_yet'));
  }
  setOpenKind(kind);
  dlg.showModal();
}

const OPEN_KINDS = ['image', 'file', 'folder'];
const openKind = () => $('#dlg-open')?.dataset.kind || 'image';

function setOpenKind(kind) {
  const k = OPEN_KINDS.includes(kind) ? kind : 'image';
  $('#dlg-open').dataset.kind = k;
  $$('#open-kinds .open-kind').forEach(b => {
    const on = b.dataset.kind === k;
    b.classList.toggle('is-on', on);
    b.setAttribute('aria-checked', String(on));
  });
  openKindChanged();
}

function openKindChanged() {
  const kind = openKind();
  const hints = { image: txt('help.open.point_strata_at_e01_ex01_raw'),
                  file: txt('help.open.kind_file'),
                  folder: txt('help.open.kind_folder') };
  const places = { image: txt('tooltips.tag.path_image_e01'),
                   file: txt('tooltips.open.path_file'),
                   folder: txt('tooltips.open.path_folder') };
  $('#open-hint').textContent = hints[kind];
  $('#open-path').placeholder = places[kind];
  $('#open-usedir').hidden = kind !== 'folder';
  browse($('#open-path').value || '/',
         { kind: kind === 'image' ? 'image' : 'any' });
}

$$('#open-kinds .open-kind').forEach(b =>
  b.addEventListener('click', () => setOpenKind(b.dataset.kind)));

$('#open-usedir')?.addEventListener('click', () => {
  const at = $('#browser')?.dataset.at;
  if (at) $('#open-path').value = at;
});

(async () => {
  const btn = $('#open-browse');
  if (!btn) return;
  const r = await api.post('pick', { mode: 'probe' }).catch(() => ({ ok: false }));
  btn.hidden = !r.ok;
  if (!r.ok && r.unavailable) btn.title = r.unavailable;
})();

$('#open-browse')?.addEventListener('click', async () => {
  const kind = openKind();
  const chosen = await pickPath({ title: txt('ui.app.open'),
                                  mode: kind === 'folder' ? 'dir' : 'open',
                                  kind: kind === 'image' ? 'image' : 'any',
                                  dir: $('#open-path').value || '' });
  if (!chosen) return;
  $('#open-path').value = chosen;
  browse(chosen, { kind: kind === 'image' ? 'image' : 'any' });
});

async function peekCase(path) {
  const box = $('#case-peek');
  if (!path) { box.innerHTML = ''; return; }
  const r = await api.get('case/peek', { path });
  if (r.error) { box.innerHTML = `<p class="empty">${esc(r.error)}</p>`; return; }
  const ev = r.evidence?.[0];
  box.innerHTML = `
    ${kv([
      [txt('ui.kv.case'), r.name],
      [txt('ui.kv.created'), fmt.time(r.created_at)],
      [txt('ui.kv.by'), r.created_by],
      [txt('ui.kv.evidence'), ev ? ev.label || ev.path : '—'],
      [txt('ui.kv.bookmarks'), r.bookmark_count],
      [txt('ui.kv.audit_entries'), r.audit_entries],
    ])}
    <div class="notice ${r.audit_integrity?.intact ? '' : 'bad'}">
      ${r.audit_integrity?.intact
        ? 'Audit chain intact.'
        : `Audit chain broken at entry ${r.audit_integrity?.broken_at}.${
            r.audit_integrity?.detail ? ' ' + esc(r.audit_integrity.detail) : ''}`}
    </div>`;
}

function caseDialog() {
  $('#case-peek').innerHTML = '';
  $('#dlg-case').showModal();
  browse($('#case-path').value || '/', {
    into: '#case-browser', target: '#case-path', kind: 'case',
    onPick: peekCase,
  });
}

async function openCase(path, examiner) {
  busy.open(txt('ui.opening_case'), path);
  busy.waiting(txt('ui.reading_case'));
  let r;
  try {
    r = await api.post('case/open', { path, examiner });
    if (r.error) return toast(r.error);
    dirCache.clear();
    walkCache.clear();
    artCache.clear();
    profileCache.clear(); profiling.clear();
    volmapCache.clear();
    busy.waiting(txt('ui.reading_volume_layout'));
    applyOpened(r);
    for (const [label, fn] of OPEN_STAGES) {
      busy.waiting(label);
      await fn();
    }
  } finally {
    busy.close();
  }
  pollTasks();
  if (r.index_reset) {
    toast(txt('messages.toast.content_index_reset_schema_update_needs_rebuilding'));
  }
  loadTimezone(true);
  for (const f of r.unreadable_evidence || []) {
    if (!f.needs_password) {
      toast(txt('messages.case_exhibit_unread', { path: f.path, why: f.error }));
      continue;
    }
    const got = await postOpen({ path: f.path, add: true, case: S.casePath,
                                 examiner: examinerName() || undefined });
    if (got?.error) toast(got.error);
    else if (got) {
      applyOpened(got);
      renderCases();
    }
  }
}

let recentCases = [];

async function loadRecents() {
  const r = await api.get('case/recent').catch(() => null);
  recentCases = r?.cases || [];
  return recentCases;
}

function recentFlag(c) {
  if (c.exists === false) return `<span class="flag warn">${txt('ui.cases.missing')}</span>`;
  if (c.exists === null || c.exists === undefined) {
    return `<span class="flag warn">${txt('ui.cases.unreachable')}</span>`;
  }
  return '';
}

// A RAID set has no file of its own: the case row shows the files it is made
// of, in the order they are in the set.
function raidMembersLine(e) {
  let list = [];
  try { list = JSON.parse(e.parents || '[]'); } catch { /* shown as none */ }
  return txt('ui.raid.made_of', { members: list.join(' · ') || '—' });
}

function evidenceRow(e, openIds) {
  const isActive = e.id === S.activeId;
  const isOpen = openIds.has(e.id);
  const verified = {
    verified: `<span class="flag">${txt('ui.cases.verified')}</span>`,
    verified_with_findings:
      `<span class="flag warn">${txt('ui.hashes_verified_findings')}</span>`,
    mismatch: `<span class="flag warn">${txt('ui.hash_mismatch')}</span>`,
    no_stored_hash: `<span class="flag">${txt('ui.stored_hash')}</span>`,
  }[verdictOf(e)] || '';
  const state = isActive
    ? `<span class="flag">${txt('ui.cases.active')}</span>`
    : (isOpen ? '' : `<span class="flag warn">${txt('ui.cases.not_open')}</span>`);
  return `
    <div class="result ${isActive ? 'is-on' : ''}" data-ev="${e.id}"
         data-open="${isOpen ? 1 : 0}" data-path="${esc(e.path)}">
      <div class="top">
        <span class="kind">${esc(e.format || '—')}</span>
        <span>${esc(e.label || e.path)}</span>
        ${state}${verified}
        <span class="off">${fmt.bytes(e.size)}</span>
      </div>
      <div class="sub">${esc(e.kind === 'raid' ? raidMembersLine(e) : e.path)}</div>
      <button class="linkish" data-remove="${e.id}">${txt('ui.cases.remove')}</button>
    </div>`;
}

function caseCard(c) {
  return `
    <div class="case-card">
      <div class="top">
        <span class="case-name">${esc(c.name || '—')}</span>
        <span class="off">${txt('ui.cases.open_now')}</span>
      </div>
      <code class="dim">${esc(c.path || '')}</code>
      ${kv([
        [txt('ui.cases.examiner'), c.examiner || txt('ui.unattributed')],
        [txt('ui.cases.created'), fmt.time(c.created_at)],
        [txt('ui.cases.created_by'), c.created_by || txt('ui.unattributed')],
        [txt('ui.cases.bookmarks'), (c.bookmark_count || 0).toLocaleString(), true],
        [txt('ui.cases.tagged'), (c.tagged_count || 0).toLocaleString(), true],
        [txt('ui.cases.audit'), (c.audit_entries || 0).toLocaleString(), true],
      ])}
    </div>`;
}

async function renderCases() {
  const box = $('#cases-results');
  if (!box) return;
  const c = S.caseInfo;
  const openIds = new Set((S.exhibits || []).map(e => e.evidence_id));
  const ev = c?.evidence || [];

  box.innerHTML = `
    ${c ? caseCard(c) : `<p class="empty">${txt('help.cases.none_open')}</p>`}
    ${c ? `<h3 class="case-sec">${txt('ui.cases.evidence')}</h3>
      ${ev.length ? ev.map(e => evidenceRow(e, openIds)).join('')
                  : `<p class="empty">${txt('help.cases.no_evidence')}</p>`}` : ''}
    <h3 class="case-sec">${txt('ui.cases.recent')}</h3>
    <div id="cases-recent"><p class="empty">${txt('ui.cases.reading')}</p></div>`;

  $$('#cases-results [data-remove]').forEach(el =>
    el.addEventListener('click', bit => {
      bit.stopPropagation();
      removeExhibit({ evidence_id: +el.dataset.remove });
    }));
  $$('#cases-results .result[data-ev]').forEach(el =>
    el.addEventListener('click', () => pickExhibit(el)));

  await loadRecents();
  const list = $('#cases-recent');
  if (!list) return;
  const here = S.casePath ? S.casePath.toLowerCase() : null;
  const rows = recentCases.filter(x => (x.path || '').toLowerCase() !== here);
  list.innerHTML = rows.length ? rows.map(x => `
    <div class="result" data-case="${esc(x.path)}"
         data-there="${x.exists === true ? 1 : 0}">
      <div class="top">
        <span>${esc(x.name || '—')}</span>
        ${recentFlag(x)}
        <span class="off">${fmt.time(x.opened_at)}</span>
      </div>
      <div class="sub">${esc(x.path)}</div>
      <button class="linkish" data-forget="${esc(x.path)}">${
        txt('ui.cases.forget')}</button>
    </div>`).join('')
    : `<p class="empty">${recentCases.length ? txt('help.cases.only_this')
                                             : txt('help.cases.no_recent')}</p>`;

  $$('#cases-recent [data-forget]').forEach(el =>
    el.addEventListener('click', async bit => {
      bit.stopPropagation();
      const r = await api.post('case/forget', { path: el.dataset.forget });
      if (r.error) return toast(r.error);
      toast(txt('messages.cases.forgotten'));
      renderCases();
    }));
  $$('#cases-recent .result[data-case]').forEach(el =>
    el.addEventListener('click', () => {
      if (el.dataset.there !== '1') {
        return toast(txt('messages.cases.gone', { path: el.dataset.case }));
      }
      openCase(el.dataset.case, examinerName() || undefined);
    }));
}

async function pickExhibit(el) {
  const id = +el.dataset.ev;
  if (el.dataset.open === '1') {
    const turn = ++choosing.turn;
    await choosing.line;
    if (turn !== choosing.turn) return;
    const r = await api.post('evidence/select', { evidence_id: id });
    if (r.error) return toast(r.error);
    if (turn !== choosing.turn) return;
    choosing.engine = id;
    switchTo(r);
    setModule('sources');
    return;
  }
  const r = await postOpen({ path: el.dataset.path, add: true,
                             case: S.casePath,
                             examiner: examinerName() || undefined });
  if (!r) return;
  if (r.error) return toast(r.error);
  applyOpened(r);
  renderCases();
}

function newCaseDialog() {
  const dlg = $('#dlg-new-case');
  if (!dlg) return;
  $('#newcase-name').value = '';
  $('#newcase-examiner').value = examinerName() || '';
  $('#newcase-path').value = '';
  $('#newcase-where').textContent = txt('help.newcase.pick_folder');
  dlg.returnValue = '';
  dlg.showModal();
  browse($('#newcase-path').value || '/', {
    into: '#newcase-browser', target: '#newcase-path', kind: 'case',
    onPick: pathHint,
    onDir: where => { $('#newcase-path').value = where; pathHint(); },
  });
  $('#newcase-name').focus();
}

function pathHint() {
  const where = $('#newcase-path').value.trim();
  const name = $('#newcase-name').value.trim();
  const el = $('#newcase-where');
  if (!el) return;
  if (!where) { el.textContent = txt('help.newcase.pick_folder'); return; }
  el.textContent = txt('messages.newcase.will_write', { path: caseFilePath() });
}

function caseFilePath() {
  let where = $('#newcase-path').value.trim();
  const name = $('#newcase-name').value.trim();
  if (!where) return '';
  if (/\.strata$/i.test(where)) return where;
  const sep = where.includes('\\') ? '\\' : '/';
  const leaf = (name || 'case').replace(/[\\/:*?"<>|]+/g, '-').trim() || 'case';
  return where.replace(/[\\/]+$/, '') + sep + leaf + '.strata';
}

async function createCase() {
  const path = caseFilePath();
  if (!path) return toast(txt('messages.newcase.need_folder'));
  const r = await api.post('case/new', {
    path,
    name: $('#newcase-name').value.trim() || undefined,
    examiner: $('#newcase-examiner').value.trim() || undefined,
  });
  if (r.error) return toast(r.error);
  dirCache.clear();
  walkCache.clear();
  artCache.clear();
  profileCache.clear(); profiling.clear();
  volmapCache.clear();
  applyOpened(r);
  renderCases();
  toast(txt('messages.newcase.made', { path }));
}

function closeCaseDialog() {
  if (!S.casePath) return toast(txt('messages.cases.none_open'));
  const dlg = $('#dlg-close-case');
  if (!dlg) return;
  $('#closecase-what').textContent = S.caseInfo?.name || '';
  $('#closecase-path').textContent = S.casePath;
  const n = (S.exhibits || []).length;
  $('#closecase-holds').textContent = n
    ? txt('messages.closecase.holds', { count: n, n: n.toLocaleString() })
    : txt('messages.closecase.holds_none');
  dlg.returnValue = '';
  dlg.showModal();
}

async function closeCase() {
  const r = await api.post('case/close', {});
  if (r.error) {
    return toast(r.tasks?.length ? `${r.error} ${r.advice}` : r.error);
  }
  dirCache.clear();
  walkCache.clear();
  artCache.clear();
  profileCache.clear(); profiling.clear();
  volmapCache.clear();
  applyNoCase();
  setModule('cases');
  renderCases();
  toast(txt('messages.cases.closed', { name: r.closed_case || '' }));
}

function applyNoCase() {
  enterCase(null);
  stopPulse();
  S.open = false;
  S.image = null;
  S.volumes = null;
  S.caseInfo = null;
  S.casePath = null;
  S.folderColumns = null;
  S.folderColumnsDefault = null;
  S.exhibits = [];
  S.activeId = null;
  S.evidenceId = null;
  S.scope = null;
  S.marks = [];
  S.tags = [];
  S.notes = [];
  loadNotes();
  loadTemplates();
  $('#evidence-bar').innerHTML = `
    <button class="ghost" id="btn-open">${txt('ui.app.open')}</button>
    <button class="ghost" id="btn-case">${txt('ui.app.case')}</button>`;
  $('#btn-open').addEventListener('click', () => openDialog());
  $('#btn-case').addEventListener('click', () => caseDialog());
  $('#btn-audit').hidden = true;
  $('#btn-report').hidden = true;
  $('#integrity').hidden = true;
  $('#tree').innerHTML = `<p class="empty">${txt('help.cases.none_open')}</p>`;
  $('#inspect').innerHTML = '';
  previewNone(txt('help.cases.none_open'));
  setEmptyScope(txt('ui.cases.no_case'), null);
}

$('#btn-new-case')?.addEventListener('click', newCaseDialog);
$('#btn-open-case')?.addEventListener('click', () => caseDialog());
$('#btn-case-add')?.addEventListener('click', () => openDialog({ add: !!S.casePath }));
$('#btn-close-case')?.addEventListener('click', closeCaseDialog);
$('#btn-compact-case')?.addEventListener('click', compactCase);
$('#newcase-name')?.addEventListener('input', pathHint);
$('#newcase-path')?.addEventListener('input', pathHint);
$('#dlg-new-case')?.addEventListener('close', () => {
  if ($('#dlg-new-case').returnValue === 'ok') createCase();
});
$('#dlg-close-case')?.addEventListener('close', () => {
  if ($('#dlg-close-case').returnValue === 'ok') closeCase();
});

let prefTimer = null;
const prefQueue = {};

function savePref(key, value) {
  prefQueue[key] = value;
  S.prefs[key] = value;
  clearTimeout(prefTimer);
  prefTimer = setTimeout(() => {
    const send = { ...prefQueue };
    for (const k of Object.keys(prefQueue)) delete prefQueue[k];
    api.post('prefs', send).catch(() => {});
  }, 400);
}

const THEMES = ['dark', 'light', 'midnight', 'sepia', 'contrast', 'paper'];

function toggleTheme() {
  applyTheme(['light', 'paper'].includes(document.documentElement.dataset.theme)
    ? 'dark' : 'light');
}

function applyTheme(name, { save = true } = {}) {
  const theme = THEMES.includes(name) ? name : 'dark';
  document.documentElement.dataset.theme = theme;
  const btn = $('#btn-theme');
  if (btn) btn.textContent = txt('ui.settings.theme_' + theme);
  if ($('#dlg-theme')?.open) renderThemeList();
  hex.draw();
  core.draw();
  timelineGraph?.draw();
  if (save) savePref('theme', theme);
}

function renderThemeList() {
  const box = $('#theme-list');
  const current = document.documentElement.dataset.theme;
  box.innerHTML = THEMES.map(id => `
    <div class="theme-item${id === current ? ' is-on' : ''}" data-theme-id="${id}"
         role="option" aria-selected="${id === current}" tabindex="0">
      <span class="theme-swatch" data-swatch="${id}" aria-hidden="true"></span>
      <span class="theme-name">${esc(txt('ui.settings.theme_' + id))}</span>
      <span class="theme-check" aria-hidden="true">${id === current ? '✓' : ''}</span>
    </div>`).join('');
  $$('.theme-item', box).forEach(el => {
    el.addEventListener('click', () => {
      applyTheme(el.dataset.themeId);
      $('#dlg-theme').close();
    });
    el.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        applyTheme(el.dataset.themeId);
        $('#dlg-theme').close();
      }
    });
  });
}

function openThemeDialog() {
  const dlg = $('#dlg-theme');
  renderThemeList();
  dlg.showModal();
  $(`.theme-item.is-on`, dlg)?.focus();
}

function settingsDialog() {
  const dlg = $('#dlg-settings');
  const notify = (S.prefs && S.prefs.notify) || {};
  for (const ch of ['action', 'task', 'colleague']) {
    const box = $('#set-notify-' + ch);
    if (box) box.checked = notify[ch] !== false;
  }
  const theme = $('#set-theme');
  if (theme) theme.value = document.documentElement.dataset.theme || 'dark';
  const off = $('#set-offsets');
  if (off) off.value = offsetMode;
  const when = $('#set-time');
  if (when) when.value = timeDisplay;

  if (!dlg.dataset.wired) {
    dlg.dataset.wired = '1';
    for (const ch of ['action', 'task', 'colleague']) {
      $('#set-notify-' + ch)?.addEventListener('change', ev => {
        const now = { ...((S.prefs && S.prefs.notify) || {}),
                      [ch]: ev.target.checked };
        savePref('notify', now);
      });
    }
    $('#set-theme')?.addEventListener('change', ev =>
      applyTheme(ev.target.value));
    $('#set-offsets')?.addEventListener('change', ev =>
      setOffsetMode(ev.target.value));
    $('#set-time')?.addEventListener('change', ev =>
      setTimeDisplay(ev.target.value));
  }
  dlg.showModal();
}

function applyLayout(p) {
  const ws = $('#workspace');
  if (p.tree_width) ws.style.setProperty('--tree-w', p.tree_width + 'px');
  if (p.inspect_width) ws.style.setProperty('--inspect-w', p.inspect_width + 'px');
  if (p.preview_split) {
    $('.panel-hex').style.setProperty('--list-h', p.preview_split + 'px');
  }
  hex.resize();
  core.draw();
}

function initWorkspaceResize() {
  const ws = $('#workspace');
  [['tree', '--tree-w', 'tree_width', 1],
   ['inspect', '--inspect-w', 'inspect_width', -1]].forEach(
    ([which, varName, prefKey, sign]) => {
      const grip = document.createElement('div');
      grip.className = txt('ui.col_grip_col_grip', { which: which });
      grip.setAttribute('role', 'separator');
      grip.setAttribute('aria-orientation', 'vertical');
      grip.tabIndex = 0;
      grip.title = txt('ui.drag_resize_arrow_keys_also_work');
      $(`.panel-${which}`).appendChild(grip);

      const setW = px => {
        const clamped = Math.max(160, Math.min(720, Math.round(px)));
        ws.style.setProperty(varName, clamped + 'px');
        hex.resize();
        core.draw();
        savePref(prefKey, clamped);
      };
      let on = false;
      grip.addEventListener('mousedown', e => {
        on = true; grip.classList.add('is-dragging'); e.preventDefault();
      });
      window.addEventListener('mousemove', e => {
        if (!on) return;
        const box = ws.getBoundingClientRect();
        setW(sign > 0 ? e.clientX - box.left : box.right - e.clientX);
      });
      window.addEventListener('mouseup', () => {
        on = false; grip.classList.remove('is-dragging');
      });
      grip.addEventListener('keydown', e => {
        const d = { ArrowLeft: -20, ArrowRight: 20 }[e.key];
        if (!d) return;
        e.preventDefault();
        const cur = parseInt(
          getComputedStyle(ws).getPropertyValue(varName), 10) || 300;
        setW(cur + d * sign);
      });
    });
}

const PULSE_MS = 15000;
let pulseTimer = null;
let lastPulse = null;

function markPulse(p) {
  if (p) lastPulse = { bookmarks: p.bookmarks, tags: p.tags, notes: p.notes,
                       notes_rev: p.notes_rev, audit: p.audit };
}

async function pulse() {
  if (!S.casePath) return;
  const p = await api.get('case/pulse').catch(() => null);
  if (!p || !p.open) return;
  const changed = !lastPulse
    || p.bookmarks !== lastPulse.bookmarks
    || p.tags !== lastPulse.tags
    || p.notes_rev !== lastPulse.notes_rev
    || p.audit !== lastPulse.audit;
  if (!changed) return;

  const first = lastPulse === null;
  const added = first ? 0
    : (p.bookmarks - lastPulse.bookmarks) + (p.tags - lastPulse.tags)
      + (p.notes - lastPulse.notes);
  const notesChanged = !first && p.notes_rev !== lastPulse.notes_rev;
  markPulse(p);
  if (first) return;

  await loadTags();
  await loadMarks();
  if (notesChanged) await loadNotes();

  const mine = (examinerName() || '').toLowerCase();
  const who = (p.latest || '').trim();
  if (!who || who.toLowerCase() === mine) return;
  if (added > 0) {
    toast(txt('messages.colleague_added', { who, count: added }), 'colleague');
  }
}

function startPulse() {
  clearInterval(pulseTimer);
  lastPulse = null;
  pulse();
  pulseTimer = setInterval(pulse, PULSE_MS);
}

function stopPulse() {
  clearInterval(pulseTimer);
  pulseTimer = null;
  lastPulse = null;
}

async function relocateIndex(pending) {
  if (!pending) return;
  const t = await api.post('index/relocate', {}).catch(() => null);
  if (!t || t.error || t.nothing_to_do) return;
  const r = await awaitTask(t, txt('ui.index.moving'), { anyExhibit: true });
  if (r && r.moved && r.converted) {
    toast(txt('messages.index_converted', {
      before: fmt.bytes(r.before), after: fmt.bytes(r.after) }), 'task');
  } else if (r && r.moved) {
    toast(txt('messages.index_moved', { count: r.moved }), 'task');
  } else if (r && r.deferred) {
    toast(txt('messages.index_move_deferred', {
      need: fmt.bytes(r.need), free: fmt.bytes(r.free) }));
  } else if (r && r.error) {
    toast(txt('messages.index_move_failed', { error: r.error }));
  }
}

async function compactCase() {
  if (!S.casePath) return toast(txt('messages.cases.none_open'));
  const t = await api.post('case/compact', {}).catch(() => null);
  if (!t) return;
  if (t.error) return toast(t.tasks?.length ? `${t.error} ${t.advice}` : t.error);
  const r = await awaitTask(t, txt('ui.cases.compacting'), { anyExhibit: true });
  if (!r) return;
  if (!r.compacted) return toast(r.error || txt('messages.cases.compact_failed'));
  toast(txt('messages.cases.compacted', {
    before: fmt.bytes(r.before), after: fmt.bytes(r.after) }), 'task');
}

async function loadVersion() {
  const el = $('#app-version');
  if (!el) return;
  const r = await api.get('version').catch(() => null);
  if (!r || !r.version) return;
  el.textContent = r.version;
  el.title = txt('tooltips.app.version', { label: r.label });
  el.classList.toggle('stale', !!r.stale);
  if (r.stale) {
    el.textContent = txt('ui.version.stale', { version: r.version });
    el.title = txt('tooltips.app.version_stale');
    toast(txt('messages.version.stale'));
  }
}

async function loadPrefs() {
  let p = {};
  try {
    const r = await api.get('prefs');
    p = r.prefs || {};
  } catch {                                                         }
  S.prefs = p;
  offsetMode = p.offset_mode === 'logical' ? 'logical' : 'physical';
  timeDisplay = ['utc', 'local'].includes(p.time_display)
    ? p.time_display : 'both';
  const wants = p.theme
    || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  applyTheme(wants, { save: false });
  applyLayout(p);
  return p;
}

function commands() {
  const out = [];
  const tabName = t => t.textContent.trim().replace(/\s+\d+$/, '');
  const digits = $$('.modules .tab').filter(t => t.dataset.view !== 'cases');
  $$('.tab').forEach((t, i) => out.push({
    title: `Go to ${tabName(t)}`,
    hint: t.dataset.view === 'cases' ? 'Alt+0'
      : (digits.indexOf(t) >= 0 && digits.indexOf(t) < 9
          ? `Alt+${digits.indexOf(t) + 1}` : ''),
    keys: txt('ui.tab_view_panel_view', { view: t.dataset.view }),
    run: () => t.click(),
  }));

  out.push({
    title: `Switch to the ${
      ['light', 'paper'].includes(document.documentElement.dataset.theme)
        ? 'dark' : 'light'
    } theme`,
    keys: txt('messages.theme_dark_light_colour_color_appearance_contrast'),
    run: toggleTheme,
  });

  const has = sel => { const el = $(sel); return el && !el.hidden && !el.disabled; };
  const click = (sel, title, keys, hint) => {
    if (has(sel)) out.push({ title, keys, hint, run: () => $(sel).click() });
  };

  click('#btn-open', txt('ui.app.open'), txt('ui.open_image_e01_evidence'));
  click('#btn-add', txt('ui.add_another_exhibit_case'),
        txt('ui.add_evidence_exhibit_second_image_alongside'));
  click('#btn-case', txt('ui.open_saved_case'), txt('ui.case_open_load'));
  if (twoOffsetReadings()) {
    out.push({
      title: effectiveMode() === 'physical'
        ? (S.scope.file ? txt('ui.show_offsets_start_file')
                        : txt('ui.show_offsets_start_volume'))
        : txt('ui.show_offsets_start_image'),
      keys: txt('messages.offset_physical_logical_absolute_relative_volume_partition'),
      run: () => setOffsetMode(effectiveMode() === 'physical' ? 'logical' : 'physical'),
    });
  }
  click('#btn-report', txt('ui.write_examination_report'), txt('ui.report_write_export_html'));
  click('#btn-audit', txt('ui.show_audit_log'), txt('ui.audit_log_chain_integrity'));
  click('#btn-triage', txt('ui.refresh_triage_findings'), txt('ui.triage_findings_refresh'));
  click('#btn-filetypes', txt('ui.verify_file_types'), txt('messages.file_type_verify_mismatch_extension_signature'));
  click('#btn-registry', txt('ui.read_well_known_registry_keys'),
        txt('messages.registry_hive_usb_network_autorun_account_software'));
  click('#btn-index', txt('ui.build_content_index'), txt('ui.index_search_fts_content_build'));
  click('#btn-hash', txt('ui.hash_files'), txt('ui.hash_md5_sha1_sha256'));
  click('#stat-tz', txt('ui.timezone_time_display'), txt('ui.timezone_tz_utc_local_offset'));

  if (S.open) {
    out.push({
      title: 'Go to offset…',
      hint: 'Ctrl+G',
      keys: txt('ui.offset_goto_jump_address_seek_hex'),
      run: () => { $('#goto').focus(); $('#goto').select(); },
    });
    out.push({
      title: txt('ui.copy_current_offset'),
      keys: txt('ui.copy_offset_clipboard_address'),
      run: async () => {
        const v = '0x' + fmt.hex(S.cursor, 10);
        try {
          await navigator.clipboard.writeText(v);
          toast(txt('messages.toast.copied_v', { value: v }));
        } catch { toast(txt('messages.toast.current_offset_v', { offset: v })); }
      },
    });
    out.push({
      title: txt('ui.compare_second_offset_split_hex_view'),
      keys: txt('messages.split_compare_two_panes_side_side_diff'),
      run: () => toggleSplit(),
    });
  }

  out.push({
    title: txt('ui.show_keyboard_shortcuts'),
    hint: '?',
    keys: txt('ui.help_keyboard_shortcuts_keys_bindings'),
    run: () => $('#dlg-keys').showModal(),
  });
  out.push({
    title: txt('ui.reset_saved_layout_preferences'),
    keys: txt('ui.reset_preferences_layout_default_theme_width'),
    run: async () => {
      await api.post('prefs/reset', {});
      S.prefs = {};
      $('#workspace').style.removeProperty('--tree-w');
      $('#workspace').style.removeProperty('--inspect-w');
      applyTheme(matchMedia('(prefers-color-scheme: light)').matches
                 ? 'light' : 'dark', { save: false });
      toast(txt('messages.toast.layout_preferences_reset'));
    },
  });
  return out;
}

function substringScore(hay, q, base) {
  const at = hay.indexOf(q);
  if (at < 0) return 0;
  const wordStart = at === 0 || hay[at - 1] === ' ';
  return base + (wordStart ? 2000 : 0) + (at === 0 ? 500 : 0) - hay.length;
}

function paletteScore(cmd, q) {
  if (!q) return 1;
  const title = cmd.title.toLowerCase();
  const hay = title + ' ' + (cmd.keys || '').toLowerCase();

  const words = q.split(/\s+/).filter(Boolean);
  if (words.length > 1) {
    let total = 0;
    for (const w of words) {
      const s = substringScore(title, w, 20000)
             || substringScore(hay, w, 8000);
      if (!s) return 0;
      total += s;
    }
    return total;
  }

  const direct = substringScore(title, q, 200000)
              || substringScore(hay, q, 100000);
  if (direct) return direct;

  let i = 0, score = 0, prev = -1;
  for (const ch of q) {
    const at = hay.indexOf(ch, i);
    if (at < 0) return 0;
    if (at === 0 || hay[at - 1] === ' ') score += 6;
    else if (at === prev + 1) score += 3;
    else score += 1;
    prev = at;
    i = at + 1;
  }
  return score * 200 - hay.length;
}

let palItems = [], palAt = 0;

function palRender(q) {
  const box = $('#palette-list');
  palItems = commands()
    .map(c => ({ c, s: paletteScore(c, q.toLowerCase().trim()) }))
    .filter(x => x.s > 0)
    .sort((a, b) => b.s - a.s)
    .slice(0, 40)
    .map(x => x.c);
  palAt = 0;
  if (!palItems.length) {
    box.innerHTML = `<div class="pal-empty">${txt('ui.nothing_matches')}</div>`;
    return;
  }
  box.innerHTML = palItems.map((c, i) => `
    <div class="pal-item${i === 0 ? ' is-on' : ''}" data-i="${i}">
      <span class="pal-title">${esc(c.title)}</span>
      ${c.hint ? `<span class="pal-hint">${esc(c.hint)}</span>` : ''}
    </div>`).join('');
  $$('.pal-item', box).forEach(el => {
    el.addEventListener('mouseenter', () => palMove(+el.dataset.i, true));
    el.addEventListener('click', () => palRun());
  });
}

function palMove(to, absolute = false) {
  if (!palItems.length) return;
  palAt = absolute ? to
    : (palAt + to + palItems.length) % palItems.length;
  $$('.pal-item').forEach((el, i) => el.classList.toggle('is-on', i === palAt));
  $$('.pal-item')[palAt]?.scrollIntoView({ block: 'nearest' });
}

function palRun() {
  const cmd = palItems[palAt];
  if (!cmd) return;
  closePalette();
  setTimeout(() => cmd.run(), 0);
}

function openPalette() {
  const dlg = $('#dlg-palette');
  if (dlg.open) return;
  $('#palette-q').value = '';
  palRender('');
  dlg.showModal();
  $('#palette-q').focus();
}

function closePalette() {
  const dlg = $('#dlg-palette');
  if (dlg.open) dlg.close();
}

function initPalette() {
  $('#palette-q').addEventListener('input', e => palRender(e.target.value));
  $('#palette-q').addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); palMove(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); palMove(-1); }
    else if (e.key === 'Enter') { e.preventDefault(); palRun(); }
  });
}

function typing() {
  const el = document.activeElement;
  if (!el) return false;
  return el.matches('input, textarea, select, [contenteditable="true"]');
}

function initKeys() {
  window.addEventListener('keydown', e => {
    const mod = e.ctrlKey || e.metaKey;

    if (mod && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      return $('#dlg-palette').open ? closePalette() : openPalette();
    }
    if (mod && e.shiftKey && e.key.toLowerCase() === 'p') {
      e.preventDefault();
      return openPalette();
    }
    if (mod && e.key.toLowerCase() === 'g' && S.open) {
      e.preventDefault();
      $('#goto').focus(); $('#goto').select();
      return;
    }
    if (e.altKey && !mod && /^[0-9]$/.test(e.key)) {
      const tabs = $$('.modules .tab');
      const tab = e.key === '0'
        ? tabs.find(t => t.dataset.view === 'cases')
        : tabs.filter(t => t.dataset.view !== 'cases')[+e.key - 1];
      if (tab) { e.preventDefault(); tab.click(); tab.focus(); }
      return;
    }
    if (e.key === 'Escape' && !$('#dlg-palette').open) {
      if (document.activeElement === $('#goto')) $('#goto').blur();
      return;
    }
    if (typing() || mod || e.altKey) return;

    if (e.key === '?') { e.preventDefault(); $('#dlg-keys').showModal(); }
    else if (e.key === '/') {
      e.preventDefault();
      $('.tab[data-view="find"]')?.click();
      $('#find-terms')?.focus();
    }
  });
}

let hexB = null;

function toggleSplit(want) {
  const panel = $('.panel-hex');
  const on = want === undefined ? !panel.classList.contains('is-split') : want;
  panel.classList.toggle('is-split', on);
  $('#btn-split')?.classList.toggle('is-on', on);
  $('#btn-split')?.setAttribute('aria-pressed', String(on));
  if (on && !hexB) {
    hexB = new HexView($('#hex-b'), true);
    hexB.cur = S.cursor;
    hexB.scrollTo(S.cursor, { center: true });
    $('#btn-hex-b-here')?.addEventListener('click', () => {
      hexB.cur = S.cursor;
      hexB.scrollTo(S.cursor, { center: true });
      hexB.announce();
    });
    $('#btn-hex-b-swap')?.addEventListener('click', () => {
      const a = S.cursor;
      S.cursor = hexB.cur;
      hexB.cur = a;
      hex.reveal(S.cursor);
      hexB.scrollTo(hexB.cur, { center: true });
      updateStatus();
      hexB.announce();
    });
  }
  hex.resize();
  if (hexB) { hexB.resize(); hexB.announce(); }
  savePref('split_hex', on);
  return on;
}

const hex = new HexView($('#hex'));
const core = new CoreSample($('#core-canvas'));
const timelineGraph = new TimelineGraph($('#time-canvas'));

initPreviewPane();
initTray();
initColumnResize();
initWorkspaceResize();
initPalette();
initKeys();
initPicker();
initPlatformKeys();
initDialogClose();
$('#btn-who')?.addEventListener('click', openWho);
$('#dlg-who')?.addEventListener('close', () => {
  if ($('#dlg-who').returnValue !== 'ok') return;
  const n = $('#who-input').value.trim();
  if (n) setWho(n);
});
$('#btn-theme').addEventListener('click', openThemeDialog);
$('#btn-settings')?.addEventListener('click', () => settingsDialog());
$('#btn-palette').addEventListener('click', openPalette);
$('#btn-split').addEventListener('click', () => toggleSplit());
$('#stat-tz')?.addEventListener('click', () => tzDialog());
$('#btn-report')?.addEventListener('click', writeReport);
$('#btn-triage')?.addEventListener('click', loadTriage);
$('#btn-filetypes')?.addEventListener('click', runFileTypes);
$('#btn-registry')?.addEventListener('click', runRegistry);

$('#btn-open').addEventListener('click', () => openDialog());

$('#dlg-open').addEventListener('close', e => {
  const dlg = $('#dlg-open');
  const add = dlg.dataset.add === '1';
  dlg.dataset.add = '';
  if (dlg.returnValue !== 'ok') return;
  const p = $('#open-path').value.trim();
  const kind = openKind();
  const who = $('#open-examiner').value.trim() || examinerName() || '';
  if (who && who !== S.examiner) setWho(who);
  if (!p) return;
  openImage(p, who, add ? undefined : ($('#open-case').value.trim() || undefined),
            { add, kind });
});

$('#dlg-tag').addEventListener('close', async () => {
  if ($('#dlg-tag').returnValue !== 'ok') return;
  const entry = JSON.parse($('#dlg-tag').dataset.entry);
  const tag = $('#tag-custom').value.trim() || $('#tag-name').value;
  if (!tag) return toast(txt('messages.toast.tag_needs_name'));
  const owner = $('#dlg-tag').dataset.ev || S.activeId;
  const r = await api.post('tag', { item: entry, tag,
                                    note: $('#tag-note').value.trim(),
                                    part: +$('#dlg-tag').dataset.part,
                                    snap: $('#dlg-tag').dataset.snap || undefined },
                           owner);
  if (r.error) return toast(r.error);

  const tech = $('#tag-attack')?.value || '';
  let attributed = null;
  if (tech) {
    const t = (attackState.catalogue?.techniques || [])
      .find(x => x.id === tech);
    const a = await api.post('attack/tag', {
      part: +$('#dlg-tag').dataset.part,
      target_kind: 'file',
      target_ref: String(nodeValue(entry) ?? entry.path ?? entry.name)
        + ($('#dlg-tag').dataset.snap
          ? ` (${$('#dlg-tag').dataset.snapName})` : ''),
      target_label: (entry.path || entry.name || '')
        + ($('#dlg-tag').dataset.snap
          ? ` (${$('#dlg-tag').dataset.snapName})` : ''),
      technique: tech, technique_name: t?.name, tactic: t?.tactic,
      note: $('#tag-note').value.trim(), asserted: true,
      catalogue: attackState.catalogue?.version,
    }, owner);
    if (a.error) toast(a.error);
    else {
      attackState.tags = a.tags || [];
      attackState.summary = a.summary || [];
      attributed = tech;
      renderAttackTactics();
      renderAttackList();
    }
  }

  await loadTags();
  await loadSavedSearches();
  await loadHashSets();
  await refreshIndexState();
  pollTasks();
  renderTagStrip(entry);
  toast(`Tagged "${entry.name}" as ${tag}`
        + (attributed ? txt('messages.attributed_attributed', { attributed: attributed }) : '.'));
});

$('#tag-filter').addEventListener('change', renderTags);

$('#btn-index').addEventListener('click', buildIndex);
$('#btn-index-clear').addEventListener('click', async () => {
  const partVal = $('#find-scope').value;
  await api.post('index/clear', { part: partVal === '' ? null : +partVal });
  await refreshIndexState();
  pollTasks();
  toast(txt('messages.index_cleared'));
});
$('#find-scope').addEventListener('change', refreshIndexState);
$('#btn-save-search').addEventListener('click', saveCurrentSearch);
$('#btn-hash').addEventListener('click', doHash);
$('#btn-duplicates').addEventListener('click', doDuplicates);
$('#btn-diff').addEventListener('click', runDiff);
$('#btn-similar').addEventListener('click', doSimilar);
// Enter in a dialog's text field presses the form's first submit button. The
// Cancel button comes first in each menu, so Enter used to cancel the dialog
// instead of submitting it. Cancel buttons are plain buttons (type="button" in
// the markup) that close their dialog themselves, leaving the confirm button
// the form's default.
$$('dialog button[value="cancel"]').forEach(b =>
  b.addEventListener('click', () => b.closest('dialog').close('cancel')));

$('#btn-artifacts').addEventListener('click', () => doArtifacts(true));
$('#art-scope')?.addEventListener('change', () => { artPick = null; renderArtTree(); });

$$('.dv-mode[data-art]').forEach(el => el.addEventListener('click', () => {
  artMode = el.dataset.art;
  if (pluginPick) { pluginPick = null; renderPluginList(); }
  $$('.dv-mode[data-art]').forEach(b => b.classList.toggle('is-on', b === el));
  const partVal = $('#art-scope').value;
  if (partVal !== '' && showCachedArtefact(artMode, +partVal)) return;
  $('#art-results').innerHTML = `<p class="empty">${txt('ui.core.press_examine')}</p>`;
}));

$('#btn-hs-import').addEventListener('click', async () => {
  const path = $('#hs-path').value.trim();
  if (!path) return toast(txt('messages.point_hash_list_file'));
  const r = await api.post('hashset/import', {
    path, name: $('#hs-name').value.trim() || null, kind: $('#hs-kind').value });
  if (r.error) return toast(r.error);
  await loadHashSets();
  toast(txt('messages.imported_entries_hashes_name', { entries: r.entries.toLocaleString(), name: r.name }));
});

$('#btn-tag-export').addEventListener('click', async () => {
  const filter = $('#tag-filter').value;
  const items = filter ? S.tags.filter(t => t.tag === filter) : S.tags;
  if (!items.length) return toast(txt('messages.toast.nothing_tagged_export'));
  let ok = 0, failed = 0;
  busy.open(txt('ui.exporting_tagged_items'), `${items.length} item(s)`);
  try {
    for (let i = 0; i < items.length; i++) {
      busy.set(i / items.length);
      const t = items[i];
      if (t.is_dir) continue;
      const r = await api.post('export/file', { part: t.part, node: handleIn(t),
                                                snap: t.snap ?? undefined,
                                                name: t.name, path: t.path,
                                                size: t.size, deleted: !!t.deleted,
                                                contiguous: !!t.contiguous,
                                                modified: t.modified,
                                                accessed: t.accessed,
                                                created: t.file_created },
                               t.evidence_id);
      if (r.error) failed++; else ok++;
    }
  } finally { busy.close(); }
  toast(`Exported ${ok} item(s)${failed ? `, ${failed} failed` : ''}.`);
});

$('#btn-case').addEventListener('click', caseDialog);
$('#dlg-case').addEventListener('close', () => {
  if ($('#dlg-case').returnValue !== 'ok') return;
  const p = $('#case-path').value.trim();
  if (p) openCase(p, $('#case-examiner').value.trim());
});
$('#case-path').addEventListener('change', () => peekCase($('#case-path').value.trim()));

$('#btn-carve').addEventListener('click', doCarve);
$('#carve-types')?.addEventListener('change', ev => {
  const el = ev.target;
  const off = carveOff();
  if (el.dataset.ext) {
    if (el.checked) off.delete(el.dataset.ext); else off.add(el.dataset.ext);
  } else if (el.dataset.catCheck && S.carveTypes) {
    for (const t of S.carveTypes.types) {
      if (t.category !== el.dataset.catCheck) continue;
      if (el.checked) off.delete(t.ext); else off.add(t.ext);
    }
  } else {
    return;
  }
  savePref('carve_types_off', [...off].sort());
  renderCarvePick();
});
$('#carve-all')?.addEventListener('click', () => setAllCarve(true));
$('#carve-none')?.addEventListener('click', () => setAllCarve(false));
$('#carve-add-sig')?.addEventListener('click', () => editCarveSignature(null));
$('#carve-custom')?.addEventListener('change', ev => {
  const id = ev.target.dataset.sig;
  if (!id) return;
  savePref('carve_signatures', carveSignatures().map(s =>
    (s.id === id ? { ...s, on: ev.target.checked } : s)));
  carvePickSummary();
});
$('#carve-custom')?.addEventListener('click', ev => {
  const edit = ev.target.closest('[data-edit]');
  const del = ev.target.closest('[data-del]');
  if (edit) {
    const s = carveSignatures().find(x => x.id === edit.dataset.edit);
    if (s) editCarveSignature(s);
  } else if (del) {
    const s = carveSignatures().find(x => x.id === del.dataset.del);
    if (!s) return;
    savePref('carve_signatures', carveSignatures().filter(x => x.id !== s.id));
    renderCarvePick();
    toast(txt('messages.carve.signature_removed', { name: s.name }), 'action');
  }
});
{
  const form = $('#dlg-carve-sig form');
  form?.addEventListener('input', explainSignature);
  form?.addEventListener('change', explainSignature);
}
$('#btn-timeline').addEventListener('click', doTimeline);
$('#btn-find').addEventListener('click', doFind);
$('#find-terms').addEventListener('keydown', e => {
  if (e.key === 'Enter') { e.preventDefault(); doFind(); }
});

$('#goto').addEventListener('keydown', e => {
  if (e.key !== 'Enter') return;
  e.preventDefault();
  const v = $('#goto').value.trim();
  const n = /^0x/i.test(v) ? parseInt(v, 16)
    : /^[0-9a-f]+$/i.test(v) && /[a-f]/i.test(v) ? parseInt(v, 16) : parseInt(v, 10);
  if (Number.isFinite(n)) {
    S.cursor = hex.clamp(n);
    hex.reveal(S.cursor);
    updateStatus();
  }
});

let markCat = '';

function renderMarkCats() {
  const box = $('#mark-cats');
  box.innerHTML = S.markCats.map(c => `
    <button type="button" class="cat${c.name === markCat ? ' is-on' : ''}"
            data-cat="${esc(c.name)}" style="--mk:${esc(c.colour)}">
      <span class="mk-dot" aria-hidden="true"></span>${esc(c.name)}
    </button>`).join('')
    + `<button type="button" class="cat${markCat ? '' : ' is-on'}"
               data-cat="">${txt('ui.fill_attack_picker.none')}</button>`;
  $$('.cat', box).forEach(el => el.addEventListener('click', () => {
    markCat = el.dataset.cat;
    renderMarkCats();
  }));
}

$('#btn-mark').addEventListener('click', async () => {
  if (!S.open) return;
  if (S.scope.empty) return toast(txt('ui.viewer.select_item'));
  const at = S.selection || { start: S.cursor, length: 1 };
  // Everything the mark says of where it is, as it was when it was asked for.
  const sel = { start: S.scope.file || inPieces() ? at.start
                  : at.start + (S.scope.part || 0),
                length: at.length, frame: markFrame(), ev: shownExhibit() };
  $('#mark-range').textContent =
    `0x${fmt.hex(at.start, 10)} · ${at.length} byte(s)`;
  await loadMarkCategories();
  renderMarkCats();
  $('#dlg-mark').showModal();
  $('#dlg-mark').dataset.sel = JSON.stringify(sel);
});

$('#dlg-mark').addEventListener('close', () => {
  if ($('#dlg-mark').returnValue !== 'ok') return;
  const sel = JSON.parse($('#dlg-mark').dataset.sel);
  saveMark(sel.start, sel.length,
           $('#mark-label').value || 'mark', 'manual', $('#mark-note').value,
           markCat, $('#mark-in-report').checked, sel.frame, sel.ev);
  $('#mark-label').value = ''; $('#mark-note').value = '';
  $('#mark-in-report').checked = true;
  markCat = '';
});

$('#mark-filter').addEventListener('change', renderMarks);
$('#mark-report-filter').addEventListener('change', renderMarks);

$('#btn-audit').addEventListener('click', async () => {
  const r = await api.get('audit');
  $('#audit-state').innerHTML = r.integrity.intact
    ? txt('messages.hash_chain_intact_across_all_entries')
    : `<strong style="color:var(--alarm)">${esc(txt('ui.chain_broken_entry_broken', { broken_at: r.integrity.broken_at }))}</strong> ${
        r.integrity.detail ? esc(r.integrity.detail)
          : 'The log has been altered since it was written.'}`;
  $('#audit-body').innerHTML = listCut(r.entries.length, r.total) + r.entries.map(e => `
    <div class="entry">
      <span class="when">${esc(fmt.time(e.at))}</span>
      <span class="what">${esc(e.action)}</span>
      <span class="detail">${esc(e.detail || '')}</span>
    </div>`).join('');
  $('#dlg-audit').showModal();
});

const VIEW_HOME = new WeakMap();

function revealViewer() {
  const panel = $('.panel-hex');
  if (!panel.classList.contains('no-viewer')) return;
  panel.classList.remove('no-viewer');
  panel.classList.add('viewer-borrowed');
  hex.resize();
  syncBytesButton();
}

function hideViewer() {
  const panel = $('.panel-hex');
  if (!panel.classList.contains('viewer-borrowed')) return;
  panel.classList.remove('viewer-borrowed');
  panel.classList.add('no-viewer');
  syncBytesButton();
}

function syncBytesButton() {
  const b = $('#btn-time-bytes');
  if (!b) return;
  b.textContent = txt($('.panel-hex').classList.contains('viewer-borrowed')
    ? 'ui.timeline.back_to_timeline' : 'ui.timeline.show_bytes');
}

function setModule(view) {
  const tab = $(`.modules .tab[data-view="${view}"]`);
  const el = $(`.view[data-view="${view}"]`);
  if (!tab || !el) return;

  $$('.modules .tab').forEach(t => {
    const on = t.dataset.view === view;
    t.classList.toggle('is-on', on);
    t.setAttribute('aria-selected', String(on));
  });

  const host = $('#mod-main');
  const mine = el.querySelector(':scope > .view-main')
    || $$('#mod-main > .view-main').find(m => VIEW_HOME.get(m) === el)
    || null;
  $$('#mod-main > .view-main').forEach(m => {
    if (m === mine) return;
    const home = VIEW_HOME.get(m);
    if (home) home.append(m);
  });
  if (mine) {
    if (!VIEW_HOME.has(mine)) VIEW_HOME.set(mine, mine.parentElement);
    if (mine.parentElement !== host) host.append(mine);
  }
  host.hidden = !mine;

  $('#filelist').hidden = view !== 'sources';
  $('.panel-hex').classList.toggle('mod-mode', view !== 'sources');
  $('.panel-hex').classList.toggle('no-viewer', tab.hasAttribute('data-no-viewer'));
  $('.panel-hex').classList.remove('viewer-borrowed');
  syncBytesButton();

  $$('.view').forEach(v => v.classList.remove('is-on'));
  el.classList.add('is-on');

  if (S.scopeView !== view) {
    if (view === 'sources' && S.lastPick) {
      const pick = S.lastPick;
      if (pick.kind === 'partition') selectPartition(pick.ev, pick.p);
      else if (pick.kind === 'snapshot') previewRoot(pick.part);
      else showEntry(pick.e, pick.part, pick.from, pick.stream);
    } else if (S.scopeView) {
      clearViewer();
    }
  }

  if (view === 'sources') core.draw();
  if (view === 'cases') renderCases();
  if (view === 'time') loadStoredTimeline();
  if (view === 'diff') renderDiffPanel();
  if (view === 'notes') loadNotes();
  if (view === 'templates') loadTemplates();
  hex.resize();
}

$$('.modules .tab').forEach(tab =>
  tab.addEventListener('click', () => setModule(tab.dataset.view)));

(async function init() {
  const p = await loadPrefs();
  loadVersion();
  loadCarveTypes();
  hex.resize();
  loadWho();
  const st = await api.get('state');
  S.readOnly = !!st.read_only;
  applyReadOnly();
  if (st.open) {
    applyOpened(st);
    if (p.split_hex) toggleSplit(true);
    await loadAppliedTimezone();
    await loadMarks();
    await loadTags();
    await loadNotes();
    await loadSavedSearches();
    await loadHashSets();
    await refreshIndexState();
    pollTasks();
  } else if (st.case) {
    applyEmptyCase(st);
    await loadWho();
  } else {
    renderTree();
    setModule('cases');
  }
})();
