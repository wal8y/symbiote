const readline = require('readline');

const PALETTE = {
  bg: '#07040d',
  dim: '#2a1248',
  mid: '#5b21b6',
  lit: '#a855f7',
  hover: '#c084fc',
  crest: '#f3e8ff',
  text: '#a78bcf',
  ok: '#e9d5ff',
  warn: '#f0abfc',
  err: '#fb7185',
};

const GLYPHS = {
  S: ['███████╗', '██╔════╝', '███████╗', '╚════██║', '███████║', '╚══════╝'],
  Y: ['██╗   ██╗', '╚██╗ ██╔╝', ' ╚████╔╝ ', '  ╚██╔╝  ', '   ██║   ', '   ╚═╝   '],
  M: ['███╗   ███╗', '████╗ ████║', '██╔████╔██║', '██║╚██╔╝██║', '██║ ╚═╝ ██║', '╚═╝     ╚═╝'],
  B: ['██████╗ ', '██╔══██╗', '██████╔╝', '██╔══██╗', '██████╔╝', '╚═════╝ '],
  I: ['██╗', '██║', '██║', '██║', '██║', '╚═╝'],
  O: [' ██████╗ ', '██╔═══██╗', '██║   ██║', '██║   ██║', '╚██████╔╝', ' ╚═════╝ '],
  T: ['████████╗', '╚══██╔══╝', '   ██║   ', '   ██║   ', '   ██║   ', '   ╚═╝   '],
  E: ['███████╗', '██╔════╝', '█████╗  ', '██╔══╝  ', '███████╗', '╚══════╝'],
};

const ROW_TONES = ['crest', 'crest', 'hover', 'lit', 'lit', 'mid'];
const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

function colorMode(env = process.env, stream = process.stdout) {
  if (env.NO_COLOR || env.SYMBIOTE_COLOR === 'none' || !stream.isTTY) return 'none';
  if (env.SYMBIOTE_COLOR === '256') return '256';
  if (/truecolor|24bit/i.test(env.COLORTERM || '') || env.WT_SESSION || /iTerm|vscode|WezTerm|ghostty/i.test(env.TERM_PROGRAM || '') || env.SYMBIOTE_COLOR === 'truecolor') return 'truecolor';
  return '256';
}

function hexToRgb(hex) {
  const n = parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function to256([r, g, b]) {
  const q = (v) => (v < 48 ? 0 : v < 115 ? 1 : Math.floor((v - 35) / 40));
  return 16 + 36 * q(r) + 6 * q(g) + q(b);
}

function makePaint(mode) {
  const fg = (hex) => {
    if (mode === 'none') return '';
    const rgb = hexToRgb(hex);
    return mode === 'truecolor' ? `\x1b[38;2;${rgb.join(';')}m` : `\x1b[38;5;${to256(rgb)}m`;
  };
  const reset = mode === 'none' ? '' : '\x1b[0m';
  const bold = mode === 'none' ? '' : '\x1b[1m';
  const paint = (tone, text) => `${fg(PALETTE[tone] || tone)}${text}${reset}`;
  paint.bold = (tone, text) => `${bold}${fg(PALETTE[tone] || tone)}${text}${reset}`;
  return paint;
}

function wordmarkRows(text = 'SYMBIOTE') {
  const rows = ['', '', '', '', '', ''];
  for (const ch of text) {
    const g = GLYPHS[ch];
    if (!g) continue;
    for (let i = 0; i < 6; i += 1) rows[i] += g[i];
  }
  return rows;
}

function visibleLength(s) {
  return String(s).replace(/\x1b\[[0-9;]*m/g, '').length;
}

class Tui {
  constructor(opts = {}) {
    this.out = opts.out || process.stdout;
    this.input = opts.input || process.stdin;
    this.mode = opts.color || colorMode(process.env, this.out);
    this.paint = makePaint(this.mode);
    this.interactive = Boolean(this.out.isTTY && this.input.isTTY);
    this.fullscreen = this.interactive && opts.fullscreen !== false;
    this.recolor = this.fullscreen && opts.recolor !== false && this.mode === 'truecolor';
    this.active = false;
    this.step = null;
    this.lineQueue = null;
    this.motion = opts.motion !== false && this.interactive && !process.env.SYMBIOTE_NO_MOTION;
  }

  write(s) { this.out.write(s); }

  open(title = 'Symbiote setup') {
    if (this.active) return;
    this.active = true;
    if (this.fullscreen) {
      this.write('\x1b[?1049h\x1b[H\x1b[2J');
      if (this.recolor) this.write(`\x1b]11;${PALETTE.bg}\x07\x1b]10;${PALETTE.text}\x07\x1b]12;${PALETTE.lit}\x07`);
    }
    if (this.interactive) this.write(`\x1b]2;${title}\x07`);
    this.restore = () => this.close();
    process.on('exit', this.restore);
    if (this.input.isTTY) this.listen();
  }

  listen() {
    this.typeahead = [];
    this.keyHandler = null;
    this.onKey = (str, key = {}) => {
      if (this.keyHandler) return this.keyHandler(str, key);
      if (key.ctrl && key.name === 'c') {
        this.close();
        process.stderr.write('\nCancelled. Nothing further was changed.\n');
        process.exit(130);
      }
      this.typeahead.push([str, key]);
      return undefined;
    };
    readline.emitKeypressEvents(this.input);
    this.input.setRawMode(true);
    this.input.on('keypress', this.onKey);
    this.input.resume();
    this.listening = true;
  }

  unlisten() {
    if (!this.listening) return;
    this.listening = false;
    this.input.removeListener('keypress', this.onKey);
    if (this.input.isRaw) this.input.setRawMode(false);
    this.input.pause();
  }

  close() {
    if (!this.active) return;
    this.active = false;
    this.unlisten();
    if (this.fullscreen) {
      if (this.recolor) this.write('\x1b]110\x07\x1b]111\x07\x1b]112\x07');
      this.write('\x1b[0m\x1b[?25h\x1b[?1049l');
    }
    process.removeListener('exit', this.restore);
  }

  suspend() {
    const wasListening = this.listening;
    if (wasListening) {
      this.input.setRawMode(false);
      this.input.pause();
    }
    const back = () => {
      if (wasListening) {
        this.input.setRawMode(true);
        this.input.resume();
      }
    };
    if (!this.fullscreen || !this.active) return back;
    this.write('\x1b[0m\x1b[?25h\x1b[?1049l');
    return () => {
      back();
      this.write('\x1b[?1049h\x1b[H\x1b[2J');
    };
  }

  columns() { return this.out.columns || 100; }

  center(line) {
    const pad = Math.max(0, Math.floor((this.columns() - visibleLength(line)) / 2));
    return ' '.repeat(pad) + line;
  }

  header() {
    const p = this.paint;
    const lines = [''];
    if (this.columns() >= 72) {
      wordmarkRows().forEach((row, i) => lines.push(this.center(p.bold(ROW_TONES[i], row))));
    } else {
      lines.push(this.center(p.bold('lit', 'S Y M B I O T E')));
    }
    lines.push(this.center(p('mid', 'living in the host')));
    lines.push('');
    return lines.join('\n');
  }

  screen(stepLabel, steps = []) {
    this.step = stepLabel;
    const p = this.paint;
    if (this.fullscreen) this.write('\x1b[H\x1b[2J');
    this.write(`${this.header()}\n`);
    if (steps.length) {
      const crumbs = steps.map((s) => (s === stepLabel ? p.bold('crest', `[ ${s} ]`) : p('dim', s))).join(p('dim', '  ·  '));
      this.write(`${this.center(crumbs)}\n\n`);
    }
  }

  line(text = '', tone = 'text') { this.write(`  ${this.paint(tone, text)}\n`); }
  title(text) { this.write(`  ${this.paint.bold('crest', text)}\n\n`); }
  note(text) { this.line(text, 'mid'); }
  ok(text) { this.write(`  ${this.paint.bold('lit', '✓')} ${this.paint('ok', text)}\n`); }
  warn(text) { this.write(`  ${this.paint.bold('warn', '!')} ${this.paint('warn', text)}\n`); }
  fail(text) { this.write(`  ${this.paint.bold('err', '✗')} ${this.paint('err', text)}\n`); }
  code(text) {
    for (const l of String(text).split('\n')) this.write(`    ${this.paint('hover', l)}\n`);
  }

  async typewrite(text, tone = 'crest', speed = 28) {
    if (!this.motion) { this.write(`  ${this.paint.bold(tone, text)}\n`); return; }
    this.write('  ');
    for (const ch of text) {
      this.write(this.paint.bold(tone, ch));
      await new Promise((r) => setTimeout(r, speed));
    }
    this.write('\n');
  }

  async task(label, fn) {
    const p = this.paint;
    if (!this.motion) {
      this.write(`  ${p('mid', '›')} ${p('text', label)}\n`);
      try {
        const result = await fn((sub) => this.write(`      ${p('mid', sub)}\n`));
        this.write(`  ${p.bold('lit', '✓')} ${p('ok', label)}\n`);
        return result;
      } catch (err) {
        this.write(`  ${p.bold('err', '✗')} ${p('err', `${label}: ${err.message}`)}\n`);
        throw err;
      }
    }
    let i = 0;
    let sub = '';
    this.write('\x1b[?25l');
    const draw = () => {
      const tail = sub ? p('mid', `  ${sub}`) : '';
      this.write(`\r\x1b[2K  ${p.bold('lit', SPIN[i % SPIN.length])} ${p('text', label)}${tail}`);
      i += 1;
    };
    draw();
    const timer = setInterval(draw, 80);
    try {
      const result = await fn((s) => { sub = String(s).slice(0, Math.max(10, this.columns() - label.length - 12)); });
      clearInterval(timer);
      this.write(`\r\x1b[2K  ${p.bold('lit', '✓')} ${p('ok', label)}\n\x1b[?25h`);
      return result;
    } catch (err) {
      clearInterval(timer);
      this.write(`\r\x1b[2K  ${p.bold('err', '✗')} ${p('err', `${label}: ${err.message}`)}\n\x1b[?25h`);
      throw err;
    }
  }

  async readPipedLine() {
    if (!this.lineQueue) {
      this.lineQueue = { lines: [], waiters: [], ended: false };
      const rl = readline.createInterface({ input: this.input, terminal: false });
      rl.on('line', (l) => {
        const w = this.lineQueue.waiters.shift();
        if (w) w(l); else this.lineQueue.lines.push(l);
      });
      rl.on('close', () => {
        this.lineQueue.ended = true;
        for (const w of this.lineQueue.waiters.splice(0)) w(null);
      });
    }
    if (this.lineQueue.lines.length) return this.lineQueue.lines.shift();
    if (this.lineQueue.ended) return null;
    return new Promise((r) => this.lineQueue.waiters.push(r));
  }

  readKeyLine({ mask = false } = {}) {
    return new Promise((resolve, reject) => {
      const input = this.input;
      const persistent = this.listening;
      let buf = '';
      let finished = false;
      this.write('\x1b[?25h');
      const done = (value, err) => {
        finished = true;
        if (persistent) this.keyHandler = null;
        else {
          input.removeListener('keypress', onKey);
          input.setRawMode(false);
          input.pause();
        }
        this.write('\n');
        if (err) reject(err); else resolve(value);
      };
      const onKey = (str, key = {}) => {
        if (finished) return this.typeahead ? this.typeahead.push([str, key]) : undefined;
        if (key.ctrl && (key.name === 'c' || key.name === 'd')) return done(null, Object.assign(new Error('cancelled'), { code: 'CANCELLED' }));
        if (key.name === 'return' || key.name === 'enter') return done(buf);
        if (key.name === 'backspace') {
          if (buf.length) {
            buf = buf.slice(0, -1);
            this.write('\b \b');
          }
          return undefined;
        }
        if (key.ctrl && key.name === 'u') {
          this.write('\b \b'.repeat(buf.length));
          buf = '';
          return undefined;
        }
        if (str && !key.ctrl && !key.meta && str >= ' ') {
          const clean = str.replace(/[\r\n]/g, '');
          buf += clean;
          this.write(mask ? this.paint('lit', '•'.repeat(clean.length)) : this.paint('crest', clean));
        }
        return undefined;
      };
      if (persistent) {
        this.keyHandler = onKey;
        const pending = this.typeahead.splice(0);
        for (const [str, key] of pending) onKey(str, key);
      } else {
        readline.emitKeypressEvents(input);
        input.setRawMode(true);
        input.on('keypress', onKey);
        input.resume();
      }
    });
  }

  async readLine(promptText, { mask = false } = {}) {
    this.write(`  ${this.paint('lit', '›')} ${this.paint('text', promptText)} `);
    if (this.input.isTTY) return this.readKeyLine({ mask });
    const line = await this.readPipedLine();
    this.write(mask ? '••••\n' : `${line ?? ''}\n`);
    return line;
  }
}

class Prompter {
  constructor(tui, { answers = {}, yes = false } = {}) {
    this.tui = tui;
    this.answers = answers;
    this.yes = yes;
  }

  has(id) { return Object.prototype.hasOwnProperty.call(this.answers, id); }

  preset(id, fallback) {
    if (this.has(id)) return { hit: true, value: this.answers[id] };
    if (this.yes && fallback !== undefined) return { hit: true, value: fallback };
    return { hit: false };
  }

  async raw(id, question, { mask = false, def } = {}) {
    const pre = this.preset(id, def);
    if (pre.hit) {
      this.tui.line(`${question} ${mask ? '••••' : String(pre.value)}`, 'mid');
      return pre.value;
    }
    if (!this.tui.input.isTTY && this.yes) throw new Error(`No answer for "${id}" in non-interactive mode`);
    const value = await this.tui.readLine(question, { mask });
    if (value == null) throw Object.assign(new Error(`No answer for "${id}" (input closed)`), { code: 'CANCELLED' });
    return value;
  }

  async text(id, question, { def = '', validate, mask = false } = {}) {
    for (;;) {
      const shown = def !== '' && def != null && !mask ? `${question} ${this.tui.paint('dim', `[${def}]`)}` : question;
      let value = await this.raw(id, shown, { mask, def });
      value = typeof value === 'string' ? value.trim() : value;
      if ((value === '' || value == null) && def !== undefined) value = def;
      const problem = validate ? validate(value) : null;
      if (!problem) return value;
      this.tui.fail(problem);
      if (this.has(id) || this.yes) throw new Error(`${id}: ${problem}`);
    }
  }

  secret(id, question, opts = {}) {
    return this.text(id, question, { ...opts, mask: true, def: opts.def ?? '' });
  }

  async confirm(id, question, def = false) {
    const hint = def ? 'Y/n' : 'y/N';
    const value = await this.text(id, `${question} ${this.tui.paint('dim', `(${hint})`)}`, {
      def: def ? 'y' : 'n',
      validate: (v) => (/^(y|yes|n|no|true|false)$/i.test(String(v)) ? null : 'Answer y or n'),
    });
    return /^(y|yes|true)$/i.test(String(value));
  }

  async choose(id, question, options, def) {
    this.tui.line(question, 'crest');
    options.forEach((o, i) => {
      const mark = o.value === def ? this.tui.paint('lit', '●') : this.tui.paint('dim', '○');
      this.tui.write(`    ${mark} ${this.tui.paint('hover', String(i + 1).padStart(2))}  ${this.tui.paint('text', o.label)}${o.hint ? `  ${this.tui.paint('mid', o.hint)}` : ''}\n`);
    });
    const defIndex = Math.max(0, options.findIndex((o) => o.value === def));
    const value = await this.text(id, 'Choose', {
      def: String(defIndex + 1),
      validate: (v) => {
        const byValue = options.find((o) => String(o.value) === String(v));
        const n = Number(v);
        return byValue || (Number.isInteger(n) && n >= 1 && n <= options.length) ? null : `Pick 1-${options.length}`;
      },
    });
    const byValue = options.find((o) => String(o.value) === String(value));
    return byValue ? byValue.value : options[Number(value) - 1].value;
  }
}

module.exports = { PALETTE, GLYPHS, colorMode, makePaint, wordmarkRows, to256, Tui, Prompter };
