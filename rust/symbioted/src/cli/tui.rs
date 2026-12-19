use std::collections::BTreeMap;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal;

pub const BG: &str = "#07040d";
const PALETTE: &[(&str, &str)] = &[
    ("bg", BG),
    ("dim", "#2a1248"),
    ("mid", "#5b21b6"),
    ("lit", "#a855f7"),
    ("hover", "#c084fc"),
    ("crest", "#f3e8ff"),
    ("text", "#a78bcf"),
    ("ok", "#e9d5ff"),
    ("warn", "#f0abfc"),
    ("err", "#fb7185"),
];

const GLYPHS: &[(char, [&str; 6])] = &[
    ('S', ["███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"]),
    ('Y', ["██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "]),
    ('M', ["███╗   ███╗", "████╗ ████║", "██╔████╔██║", "██║╚██╔╝██║", "██║ ╚═╝ ██║", "╚═╝     ╚═╝"]),
    ('B', ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██████╔╝", "╚═════╝ "]),
    ('I', ["██╗", "██║", "██║", "██║", "██║", "╚═╝"]),
    ('O', [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "]),
    ('T', ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "]),
    ('E', ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"]),
];

const ROW_TONES: [&str; 6] = ["crest", "crest", "hover", "lit", "lit", "mid"];
const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    None,
    Ansi256,
    TrueColor,
}

pub fn color_mode(tty: bool) -> ColorMode {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    if !env("NO_COLOR").is_empty() || env("SYMBIOTE_COLOR") == "none" || !tty {
        return ColorMode::None;
    }
    if env("SYMBIOTE_COLOR") == "256" {
        return ColorMode::Ansi256;
    }
    let colorterm = env("COLORTERM").to_ascii_lowercase();
    let program = env("TERM_PROGRAM");
    if colorterm.contains("truecolor") || colorterm.contains("24bit") || !env("WT_SESSION").is_empty() || ["iTerm", "vscode", "WezTerm", "ghostty"].iter().any(|p| program.contains(p)) || env("SYMBIOTE_COLOR") == "truecolor" {
        return ColorMode::TrueColor;
    }
    ColorMode::Ansi256
}

fn hex_rgb(hex: &str) -> (u8, u8, u8) {
    let n = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0xffffff);
    (((n >> 16) & 255) as u8, ((n >> 8) & 255) as u8, (n & 255) as u8)
}

fn to_256((r, g, b): (u8, u8, u8)) -> u8 {
    let q = |v: u8| -> u8 {
        if v < 48 {
            0
        } else if v < 115 {
            1
        } else {
            (v - 35) / 40
        }
    };
    16 + 36 * q(r) + 6 * q(g) + q(b)
}

pub fn wordmark() -> Vec<String> {
    let mut rows = vec![String::new(); 6];
    for ch in "SYMBIOTE".chars() {
        if let Some((_, glyph)) = GLYPHS.iter().find(|(c, _)| *c == ch) {
            for (row, part) in rows.iter_mut().zip(glyph.iter()) {
                row.push_str(part);
            }
        }
    }
    rows
}

#[derive(Debug, Clone)]
pub struct Choice {
    pub value: String,
    pub label: String,
    pub hint: String,
}

impl Choice {
    pub fn new(value: impl Into<String>, label: impl Into<String>, hint: impl Into<String>) -> Self {
        Self { value: value.into(), label: label.into(), hint: hint.into() }
    }
}

#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

pub struct Ui {
    pub full: bool,
    pub interactive: bool,
    pub color: ColorMode,
    pub motion: bool,
    recolor: bool,
    raw: bool,
    active: bool,
    pub yes: bool,
    pub answers: BTreeMap<String, String>,
    steps: Vec<(&'static str, &'static str)>,
    current: Option<usize>,
}

pub struct UiOptions {
    pub plain: bool,
    pub yes: bool,
    pub answers: BTreeMap<String, String>,
}

impl Ui {
    pub fn new(options: UiOptions) -> Self {
        let tty_out = std::io::stdout().is_terminal();
        let tty_in = std::io::stdin().is_terminal();
        let interactive = tty_out && tty_in;
        let color = if options.plain { ColorMode::None } else { color_mode(tty_out) };
        let full = interactive && !options.plain && std::env::var("SYMBIOTE_PLAIN").map(|v| v.is_empty()).unwrap_or(true);
        Self {
            full,
            interactive,
            color,
            motion: full && std::env::var_os("SYMBIOTE_NO_MOTION").is_none(),
            recolor: full && color == ColorMode::TrueColor,
            raw: false,
            active: false,
            yes: options.yes,
            answers: options.answers,
            steps: Vec::new(),
            current: None,
        }
    }

    pub fn set_steps(&mut self, steps: &[(&'static str, &'static str)]) {
        self.steps = steps.to_vec();
    }

    pub fn paint(&self, tone: &str, text: &str) -> String {
        let hex = PALETTE.iter().find(|(name, _)| *name == tone).map(|(_, h)| *h).unwrap_or(tone);
        match self.color {
            ColorMode::None => text.to_string(),
            ColorMode::TrueColor => {
                let (r, g, b) = hex_rgb(hex);
                format!("\x1b[38;2;{r};{g};{b}m{text}\x1b[0m")
            }
            ColorMode::Ansi256 => format!("\x1b[38;5;{}m{text}\x1b[0m", to_256(hex_rgb(hex))),
        }
    }

    pub fn bold(&self, tone: &str, text: &str) -> String {
        if self.color == ColorMode::None {
            return text.to_string();
        }
        format!("\x1b[1m{}", self.paint(tone, text))
    }

    fn emit(&self, text: &str) {
        let mut out = std::io::stdout();
        if self.raw {
            let _ = out.write_all(text.replace('\n', "\r\n").as_bytes());
        } else {
            let _ = out.write_all(text.as_bytes());
        }
        let _ = out.flush();
    }

    pub fn open(&mut self) {
        if self.active {
            return;
        }
        self.active = true;
        if self.full {
            std::panic::set_hook(Box::new(|info| {
                let _ = terminal::disable_raw_mode();
                let mut out = std::io::stdout();
                let _ = out.write_all(b"\x1b]110\x07\x1b]111\x07\x1b]112\x07\x1b[0m\x1b[?25h\x1b[?1049l");
                let _ = out.flush();
                eprintln!("{info}");
            }));
            self.emit("\x1b[?1049h\x1b[H\x1b[2J");
            if self.recolor {
                let (bg, text, lit) = (BG, "#a78bcf", "#a855f7");
                self.emit(&format!("\x1b]11;{bg}\x07\x1b]10;{text}\x07\x1b]12;{lit}\x07"));
            }
            self.emit("\x1b]2;Symbiote\x07");
            self.raw = terminal::enable_raw_mode().is_ok();
        }
    }

    pub fn close(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if self.full {
            if self.raw {
                let _ = terminal::disable_raw_mode();
                self.raw = false;
            }
            if self.recolor {
                self.emit("\x1b]110\x07\x1b]111\x07\x1b]112\x07");
            }
            self.emit("\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = std::panic::take_hook();
        }
    }

    pub fn suspend(&mut self) -> bool {
        if self.raw {
            let _ = terminal::disable_raw_mode();
            self.raw = false;
            self.emit("\x1b[?25h");
            return true;
        }
        false
    }

    pub fn resume(&mut self, was: bool) {
        if was {
            self.raw = terminal::enable_raw_mode().is_ok();
        }
    }

    fn cancel(&mut self) -> ! {
        self.close();
        eprintln!("\nCancelled. Nothing further was changed.");
        std::process::exit(130);
    }

    fn width(&self) -> usize {
        terminal::size().map(|(w, _)| w as usize).unwrap_or(80)
    }

    pub fn header(&self) {
        let width = self.width();
        if self.full && width >= 70 {
            self.emit("\n");
            for (row, tone) in wordmark().iter().zip(ROW_TONES) {
                self.emit(&format!("  {}\n", self.paint(tone, row)));
            }
            self.emit(&format!("  {}\n", self.paint("text", "living in the host")));
        } else {
            self.emit(&format!("\n  {}  {}\n", self.bold("lit", "S Y M B I O T E"), self.paint("text", "living in the host")));
        }
        if !self.steps.is_empty() {
            let parts: Vec<String> = self
                .steps
                .iter()
                .enumerate()
                .map(|(index, (_, label))| match self.current {
                    Some(cur) if index < cur => self.paint("hover", &format!("✓ {label}")),
                    Some(cur) if index == cur => self.bold("crest", &format!("● {label}")),
                    _ => self.paint("mid", &format!("○ {label}")),
                })
                .collect();
            self.emit(&format!("\n  {}\n", parts.join(&self.paint("dim", " ─ "))));
        }
        self.emit(&format!("  {}\n\n", self.paint("dim", &"─".repeat(width.saturating_sub(4).min(76)))));
    }

    pub fn screen(&mut self, id: &str) {
        self.current = self.steps.iter().position(|(key, _)| *key == id);
        if self.full {
            self.emit("\x1b[H\x1b[2J\x1b[3J");
            self.header();
        } else if let Some((_, label)) = self.current.and_then(|i| self.steps.get(i)) {
            let index = self.current.unwrap_or(0) + 1;
            self.emit(&format!("\n{} {}\n", self.bold("lit", &format!("[{index}/{}]", self.steps.len())), self.bold("crest", label)));
        }
    }

    pub fn title(&self, text: &str) {
        self.emit(&format!("  {}\n", self.bold("crest", text)));
    }

    pub fn line(&self, text: &str) {
        self.emit(&format!("  {}\n", self.paint("text", text)));
    }

    pub fn tone(&self, tone: &str, text: &str) {
        self.emit(&format!("  {}\n", self.paint(tone, text)));
    }

    pub fn raw_line(&self, text: &str) {
        self.emit(&format!("{text}\n"));
    }

    pub fn blank(&self) {
        self.emit("\n");
    }

    pub fn note(&self, text: &str) {
        self.emit(&format!("  {}\n", self.paint("mid", text)));
    }

    pub fn ok(&self, text: &str) {
        self.emit(&format!("  {} {}\n", self.paint("hover", "✓"), self.paint("ok", text)));
    }

    pub fn warn(&self, text: &str) {
        self.emit(&format!("  {} {}\n", self.paint("warn", "!"), self.paint("warn", text)));
    }

    pub fn fail(&self, text: &str) {
        self.emit(&format!("  {} {}\n", self.paint("err", "✗"), self.paint("err", text)));
    }

    pub fn code(&self, text: &str) {
        for line in text.lines() {
            self.emit(&format!("    {}\n", self.paint("hover", line)));
        }
    }

    pub async fn typewrite(&self, text: &str, tone: &str, delay_ms: u64) {
        if !self.motion {
            self.emit(&format!("  {}\n", self.bold(tone, text)));
            return;
        }
        self.emit("  ");
        for ch in text.chars() {
            self.emit(&self.bold(tone, &ch.to_string()));
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        self.emit("\n");
    }

    pub async fn task<T, F>(&mut self, label: &str, fut: F) -> anyhow::Result<T>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        if !self.full {
            let result = fut.await;
            match &result {
                Ok(_) => self.ok(label),
                Err(err) => self.fail(&format!("{label}: {err}")),
            }
            return result;
        }
        self.emit("\x1b[?25l");
        tokio::pin!(fut);
        let mut frame = 0usize;
        let mut tick = tokio::time::interval(Duration::from_millis(80));
        let result = loop {
            tokio::select! {
                out = &mut fut => break out,
                _ = tick.tick() => {
                    self.emit(&format!("\r\x1b[2K  {} {}", self.paint("lit", SPIN[frame % SPIN.len()]), self.paint("text", label)));
                    frame += 1;
                    if self.ctrl_c_pending() {
                        self.cancel();
                    }
                }
            }
        };
        self.emit("\r\x1b[2K\x1b[?25h");
        match &result {
            Ok(_) => self.ok(label),
            Err(err) => self.fail(&format!("{label}: {err}")),
        }
        result
    }

    fn ctrl_c_pending(&mut self) -> bool {
        while event::poll(Duration::ZERO).unwrap_or(false) {
            if let Ok(Event::Key(key)) = event::read() {
                if is_ctrl_c(&key) {
                    return true;
                }
            }
        }
        false
    }

    fn answer(&self, key: &str) -> Option<String> {
        self.answers.get(key).cloned()
    }

    fn missing(&self, key: &str) -> anyhow::Error {
        anyhow::anyhow!("setup needs an answer for {key}: pass --{key} <value> (or --yes to accept defaults)")
    }

    fn read_stdin_line(&self) -> Option<String> {
        let mut buf = String::new();
        match std::io::stdin().read_line(&mut buf) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(buf.trim_end_matches(['\r', '\n']).to_string()),
        }
    }

    pub fn text(&mut self, key: &str, label: &str, default: Option<&str>, validate: &dyn Fn(&str) -> Option<String>) -> anyhow::Result<String> {
        self.input(key, label, default, validate, false)
    }

    pub fn secret(&mut self, key: &str, label: &str, default: Option<&str>, validate: &dyn Fn(&str) -> Option<String>) -> anyhow::Result<String> {
        self.input(key, label, default, validate, true)
    }

    fn input(&mut self, key: &str, label: &str, default: Option<&str>, validate: &dyn Fn(&str) -> Option<String>, hidden: bool) -> anyhow::Result<String> {
        if let Some(value) = self.answer(key) {
            if let Some(err) = validate(&value) {
                anyhow::bail!("--{key}: {err}");
            }
            self.answered(label, if hidden { "••••••" } else { &value });
            return Ok(value);
        }
        if self.yes || !self.interactive {
            if self.yes {
                if let Some(def) = default {
                    if validate(def).is_none() {
                        self.answered(label, if hidden { "••••••" } else { def });
                        return Ok(def.to_string());
                    }
                }
                return Err(self.missing(key));
            }
            self.emit(&format!("? {label}{}: ", default.filter(|d| !d.is_empty() && !hidden).map(|d| format!(" [{d}]")).unwrap_or_default()));
            let line = self.read_stdin_line();
            let value = match line {
                Some(v) if !v.is_empty() => v,
                _ => default.map(str::to_string).ok_or_else(|| self.missing(key))?,
            };
            if let Some(err) = validate(&value) {
                anyhow::bail!("{label}: {err}");
            }
            return Ok(value);
        }
        loop {
            let value = if self.raw { self.read_raw(label, default, hidden)? } else { self.read_cooked(label, default, hidden)? };
            match validate(&value) {
                Some(err) => self.fail(&err),
                None => {
                    self.answered(label, if hidden { "••••••" } else { &value });
                    return Ok(value);
                }
            }
        }
    }

    fn answered(&self, label: &str, value: &str) {
        let shown = if value.is_empty() { "(blank)" } else { value };
        self.emit(&format!("  {} {} {}\n", self.paint("hover", "✓"), self.paint("text", label), self.paint("crest", shown)));
    }

    fn prompt_prefix(&self, label: &str, default: Option<&str>, hidden: bool) -> String {
        let def = match default {
            Some(d) if !d.is_empty() && !hidden => format!(" {}", self.paint("mid", &format!("({d})"))),
            _ => String::new(),
        };
        format!("  {} {}{} {} ", self.paint("lit", "?"), self.bold("crest", label), def, self.paint("lit", "›"))
    }

    fn read_raw(&mut self, label: &str, default: Option<&str>, hidden: bool) -> anyhow::Result<String> {
        let prefix = self.prompt_prefix(label, default, hidden);
        let mut buf = String::new();
        loop {
            let shown = if hidden { "•".repeat(buf.chars().count()) } else { buf.clone() };
            self.emit(&format!("\r\x1b[2K{prefix}{}", self.paint("crest", &shown)));
            let Ok(Event::Key(key)) = event::read() else { continue };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if is_ctrl_c(&key) {
                self.cancel();
            }
            match key.code {
                KeyCode::Enter => {
                    self.emit("\r\x1b[2K");
                    if buf.is_empty() {
                        return Ok(default.unwrap_or("").to_string());
                    }
                    return Ok(buf);
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => buf.clear(),
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) && buf.len() < 4096 => buf.push(c),
                KeyCode::Esc => {}
                _ => {}
            }
        }
    }

    fn read_cooked(&mut self, label: &str, default: Option<&str>, hidden: bool) -> anyhow::Result<String> {
        let prefix = self.prompt_prefix(label, default, hidden);
        self.emit(&prefix);
        if hidden {
            let was = terminal::enable_raw_mode().is_ok();
            self.raw = was;
            let result = self.read_raw(label, default, true);
            if was {
                let _ = terminal::disable_raw_mode();
                self.raw = false;
            }
            return result;
        }
        let line = self.read_stdin_line().ok_or(Cancelled)?;
        Ok(if line.is_empty() { default.unwrap_or("").to_string() } else { line })
    }

    pub fn choose(&mut self, key: &str, label: &str, options: &[Choice], default: &str) -> anyhow::Result<String> {
        let pick = |value: &str| options.iter().find(|o| o.value == value || o.label.eq_ignore_ascii_case(value)).cloned();
        if let Some(value) = self.answer(key) {
            let choice = pick(&value).ok_or_else(|| anyhow::anyhow!("--{key} must be one of: {}", options.iter().map(|o| o.value.as_str()).collect::<Vec<_>>().join(", ")))?;
            self.answered(label, &choice.label);
            return Ok(choice.value);
        }
        if self.yes || !self.interactive {
            if self.yes {
                let choice = pick(default).ok_or_else(|| self.missing(key))?;
                self.answered(label, &choice.label);
                return Ok(choice.value);
            }
            self.emit(&format!("? {label}\n"));
            for (index, o) in options.iter().enumerate() {
                self.emit(&format!("  {}) {}{}\n", index + 1, o.label, if o.hint.is_empty() { String::new() } else { format!("  ({})", o.hint) }));
            }
            self.emit(&format!("choice [{default}]: "));
            let line = self.read_stdin_line().unwrap_or_default();
            let line = line.trim();
            if line.is_empty() {
                return pick(default).map(|c| c.value).ok_or_else(|| self.missing(key));
            }
            if let Ok(n) = line.parse::<usize>() {
                if let Some(o) = n.checked_sub(1).and_then(|i| options.get(i)) {
                    return Ok(o.value.clone());
                }
            }
            return pick(line).map(|c| c.value).ok_or_else(|| anyhow::anyhow!("{label}: unknown choice {line}"));
        }
        let mut index = options.iter().position(|o| o.value == default).unwrap_or(0);
        if !self.raw {
            for (i, o) in options.iter().enumerate() {
                self.emit(&format!("  {}) {}{}\n", i + 1, o.label, if o.hint.is_empty() { String::new() } else { format!("  {}", self.paint("mid", &o.hint)) }));
            }
            loop {
                self.emit(&format!("{}", self.prompt_prefix(label, Some(&(index + 1).to_string()), false)));
                let line = self.read_stdin_line().ok_or(Cancelled)?;
                let line = line.trim();
                if line.is_empty() {
                    return Ok(options[index].value.clone());
                }
                if let Some(o) = line.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).and_then(|i| options.get(i)) {
                    return Ok(o.value.clone());
                }
                if let Some(o) = pick(line) {
                    return Ok(o.value);
                }
                self.fail("Pick a number from the list");
                index = index.min(options.len().saturating_sub(1));
            }
        }
        let width = options.iter().map(|o| o.label.chars().count()).max().unwrap_or(10) + 2;
        self.emit(&format!("  {} {}\n", self.paint("lit", "?"), self.bold("crest", label)));
        self.emit("\x1b[?25l");
        let mut drawn = 0usize;
        loop {
            if drawn > 0 {
                self.emit(&format!("\x1b[{drawn}A\r\x1b[J"));
            }
            for (i, o) in options.iter().enumerate() {
                let pad = " ".repeat(width.saturating_sub(o.label.chars().count()));
                if i == index {
                    self.emit(&format!("  {} {}{pad}{}\n", self.paint("lit", "›"), self.bold("crest", &o.label), self.paint("hover", &o.hint)));
                } else {
                    self.emit(&format!("    {}{pad}{}\n", self.paint("text", &o.label), self.paint("mid", &o.hint)));
                }
            }
            self.emit(&format!("  {}\n", self.paint("dim", "↑/↓ to move, Enter to select")));
            drawn = options.len() + 1;
            let Ok(Event::Key(key)) = event::read() else { continue };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if is_ctrl_c(&key) {
                self.cancel();
            }
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => index = if index == 0 { options.len() - 1 } else { index - 1 },
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => index = (index + 1) % options.len(),
                KeyCode::Char(c) if c.is_ascii_digit() => {
                    if let Some(i) = c.to_digit(10).and_then(|d| (d as usize).checked_sub(1)) {
                        if i < options.len() {
                            index = i;
                        }
                    }
                }
                KeyCode::Enter => {
                    self.emit(&format!("\x1b[{}A\r\x1b[J\x1b[?25h", drawn + 1));
                    self.answered(label, &options[index].label);
                    return Ok(options[index].value.clone());
                }
                _ => {}
            }
        }
    }

    pub fn confirm(&mut self, key: &str, label: &str, default: bool) -> anyhow::Result<bool> {
        let parse = |v: &str| match v.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" | "true" | "1" => Some(true),
            "n" | "no" | "false" | "0" => Some(false),
            _ => None,
        };
        if let Some(value) = self.answer(key) {
            let yes = parse(&value).ok_or_else(|| anyhow::anyhow!("--{key} must be yes or no"))?;
            self.answered(label, if yes { "yes" } else { "no" });
            return Ok(yes);
        }
        if self.yes || !self.interactive {
            if !self.yes {
                self.emit(&format!("? {label} [{}]: ", if default { "Y/n" } else { "y/N" }));
                if let Some(v) = self.read_stdin_line().and_then(|l| parse(&l)) {
                    return Ok(v);
                }
            }
            self.answered(label, if default { "yes" } else { "no" });
            return Ok(default);
        }
        let hint = if default { "Y/n" } else { "y/N" };
        if !self.raw {
            loop {
                self.emit(&format!("{}", self.prompt_prefix(&format!("{label} [{hint}]"), None, false)));
                let line = self.read_stdin_line().ok_or(Cancelled)?;
                if line.trim().is_empty() {
                    return Ok(default);
                }
                if let Some(v) = parse(&line) {
                    return Ok(v);
                }
            }
        }
        self.emit(&format!("{}", self.prompt_prefix(&format!("{label} [{hint}]"), None, false)));
        loop {
            let Ok(Event::Key(key)) = event::read() else { continue };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if is_ctrl_c(&key) {
                self.cancel();
            }
            let answer = match key.code {
                KeyCode::Enter => Some(default),
                KeyCode::Char('y') | KeyCode::Char('Y') => Some(true),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => Some(false),
                _ => None,
            };
            if let Some(answer) = answer {
                self.emit("\r\x1b[2K");
                self.answered(label, if answer { "yes" } else { "no" });
                return Ok(answer);
            }
        }
    }

    pub fn wait_enter(&mut self, label: &str) {
        if !self.full || !self.raw {
            return;
        }
        self.emit(&format!("  {}", self.paint("mid", label)));
        loop {
            match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press && (key.code == KeyCode::Enter || key.code == KeyCode::Esc || is_ctrl_c(&key) || key.code == KeyCode::Char('q')) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        self.close();
    }
}

fn is_ctrl_c(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('d'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wordmark_is_six_even_rows() {
        let rows = wordmark();
        assert_eq!(rows.len(), 6);
        let width = rows[0].chars().count();
        assert!(rows.iter().all(|r| r.chars().count() == width));
        assert!(width < 70);
        assert_eq!(to_256((168, 85, 247)), 135);
    }
}
