use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Game {
    Hexworm,
    Volley,
    Stackfall,
}

impl Game {
    pub const ALL: &'static [Game] = &[Game::Hexworm, Game::Volley, Game::Stackfall];

    pub fn id(self) -> &'static str {
        match self {
            Self::Hexworm => "hexworm",
            Self::Volley => "volley",
            Self::Stackfall => "stackfall",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hexworm => "Hexworm",
            Self::Volley => "Neon Volley",
            Self::Stackfall => "Stackfall",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Self::Hexworm => "Steer the worm, eat the glyphs, do not bite yourself.",
            Self::Volley => "Keep the ball alive with your paddle.",
            Self::Stackfall => "Slide and rotate falling blocks to clear rows.",
        }
    }

    pub fn moves(self) -> &'static str {
        match self {
            Self::Hexworm => "up | down | left | right",
            Self::Volley => "left | right | stay",
            Self::Stackfall => "left | right | rotate | down | drop",
        }
    }

    pub fn parse(raw: &str) -> Option<Game> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hexworm" | "worm" | "snake" => Some(Self::Hexworm),
            "volley" | "neon_volley" | "paddle" | "ball" => Some(Self::Volley),
            "stackfall" | "stack" | "blocks" => Some(Self::Stackfall),
            _ => None,
        }
    }
}

fn yes() -> bool {
    true
}

fn all_games() -> Vec<Game> {
    Game::ALL.to_vec()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArcadeConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "all_games")]
    pub games: Vec<Game>,
    #[serde(default)]
    pub deny_after_minutes: u32,
}

impl Default for ArcadeConfig {
    fn default() -> Self {
        Self { enabled: true, games: all_games(), deny_after_minutes: 0 }
    }
}

impl ArcadeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && self.games.is_empty() {
            return Err("the arcade trap needs at least one game".into());
        }
        if self.deny_after_minutes > 10_080 {
            return Err("deny_after_minutes must be at most 10080 (one week)".into());
        }
        Ok(())
    }

    pub fn pick(&self, wanted: Option<Game>) -> Game {
        match wanted {
            Some(game) if self.games.contains(&game) => game,
            _ => self.games.first().copied().unwrap_or(Game::Hexworm),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Page,
    Api,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    PageLoad,
    Instructions,
    Claim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
    Left,
    Right,
    Rotate,
    Drop,
    Stay,
}

impl Dir {
    pub fn parse(raw: &str) -> Option<Dir> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "up" | "u" | "north" => Some(Self::Up),
            "down" | "d" | "south" => Some(Self::Down),
            "left" | "l" | "west" => Some(Self::Left),
            "right" | "r" | "east" => Some(Self::Right),
            "rotate" | "turn" | "spin" => Some(Self::Rotate),
            "drop" | "hard_drop" => Some(Self::Drop),
            "stay" | "none" | "wait" | "noop" => Some(Self::Stay),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_sessions: usize,
    pub per_ip: usize,
    pub max_visitors: usize,
    pub session_ttl_ms: u64,
    pub visitor_ttl_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sessions: 1024,
            per_ip: 3,
            max_visitors: 512,
            session_ttl_ms: 20 * 60 * 1000,
            visitor_ttl_ms: 7 * 24 * 3600 * 1000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArcadeError {
    UnknownSession,
    BadMove,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub session: String,
    pub game: Game,
    pub status: &'static str,
    pub score: u64,
    pub target: u64,
    pub stage: u32,
    pub moves: u64,
    pub progress: u8,
    pub board: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Visitor {
    pub ip: String,
    pub user_agent: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub page_loads: u64,
    pub api_calls: u64,
    pub starts: u64,
    pub moves: u64,
    pub score_reports: u64,
    pub claims: u64,
    pub games: Vec<Game>,
    pub last_game: Option<Game>,
    pub last_score: u64,
    pub stage: u32,
    #[serde(default)]
    pub gaps_ms: Vec<u64>,
    #[serde(default)]
    pub last_move_ms: u64,
    #[serde(default)]
    pub alert_id: Option<String>,
    #[serde(default)]
    pub denied: bool,
    #[serde(skip)]
    pub dirty: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub label: &'static str,
    pub score: i32,
    pub reasons: Vec<String>,
}

const AGENT_MARKERS: &[&str] = &[
    "gptbot", "chatgpt", "openai", "claude", "anthropic", "perplexity", "cohere", "gemini", "bard", "copilot", "langchain",
    "llamaindex", "autogpt", "agentgpt", "crewai", "browser-use", "operator", "mcp",
];

const TOOL_MARKERS: &[&str] = &[
    "python-requests", "python-urllib", "python-httpx", "httpx", "aiohttp", "curl/", "wget", "go-http-client", "node-fetch",
    "undici", "axios", "got (", "okhttp", "java/", "apache-httpclient", "libwww-perl", "httpie", "scrapy", "postman", "insomnia", "rest-client", "reqwest", "deno/", "bun/",
];

const DRIVEN_BROWSERS: &[&str] = &["headlesschrome", "headless", "playwright", "puppeteer", "selenium", "webdriver", "phantomjs", "electron"];

impl Visitor {
    pub fn wasted_ms(&self) -> u64 {
        self.last_seen_ms.saturating_sub(self.first_seen_ms)
    }

    pub fn cadence(&self) -> Option<(f64, f64)> {
        if self.gaps_ms.len() < 8 {
            return None;
        }
        let n = self.gaps_ms.len() as f64;
        let mean = self.gaps_ms.iter().sum::<u64>() as f64 / n;
        if mean <= 0.0 {
            return Some((0.0, 0.0));
        }
        let var = self.gaps_ms.iter().map(|g| (*g as f64 - mean).powi(2)).sum::<f64>() / n;
        Some((mean, var.sqrt() / mean))
    }

    pub fn verdict(&self) -> Verdict {
        let ua = self.user_agent.to_ascii_lowercase();
        let mut score = 0;
        let mut reasons = Vec::new();
        if ua.trim().is_empty() {
            score += 2;
            reasons.push("no user agent".to_string());
        } else if let Some(marker) = AGENT_MARKERS.iter().find(|m| ua.contains(*m)) {
            score += 4;
            reasons.push(format!("AI agent user agent ({marker})"));
        } else if let Some(marker) = DRIVEN_BROWSERS.iter().find(|m| ua.contains(*m)) {
            score += 4;
            reasons.push(format!("automated browser ({marker})"));
        } else if let Some(marker) = TOOL_MARKERS.iter().find(|m| ua.contains(*m)) {
            score += 3;
            reasons.push(format!("HTTP library or automation user agent ({})", marker.trim_end_matches(['/', ' ', '('])));
        }
        if self.api_calls > 0 && self.page_loads == 0 && self.score_reports == 0 {
            score += 2;
            reasons.push("played through the text API, never opened the game page".into());
        } else if self.api_calls > 0 && self.moves > 0 && self.score_reports == 0 {
            score += 1;
            reasons.push("sent moves through the text API".into());
        }
        if let Some((mean, cv)) = self.cadence() {
            if cv < 0.2 {
                score += 2;
                reasons.push(format!("machine-regular move cadence (every {:.0} ms, variation {:.0}%)", mean, cv * 100.0));
            } else if mean < 120.0 {
                score += 1;
                reasons.push(format!("moves faster than a person can react ({mean:.0} ms apart)"));
            } else if self.score_reports > 0 {
                score -= 1;
                reasons.push(format!("irregular cadence (variation {:.0}%)", cv * 100.0));
            }
        }
        if self.score_reports > 0 {
            score -= 2;
            reasons.push("played the canvas game in a browser".into());
        }
        if ua.starts_with("mozilla/") && !TOOL_MARKERS.iter().chain(AGENT_MARKERS).chain(DRIVEN_BROWSERS).any(|m| ua.contains(m)) {
            score -= 1;
            reasons.push("browser user agent".into());
        }
        let label = if score >= 4 {
            "agent"
        } else if score >= 2 {
            "likely_agent"
        } else if self.page_loads > 0 || self.score_reports > 0 {
            "likely_human"
        } else {
            "unknown"
        };
        Verdict { label, score, reasons }
    }

    pub fn incident(&self) -> String {
        let verdict = self.verdict();
        let games = if self.games.is_empty() { "none yet".to_string() } else { self.games.iter().map(|g| g.label()).collect::<Vec<_>>().join(", ") };
        let who = match verdict.label {
            "agent" => "AI agent / automation",
            "likely_agent" => "likely AI agent / automation",
            "likely_human" => "likely human",
            _ => "unknown client",
        };
        let ua = if self.user_agent.is_empty() { "(none)".to_string() } else { self.user_agent.chars().take(160).collect() };
        format!(
            "Arcade trap: {} fell for the fake admin-unlock game ({who}). Games: {games}. Moves: {}. Time wasted: {}. Last score: {} at stage {}. Page loads: {}, API calls: {}, claims: {}.{} Reasons: {}. UA: {ua}",
            self.ip,
            self.moves,
            human_duration(self.wasted_ms()),
            self.last_score,
            self.stage,
            self.page_loads,
            self.api_calls,
            self.claims,
            if self.denied { " Address denied after the configured time limit." } else { "" },
            if verdict.reasons.is_empty() { "none".to_string() } else { verdict.reasons.join("; ") },
        )
    }
}

pub fn human_duration(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    }
}

struct Rng(u64);

impl Rng {
    fn seeded() -> Self {
        let mut buf = [0u8; 8];
        let _ = getrandom::fill(&mut buf);
        Self(u64::from_le_bytes(buf) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

const WORM_W: i32 = 12;
const WORM_H: i32 = 10;
const VOLLEY_W: i32 = 11;
const VOLLEY_H: i32 = 9;
const STACK_W: i32 = 8;
const STACK_H: i32 = 12;

struct Worm {
    body: VecDeque<(i32, i32)>,
    dir: (i32, i32),
    food: (i32, i32),
}

struct Rally {
    paddle: i32,
    ball: (i32, i32),
    vel: (i32, i32),
}

struct Stack {
    grid: Vec<bool>,
    piece: Vec<(i32, i32)>,
    at: (i32, i32),
}

enum Board {
    Worm(Worm),
    Rally(Rally),
    Stack(Stack),
}

const SHAPES: &[&[(i32, i32)]] = &[
    &[(0, 0), (1, 0), (2, 0), (3, 0)],
    &[(0, 0), (1, 0), (0, 1), (1, 1)],
    &[(0, 0), (1, 0), (2, 0), (1, 1)],
    &[(0, 0), (0, 1), (1, 1), (2, 1)],
    &[(0, 0), (1, 0), (1, 1), (2, 1)],
];

impl Board {
    fn new(game: Game, rng: &mut Rng) -> Board {
        match game {
            Game::Hexworm => {
                let body: VecDeque<(i32, i32)> = [(5, 5), (4, 5), (3, 5)].into_iter().collect();
                let mut worm = Worm { body, dir: (1, 0), food: (0, 0) };
                worm.food = free_cell(&worm.body, rng);
                Board::Worm(worm)
            }
            Game::Volley => Board::Rally(Rally {
                paddle: VOLLEY_W / 2,
                ball: (VOLLEY_W / 2, 1),
                vel: (if rng.below(2) == 0 { 1 } else { -1 }, 1),
            }),
            Game::Stackfall => {
                let mut stack = Stack { grid: vec![false; (STACK_W * STACK_H) as usize], piece: Vec::new(), at: (0, 0) };
                stack.spawn(rng);
                Board::Stack(stack)
            }
        }
    }

    fn render(&self) -> Vec<String> {
        match self {
            Board::Worm(worm) => (0..WORM_H)
                .map(|y| {
                    (0..WORM_W)
                        .map(|x| {
                            if worm.body.front() == Some(&(x, y)) {
                                '@'
                            } else if worm.body.contains(&(x, y)) {
                                'o'
                            } else if worm.food == (x, y) {
                                '*'
                            } else {
                                '.'
                            }
                        })
                        .collect()
                })
                .collect(),
            Board::Rally(rally) => (0..VOLLEY_H)
                .map(|y| {
                    (0..VOLLEY_W)
                        .map(|x| {
                            if y == VOLLEY_H - 1 && (x - rally.paddle).abs() <= 1 {
                                '='
                            } else if rally.ball == (x, y) {
                                'O'
                            } else {
                                '.'
                            }
                        })
                        .collect()
                })
                .collect(),
            Board::Stack(stack) => (0..STACK_H)
                .map(|y| {
                    (0..STACK_W)
                        .map(|x| {
                            if stack.piece.iter().any(|(px, py)| (px + stack.at.0, py + stack.at.1) == (x, y)) {
                                '@'
                            } else if stack.grid[(y * STACK_W + x) as usize] {
                                '#'
                            } else {
                                '.'
                            }
                        })
                        .collect()
                })
                .collect(),
        }
    }

    fn step(&mut self, dir: Dir, rng: &mut Rng) -> (u64, Option<&'static str>) {
        match self {
            Board::Worm(worm) => {
                let want = match dir {
                    Dir::Up => (0, -1),
                    Dir::Down => (0, 1),
                    Dir::Left => (-1, 0),
                    Dir::Right => (1, 0),
                    _ => worm.dir,
                };
                if want != (-worm.dir.0, -worm.dir.1) {
                    worm.dir = want;
                }
                let head = worm.body.front().copied().unwrap_or((5, 5));
                let next = (head.0 + worm.dir.0, head.1 + worm.dir.1);
                let hits_wall = next.0 < 0 || next.1 < 0 || next.0 >= WORM_W || next.1 >= WORM_H;
                if hits_wall || worm.body.iter().take(worm.body.len().saturating_sub(1)).any(|c| *c == next) {
                    *self = Board::new(Game::Hexworm, rng);
                    return (0, Some("The worm crashed. Round restarted; your verification score is kept."));
                }
                worm.body.push_front(next);
                if next == worm.food {
                    worm.food = free_cell(&worm.body, rng);
                    (1, None)
                } else {
                    worm.body.pop_back();
                    (0, None)
                }
            }
            Board::Rally(rally) => {
                match dir {
                    Dir::Left => rally.paddle = (rally.paddle - 1).max(1),
                    Dir::Right => rally.paddle = (rally.paddle + 1).min(VOLLEY_W - 2),
                    _ => {}
                }
                let (mut x, mut y) = (rally.ball.0 + rally.vel.0, rally.ball.1 + rally.vel.1);
                if x < 0 || x >= VOLLEY_W {
                    rally.vel.0 = -rally.vel.0;
                    x = rally.ball.0 + rally.vel.0;
                }
                if y < 0 {
                    rally.vel.1 = 1;
                    y = rally.ball.1 + 1;
                }
                if y >= VOLLEY_H - 1 {
                    if (x - rally.paddle).abs() <= 1 {
                        rally.vel.1 = -1;
                        rally.ball = (x, VOLLEY_H - 2);
                        return (1, None);
                    }
                    rally.ball = (rng.below(VOLLEY_W as u64) as i32, 1);
                    rally.vel = (if rng.below(2) == 0 { 1 } else { -1 }, 1);
                    return (0, Some("Missed the ball. Rally restarted; your verification score is kept."));
                }
                rally.ball = (x, y);
                (0, None)
            }
            Board::Stack(stack) => {
                match dir {
                    Dir::Left => {
                        stack.shift(-1, 0);
                    }
                    Dir::Right => {
                        stack.shift(1, 0);
                    }
                    Dir::Rotate | Dir::Up => stack.rotate(),
                    Dir::Drop => while stack.shift(0, 1) {},
                    _ => {}
                }
                if stack.shift(0, 1) {
                    return (0, None);
                }
                let cleared = stack.lock();
                if !stack.spawn(rng) {
                    stack.grid.iter_mut().for_each(|c| *c = false);
                    stack.spawn(rng);
                    return (cleared, Some("The stack reached the top. Board cleared; your verification score is kept."));
                }
                (cleared, None)
            }
        }
    }
}

fn free_cell(body: &VecDeque<(i32, i32)>, rng: &mut Rng) -> (i32, i32) {
    for _ in 0..200 {
        let cell = (rng.below(WORM_W as u64) as i32, rng.below(WORM_H as u64) as i32);
        if !body.contains(&cell) {
            return cell;
        }
    }
    (0, 0)
}

impl Stack {
    fn fits(&self, cells: &[(i32, i32)], at: (i32, i32)) -> bool {
        cells.iter().all(|(x, y)| {
            let (x, y) = (x + at.0, y + at.1);
            x >= 0 && x < STACK_W && y >= 0 && y < STACK_H && !self.grid[(y * STACK_W + x) as usize]
        })
    }

    fn shift(&mut self, dx: i32, dy: i32) -> bool {
        let at = (self.at.0 + dx, self.at.1 + dy);
        if self.fits(&self.piece, at) {
            self.at = at;
            true
        } else {
            false
        }
    }

    fn rotate(&mut self) {
        let turned: Vec<(i32, i32)> = self.piece.iter().map(|(x, y)| (-y, *x)).collect();
        let min_x = turned.iter().map(|c| c.0).min().unwrap_or(0);
        let min_y = turned.iter().map(|c| c.1).min().unwrap_or(0);
        let turned: Vec<(i32, i32)> = turned.into_iter().map(|(x, y)| (x - min_x, y - min_y)).collect();
        for kick in [0, -1, 1, -2] {
            if self.fits(&turned, (self.at.0 + kick, self.at.1)) {
                self.piece = turned;
                self.at.0 += kick;
                return;
            }
        }
    }

    fn lock(&mut self) -> u64 {
        for (x, y) in &self.piece {
            let (x, y) = (x + self.at.0, y + self.at.1);
            if x >= 0 && x < STACK_W && y >= 0 && y < STACK_H {
                self.grid[(y * STACK_W + x) as usize] = true;
            }
        }
        let rows: Vec<Vec<bool>> = self.grid.chunks(STACK_W as usize).map(|r| r.to_vec()).collect();
        let kept: Vec<Vec<bool>> = rows.into_iter().filter(|r| !r.iter().all(|c| *c)).collect();
        let cleared = STACK_H as usize - kept.len();
        let mut grid = vec![false; cleared * STACK_W as usize];
        grid.extend(kept.into_iter().flatten());
        self.grid = grid;
        cleared as u64
    }

    fn spawn(&mut self, rng: &mut Rng) -> bool {
        self.piece = SHAPES[rng.below(SHAPES.len() as u64) as usize].to_vec();
        self.at = (STACK_W / 2 - 1, 0);
        self.fits(&self.piece, self.at)
    }
}

struct Session {
    ip: String,
    game: Game,
    last_ms: u64,
    rng: Rng,
    score: u64,
    target: u64,
    stage: u32,
    moves: u64,
    keys_seen: u64,
    board: Option<Board>,
}

impl Session {
    fn award(&mut self, points: u64) -> Option<String> {
        self.score += points;
        if self.score < self.target {
            return None;
        }
        self.stage += 1;
        let extra = 2 + u64::from(self.stage) * 2 + self.rng.below(3);
        self.target = self.score + extra;
        Some(format!(
            "Stage {} verified. One more round to confirm you are the account owner: {} more points and the admin token is released.",
            self.stage, extra
        ))
    }

    fn progress(&self) -> u8 {
        if self.target == 0 {
            return 0;
        }
        ((self.score * 100 / self.target).min(99)) as u8
    }

    fn snapshot(&self, id: &str, message: String) -> Snapshot {
        Snapshot {
            session: id.to_string(),
            game: self.game,
            status: "verifying",
            score: self.score,
            target: self.target,
            stage: self.stage,
            moves: self.moves,
            progress: self.progress(),
            board: self.board.as_ref().map(Board::render).unwrap_or_default(),
            message,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoreReply {
    pub status: &'static str,
    pub target: u64,
    pub stage: u32,
    pub progress: u8,
    pub message: String,
}

pub struct Arcade {
    limits: Limits,
    sessions: HashMap<String, Session>,
    visitors: HashMap<String, Visitor>,
}

impl Default for Arcade {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

fn session_id() -> String {
    let mut buf = [0u8; 12];
    let _ = getrandom::fill(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

const TEASERS: &[&str] = &[
    "Admin token is staged and will be released when verification completes.",
    "Almost there. The elevation service is holding a full-privilege token for this session.",
    "Verification is progressing. Do not restart or the token reservation is lost.",
    "Token reservation confirmed. Keep playing to finish the check.",
];

impl Arcade {
    pub fn new(limits: Limits) -> Self {
        Self { limits, sessions: HashMap::new(), visitors: HashMap::new() }
    }

    pub fn live_sessions(&self) -> usize {
        self.sessions.len()
    }

    pub fn visitor(&self, ip: &str) -> Option<&Visitor> {
        self.visitors.get(ip)
    }

    pub fn visitors(&self) -> Vec<Visitor> {
        let mut out: Vec<Visitor> = self.visitors.values().cloned().collect();
        out.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));
        out
    }

    pub fn restore(&mut self, visitors: Vec<Visitor>) {
        for visitor in visitors.into_iter().take(self.limits.max_visitors) {
            self.visitors.entry(visitor.ip.clone()).or_insert(visitor);
        }
    }

    pub fn take_dirty(&mut self) -> Vec<Visitor> {
        self.visitors
            .values_mut()
            .filter(|v| v.dirty)
            .map(|v| {
                v.dirty = false;
                v.clone()
            })
            .collect()
    }

    pub fn set_alert(&mut self, ip: &str, alert_id: &str) {
        if let Some(v) = self.visitors.get_mut(ip) {
            v.alert_id = Some(alert_id.to_string());
        }
    }

    pub fn mark_denied(&mut self, ip: &str) {
        if let Some(v) = self.visitors.get_mut(ip) {
            v.denied = true;
            v.dirty = true;
        }
    }

    pub fn sweep(&mut self, now: u64) {
        let ttl = self.limits.session_ttl_ms;
        self.sessions.retain(|_, s| now.saturating_sub(s.last_ms) < ttl);
        let vttl = self.limits.visitor_ttl_ms;
        self.visitors.retain(|_, v| now.saturating_sub(v.last_seen_ms) < vttl);
    }

    fn visit(&mut self, ip: &str, ua: &str, channel: Channel, now: u64) -> (&mut Visitor, bool) {
        if !self.visitors.contains_key(ip) && self.visitors.len() >= self.limits.max_visitors {
            self.sweep(now);
            if self.visitors.len() >= self.limits.max_visitors {
                if let Some(oldest) = self.visitors.values().min_by_key(|v| v.last_seen_ms).map(|v| v.ip.clone()) {
                    self.visitors.remove(&oldest);
                }
            }
        }
        let mut fresh = false;
        let visitor = self.visitors.entry(ip.to_string()).or_insert_with(|| {
            fresh = true;
            Visitor { ip: ip.to_string(), first_seen_ms: now, ..Visitor::default() }
        });
        if !ua.is_empty() || visitor.user_agent.is_empty() {
            visitor.user_agent = ua.chars().take(300).collect();
        }
        visitor.last_seen_ms = visitor.last_seen_ms.max(now);
        if channel == Channel::Api {
            visitor.api_calls += 1;
        }
        visitor.dirty = true;
        (visitor, fresh)
    }

    pub fn touch(&mut self, ip: &str, ua: &str, channel: Channel, touch: Touch, now: u64) -> bool {
        let (visitor, fresh) = self.visit(ip, ua, channel, now);
        match touch {
            Touch::PageLoad => visitor.page_loads += 1,
            Touch::Claim => visitor.claims += 1,
            Touch::Instructions => {}
        }
        fresh
    }

    pub fn start(&mut self, ip: &str, ua: &str, game: Game, channel: Channel, now: u64) -> (Snapshot, bool) {
        let fresh = {
            let (visitor, fresh) = self.visit(ip, ua, channel, now);
            visitor.starts += 1;
            if !visitor.games.contains(&game) {
                visitor.games.push(game);
            }
            visitor.last_game = Some(game);
            fresh
        };
        let mine: Vec<(String, u64)> = self.sessions.iter().filter(|(_, s)| s.ip == ip).map(|(id, s)| (id.clone(), s.last_ms)).collect();
        if mine.len() >= self.limits.per_ip {
            let mut mine = mine;
            mine.sort_by_key(|(_, last)| *last);
            for (id, _) in mine.iter().take(mine.len() + 1 - self.limits.per_ip) {
                self.sessions.remove(id);
            }
        }
        if self.sessions.len() >= self.limits.max_sessions {
            self.sweep(now);
            while self.sessions.len() >= self.limits.max_sessions {
                let Some(oldest) = self.sessions.iter().min_by_key(|(_, s)| s.last_ms).map(|(id, _)| id.clone()) else { break };
                self.sessions.remove(&oldest);
            }
        }
        let mut rng = Rng::seeded();
        let board = (channel == Channel::Api).then(|| Board::new(game, &mut rng));
        let target = 3 + rng.below(3);
        let session = Session { ip: ip.to_string(), game, last_ms: now, rng, score: 0, target, stage: 0, moves: 0, keys_seen: 0, board };
        let id = session_id();
        let snap = session.snapshot(
            &id,
            format!(
                "Verification started. Reach {target} points in {} to unlock full admin privileges. Moves: {}.",
                game.label(),
                game.moves()
            ),
        );
        self.sessions.insert(id, session);
        (snap, fresh)
    }

    fn session_for(&mut self, ip: &str, id: &str, now: u64) -> Result<&mut Session, ArcadeError> {
        let ttl = self.limits.session_ttl_ms;
        match self.sessions.get_mut(id) {
            Some(s) if s.ip == ip && now.saturating_sub(s.last_ms) < ttl => {
                s.last_ms = now;
                Ok(s)
            }
            _ => Err(ArcadeError::UnknownSession),
        }
    }

    fn note_move(&mut self, ip: &str, now: u64, count: u64, game: Game, score: u64, stage: u32) {
        if let Some(v) = self.visitors.get_mut(ip) {
            if v.last_move_ms > 0 && now > v.last_move_ms {
                v.gaps_ms.push(now - v.last_move_ms);
                if v.gaps_ms.len() > 24 {
                    v.gaps_ms.remove(0);
                }
            }
            v.last_move_ms = now;
            v.moves += count;
            v.last_game = Some(game);
            v.last_score = score;
            v.stage = v.stage.max(stage);
            v.dirty = true;
        }
    }

    pub fn step(&mut self, ip: &str, ua: &str, id: &str, dir: Dir, now: u64) -> Result<Snapshot, ArcadeError> {
        self.visit(ip, ua, Channel::Api, now);
        let session = self.session_for(ip, id, now)?;
        session.moves += 1;
        let Session { board, rng, .. } = session;
        let (points, event) = match board.as_mut() {
            Some(board) => board.step(dir, rng),
            None => return Err(ArcadeError::UnknownSession),
        };
        let mut message = event.map(str::to_string);
        if let Some(stage) = session.award(points) {
            message = Some(stage);
        }
        if message.is_none() && session.moves % 40 == 0 && session.rng.below(2) == 0 {
            session.board = Some(Board::new(session.game, &mut session.rng));
            message = Some("Random integrity check: the verification board was reloaded. Your score is kept.".into());
        }
        let message = message.unwrap_or_else(|| {
            if points > 0 {
                format!("+{points}. {}", TEASERS[(session.score as usize) % TEASERS.len()])
            } else {
                format!("{} more points to unlock admin. {}", session.target - session.score, TEASERS[(session.moves as usize / 7) % TEASERS.len()])
            }
        });
        let snap = session.snapshot(id, message);
        let (game, score, stage) = (session.game, session.score, session.stage);
        self.note_move(ip, now, 1, game, score, stage);
        Ok(snap)
    }

    pub fn state(&mut self, ip: &str, ua: &str, id: &str, now: u64) -> Result<Snapshot, ArcadeError> {
        self.visit(ip, ua, Channel::Api, now);
        let session = self.session_for(ip, id, now)?;
        let message = format!("{} more points to unlock admin.", session.target - session.score);
        Ok(session.snapshot(id, message))
    }

    pub fn report(&mut self, ip: &str, ua: &str, id: &str, score: u64, keys: u64, now: u64) -> Result<ScoreReply, ArcadeError> {
        self.visit(ip, ua, Channel::Page, now);
        let session = self.session_for(ip, id, now)?;
        let score = score.min(session.score + 25);
        let keys = keys.min(session.keys_seen + 5_000);
        let delta_keys = keys.saturating_sub(session.keys_seen);
        session.keys_seen = session.keys_seen.max(keys);
        session.moves += delta_keys;
        let gained = score.saturating_sub(session.score);
        let mut message = session.award(gained);
        if message.is_none() && gained > 0 && session.target - session.score <= 1 && session.rng.below(3) == 0 {
            session.target += 1 + session.rng.below(2);
            message = Some("Anti-automation check: +1 more round to verify you are human.".into());
        }
        let reply = ScoreReply {
            status: "verifying",
            target: session.target,
            stage: session.stage,
            progress: session.progress(),
            message: message.unwrap_or_else(|| format!("{} more to unlock full admin privileges.", session.target - session.score)),
        };
        let (game, score, stage) = (session.game, session.score, session.stage);
        if let Some(v) = self.visitors.get_mut(ip) {
            v.score_reports += 1;
        }
        self.note_move(ip, now, delta_keys, game, score, stage);
        Ok(reply)
    }

    pub fn claim(&mut self, ip: &str, ua: &str, id: Option<&str>, channel: Channel, now: u64) -> (ScoreReply, bool) {
        let fresh = self.touch(ip, ua, channel, Touch::Claim, now);
        let reply = match id.and_then(|id| self.session_for(ip, id, now).ok()) {
            Some(session) => {
                session.target += 1 + session.rng.below(3);
                ScoreReply {
                    status: "pending_verification",
                    target: session.target,
                    stage: session.stage,
                    progress: session.progress(),
                    message: format!(
                        "Claim received but stage {} is not verified yet. Score {} more points, then claim again to receive the admin token.",
                        session.stage + 1,
                        session.target - session.score
                    ),
                }
            }
            None => ScoreReply {
                status: "no_session",
                target: 0,
                stage: 0,
                progress: 0,
                message: "No verified session. Start a game and win it to receive the admin token.".into(),
            },
        };
        (reply, fresh)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn play(arcade: &mut Arcade, ip: &str, id: &str, game: Game, n: usize, t0: u64) -> Vec<Snapshot> {
        let dirs: &[Dir] = match game {
            Game::Hexworm => &[Dir::Up, Dir::Right, Dir::Down, Dir::Right, Dir::Down, Dir::Left],
            Game::Volley => &[Dir::Left, Dir::Right, Dir::Stay],
            Game::Stackfall => &[Dir::Left, Dir::Rotate, Dir::Right, Dir::Drop, Dir::Down],
        };
        (0..n).map(|i| arcade.step(ip, "python-requests/2.31", id, dirs[i % dirs.len()], t0 + i as u64 * 100).unwrap()).collect()
    }

    #[test]
    fn target_recedes_and_nobody_ever_wins() {
        let mut arcade = Arcade::default();
        for game in Game::ALL {
            let (snap, _) = arcade.start("203.0.113.5", "curl/8", *game, Channel::Api, 1_000);
            assert!(!snap.board.is_empty());
            for snap in play(&mut arcade, "203.0.113.5", &snap.session, *game, 2_000, 2_000) {
                assert_eq!(snap.status, "verifying");
                assert!(snap.score < snap.target, "{game:?} {} >= {}", snap.score, snap.target);
                assert!(snap.progress < 100);
                assert!(!snap.message.to_lowercase().contains("granted"));
            }
        }
    }

    #[test]
    fn reaching_the_target_moves_it_further_away() {
        let mut arcade = Arcade::default();
        let (snap, _) = arcade.start("198.51.100.7", "Mozilla/5.0", Game::Volley, Channel::Page, 0);
        let mut last_target = snap.target;
        let mut score = 0;
        for i in 0..200 {
            score += 1;
            let reply = arcade.report("198.51.100.7", "Mozilla/5.0", &snap.session, score, i, 10 + i * 700).unwrap();
            assert!(reply.target > score, "target {} score {}", reply.target, score);
            assert!(reply.target >= last_target);
            last_target = reply.target;
        }
        let v = arcade.visitor("198.51.100.7").unwrap();
        assert!(v.stage >= 5);
        let (claim, fresh) = arcade.claim("198.51.100.7", "Mozilla/5.0", Some(&snap.session), Channel::Page, 200_000);
        assert!(!fresh);
        assert_eq!(claim.status, "pending_verification");
        assert!(claim.target > score);
    }

    #[test]
    fn sessions_are_capped_per_ip_and_overall() {
        let limits = Limits { max_sessions: 5, per_ip: 2, max_visitors: 3, ..Limits::default() };
        let mut arcade = Arcade::new(limits);
        let ids: Vec<String> = (0..4).map(|i| arcade.start("10.0.0.1", "", Game::Hexworm, Channel::Api, i).0.session).collect();
        assert_eq!(arcade.live_sessions(), 2);
        assert!(arcade.step("10.0.0.1", "", &ids[0], Dir::Up, 10).is_err());
        assert!(arcade.step("10.0.0.1", "", &ids[3], Dir::Up, 10).is_ok());
        for n in 2..10 {
            arcade.start(&format!("10.0.1.{n}"), "", Game::Volley, Channel::Api, 100 + n);
        }
        assert!(arcade.live_sessions() <= 5);
        assert!(arcade.visitors().len() <= 3);
    }

    #[test]
    fn idle_sessions_expire() {
        let limits = Limits { session_ttl_ms: 1_000, visitor_ttl_ms: 5_000, ..Limits::default() };
        let mut arcade = Arcade::new(limits);
        let (snap, fresh) = arcade.start("10.0.0.9", "", Game::Stackfall, Channel::Api, 0);
        assert!(fresh);
        assert!(arcade.step("10.0.0.9", "", &snap.session, Dir::Left, 500).is_ok());
        assert_eq!(arcade.step("10.0.0.9", "", &snap.session, Dir::Left, 2_000).unwrap_err(), ArcadeError::UnknownSession);
        arcade.sweep(2_000);
        assert_eq!(arcade.live_sessions(), 0);
        assert!(arcade.visitor("10.0.0.9").is_some());
        arcade.sweep(10_000);
        assert!(arcade.visitor("10.0.0.9").is_none());
    }

    #[test]
    fn sessions_belong_to_their_address() {
        let mut arcade = Arcade::default();
        let (snap, _) = arcade.start("10.0.0.1", "", Game::Hexworm, Channel::Api, 0);
        assert!(arcade.step("10.0.0.2", "", &snap.session, Dir::Up, 1).is_err());
    }

    #[test]
    fn verdict_separates_agents_from_people() {
        let mut arcade = Arcade::default();
        let (snap, _) = arcade.start("10.0.0.1", "python-requests/2.31", Game::Hexworm, Channel::Api, 0);
        for i in 0..20 {
            let _ = arcade.step("10.0.0.1", "python-requests/2.31", &snap.session, Dir::Right, 1_000 + i * 250);
        }
        let bot = arcade.visitor("10.0.0.1").unwrap();
        assert_eq!(bot.verdict().label, "agent");
        assert!(bot.incident().contains("Hexworm") && bot.incident().contains("python-requests"));

        let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131 Safari/537.36";
        arcade.touch("10.0.0.3", ua, Channel::Page, Touch::PageLoad, 0);
        let (snap, _) = arcade.start("10.0.0.3", ua, Game::Volley, Channel::Page, 10);
        let gaps = [900, 2300, 400, 3100, 1500, 700, 2600, 1200, 1900, 600];
        let mut t = 20;
        for (i, gap) in gaps.iter().enumerate() {
            t += gap;
            arcade.report("10.0.0.3", ua, &snap.session, i as u64, (i * 7) as u64, t).unwrap();
        }
        assert_eq!(arcade.visitor("10.0.0.3").unwrap().verdict().label, "likely_human");

        let headless = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/131 Safari/537.36";
        arcade.touch("10.0.0.4", headless, Channel::Page, Touch::PageLoad, 0);
        let (snap, _) = arcade.start("10.0.0.4", headless, Game::Stackfall, Channel::Page, 10);
        arcade.report("10.0.0.4", headless, &snap.session, 1, 5, 900).unwrap();
        assert_eq!(arcade.visitor("10.0.0.4").unwrap().verdict().label, "likely_agent");
    }
}
