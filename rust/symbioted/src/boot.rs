use std::io::{IsTerminal, Write};
use std::thread;
use std::time::Duration;

const MARK: &[&str] = &[
    r" ____                  _     _       _      ",
    r"/ ___| _   _ _ __ ___ | |__ (_) ___ | |_ ___ ",
    r"\___ \| | | | '_ ` _ \| '_ \| |/ _ \| __/ _ \",
    r" ___) | |_| | | | | | | |_) | | (_) | ||  __/",
    r"|____/ \__, |_| |_| |_|_.__/|_|\___/ \__\___|",
    r"       |___/                                 ",
    r"        S Y M B I O T E",
    r"        living in the host",
];

pub fn play(console_url: &str, proxy_url: &str) {
    let frames = frames();
    let mut err = std::io::stderr();
    if err.is_terminal() {
        for frame in &frames {
            let _ = write!(err, "\x1b[2J\x1b[H{frame}");
            let _ = err.flush();
            thread::sleep(Duration::from_millis(45));
        }
    } else if let Some(last) = frames.last() {
        let _ = writeln!(err, "{last}");
    }
    let _ = writeln!(err, "\nsymbiote console  {console_url}");
    let _ = writeln!(err, "symbiote proxy    {proxy_url}");
}

fn frames() -> Vec<String> {
    let mut frames = Vec::new();
    let mut built = String::new();
    for (index, line) in MARK.iter().enumerate() {
        if index > 0 {
            built.push('\n');
        }
        built.push_str(line);
        frames.push(built.clone());
    }
    frames
}
