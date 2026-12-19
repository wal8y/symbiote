mod ai_choice;
mod commands;
mod config_file;
mod discover;
mod paths;
mod procs;
mod service;
mod state;
mod takeover;
mod tui;
mod wizard;

use std::collections::{BTreeMap, BTreeSet};

pub const HELP: &str = "symbiote <command>

  setup        Interactive setup: discover, connect AI or MCP, create the admin, inject
               --yes               accept defaults for anything not answered
               --plain             no full-screen mode or colours
               --dry-run           show what would change, change nothing
               --answers FILE      read answers from a JSON object
               --upstream URL      the backend to protect (--no-backend for none)
               --service-name N    name for that backend
               --provider ID       openai | anthropic | gemini | deepseek | xai | ollama | custom |
                                   claude-code | codex | gemini-cli | mcp | skip
               --model M --base-url URL   (API key: SYMBIOTE_AI_API_KEY or --api-key)
               --agent-binary PATH  the claude / codex / gemini executable for an agent provider
               --email E --name N  administrator (password: generated, or SYMBIOTE_ADMIN_PASSWORD)
               --console-port P --proxy-port P --console-host 127.0.0.1|0.0.0.0
               --takeover | --no-takeover   apply the port takeover (asks when omitted)
               --service | --no-service     install the boot service (asks when omitted)
               --no-start          write config and the admin, do not start Symbiote
               --ports P1,P2       only probe these local ports (--no-scan skips discovery)
  key          Issue a new one-time dashboard link (--ttl MINUTES, --host NAME, --email E)
  status       Show what is running and what Symbiote changed
  start        Start Symbiote in the background
  stop         Stop it
  up | run     Run Symbiote in the foreground (used by services)
  inject       Apply the saved port takeover (--dry-run, --yes)
  uninject     Undo the port takeover and other changes (--dry-run, --yes, --all)
  service      install | uninstall the boot service (--dry-run, --yes)
  mcp          Serve the MCP protocol on stdio
  node         Run a remote host agent
  health       Exit 0 when the local console answers (container health checks)
  version      Print the version";

const VALUE_FLAGS: &[&str] = &[
    "answers", "ttl", "host", "email", "upstream", "service-name", "provider", "model", "base-url", "api-key", "name", "password", "console-port", "proxy-port", "console-host", "purpose",
    "project", "public-host", "ports", "url", "agent-binary",
];

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub values: BTreeMap<String, String>,
    pub flags: BTreeSet<String>,
    pub positional: Vec<String>,
}

impl Args {
    pub fn parse(argv: &[String]) -> anyhow::Result<Self> {
        let mut out = Args::default();
        let mut iter = argv.iter();
        while let Some(arg) = iter.next() {
            if let Some(flag) = arg.strip_prefix("--") {
                match flag.split_once('=') {
                    Some((k, v)) => {
                        out.values.insert(k.to_string(), v.to_string());
                    }
                    None if VALUE_FLAGS.contains(&flag) => {
                        let value = iter.next().ok_or_else(|| anyhow::anyhow!("--{flag} needs a value"))?;
                        out.values.insert(flag.to_string(), value.clone());
                    }
                    None => {
                        out.flags.insert(flag.to_string());
                    }
                }
            } else if arg == "-y" {
                out.flags.insert("yes".into());
            } else {
                out.positional.push(arg.clone());
            }
        }
        Ok(out)
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
}

pub fn is_cli_command(command: Option<&str>) -> bool {
    matches!(command, Some("setup" | "status" | "start" | "stop" | "inject" | "uninject" | "service" | "help" | "--help" | "-h" | "version" | "--version" | "-V" | "health"))
}

pub async fn dispatch(command: &str, argv: &[String]) -> anyhow::Result<()> {
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    let args = Args::parse(argv)?;
    match command {
        "help" | "--help" | "-h" => {
            println!("{HELP}");
            Ok(())
        }
        "version" | "--version" | "-V" => {
            println!("symbiote {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "health" => commands::health(args).await,
        "setup" => wizard::run(args).await,
        "status" => commands::status(args).await,
        "start" => commands::start(args).await,
        "stop" => commands::stop(args).await,
        "inject" => commands::inject(args).await,
        "uninject" => commands::uninject(args).await,
        "service" => commands::service(args).await,
        other => anyhow::bail!("unknown command {other}\n\n{HELP}"),
    }
}

pub fn report(err: &anyhow::Error) -> i32 {
    if err.downcast_ref::<tui::Cancelled>().is_some() {
        eprintln!("\nCancelled. Nothing further was changed.");
        return 130;
    }
    eprintln!("symbiote: {err:#}");
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_and_values_are_parsed() {
        let argv: Vec<String> = ["--yes", "--upstream", "http://127.0.0.1:3000", "--provider=ollama", "-y", "install", "--no-takeover"].iter().map(|s| s.to_string()).collect();
        let args = Args::parse(&argv).unwrap();
        assert!(args.flag("yes") && args.flag("no-takeover"));
        assert_eq!(args.value("upstream"), Some("http://127.0.0.1:3000"));
        assert_eq!(args.value("provider"), Some("ollama"));
        assert_eq!(args.positional, ["install"]);
        assert!(Args::parse(&["--email".to_string()]).is_err());
    }
}
