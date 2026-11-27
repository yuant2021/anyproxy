use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Parser;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use anyproxy::control::{self, ControlConfig};
use anyproxy::node::{Node, NodeConfig};

/// Egress proxy for anycast networks.
#[derive(Parser)]
#[command(version, about)]
enum Cli {
    /// Run the control plane (port-block allocation API).
    Control {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run an egress node (SOCKS5/HTTP proxy).
    Node {
        #[arg(short, long)]
        config: PathBuf,
    },
}

fn load<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    match Cli::parse() {
        Cli::Control { config } => {
            let cfg: ControlConfig = load(&config)?;
            let listener = TcpListener::bind(cfg.listen).await.with_context(|| format!("binding {}", cfg.listen))?;
            control::serve(cfg, listener, shutdown_signal()).await
        }
        Cli::Node { config } => {
            let cfg: NodeConfig = load(&config)?;
            Node::bind(cfg).await?.run(shutdown_signal()).await
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
