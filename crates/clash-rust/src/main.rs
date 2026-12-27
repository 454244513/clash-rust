use clap::Parser;
use clash_rust::cli::{Cli, Command};
use clash_rust::run_with_shutdown;
use clash_rust_core::{Config, ConfigError, LogLevel, Router};
use std::path::Path;

fn load_validated_config(path: &Path) -> Result<(Config, Router), ConfigError> {
    let config = Config::from_file(path)?;
    let router = Router::from_config(&config)?;
    Ok((config, router))
}

fn run_check(path: &Path) -> i32 {
    match load_validated_config(path) {
        Ok((config, _router)) => {
            println!("config OK");
            println!("proxies: {}", config.proxies.len());
            println!("rules: {}", config.rules.len());
            println!("SOCKS: {}:{}", config.bind_address, config.socks_port);
            println!("HTTP: {}:{}", config.bind_address, config.port);
            0
        }
        Err(error) => {
            eprintln!("error: {error}");
            2
        }
    }
}

fn init_logging(level: LogLevel) {
    let filter = match level {
        LogLevel::Error => tracing::level_filters::LevelFilter::ERROR,
        LogLevel::Warn => tracing::level_filters::LevelFilter::WARN,
        LogLevel::Info => tracing::level_filters::LevelFilter::INFO,
        LogLevel::Debug => tracing::level_filters::LevelFilter::DEBUG,
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(filter)
        .with_target(false)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn run_proxy(path: &Path) -> i32 {
    let config = match load_validated_config(path) {
        Ok((config, _router)) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return 2;
        }
    };
    init_logging(config.log_level);

    match run_with_shutdown(config, shutdown_signal()).await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("error: runtime: {error}");
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Check { config } => run_check(&config),
        Command::Run { config } => run_proxy(&config).await,
    };
    if code != 0 {
        std::process::exit(code);
    }
}
