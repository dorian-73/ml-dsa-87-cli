mod commands;
use anyhow::{Ok, Result};
use clap::{Parser, Subcommand};

use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ml-dsa-87-cli", about = "Minimal ML-DSA-87 CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a signing seed and its corresponding public key
    GenerateKeypair {
        #[arg(long, short, default_value = "secret.age")]
        secret: PathBuf,
        #[arg(long, short, default_value = "public.key")]
        public: PathBuf,
    },
    /// Sign a message  file,
    Sign {
        #[arg(long, default_value = "secret.age")]
        secret: PathBuf,
        #[arg(long, short)]
        message: PathBuf,
        #[arg(long)]
        signature: Option<PathBuf>,
    },
    /// Verify a signature against a message file
    Verify {
        #[arg(long, short, default_value = "public.key")]
        public: PathBuf,
        #[arg(long, short)]
        message: PathBuf,
        #[arg(long, short)]
        signature: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::GenerateKeypair {
            secret: secret_path,
            public: public_path,
        } => commands::dsa::generate_keypair(secret_path, public_path)?,

        Command::Sign {
            secret: secret_path,
            message: message_path,
            signature: signature_path,
        } => commands::dsa::sign(signature_path, message_path, secret_path)?,

        Command::Verify {
            public: public_path,
            message: message_path,
            signature: signature_path,
        } => commands::dsa::verify(signature_path, message_path, public_path)?,
    }

    Ok(())
}
