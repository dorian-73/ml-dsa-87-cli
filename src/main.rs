use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ml_dsa::{
    EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa87, Seed, Signature, Signer,
    SigningKey, Verifier, VerifyingKey,
};
use std::{fs, path::PathBuf};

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
        #[arg(long, short, default_value = "secret.seed")]
        secret: PathBuf,
        #[arg(long, short, default_value = "public.key")]
        public: PathBuf,
    },
    /// Sign a message file
    Sign {
        #[arg(long, default_value = "secret.seed")]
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

fn calc_signature_path(signature_path: Option<PathBuf>, message_path: PathBuf) -> PathBuf {
    match signature_path {
        Some(value) => value,
        None => {
            let mut path = message_path;
            path.add_extension("sig");
            return path;
        }
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::GenerateKeypair {
            secret: secret_path,
            public: public_path,
        } => {
            let signing_key = SigningKey::<MlDsa87>::generate();
            let verifying_key = signing_key.verifying_key();

            fs::write(&secret_path, signing_key.to_bytes().as_slice())
                .with_context(|| format!("writing '{}'", secret_path.display()))?;
            fs::write(&public_path, verifying_key.encode().as_slice())
                .with_context(|| format!("writing '{}'", public_path.display()))?;

            println!(
                "Wrote secret seed to '{}' and public key to '{}'.",
                secret_path.display(),
                public_path.display()
            );
        }

        Command::Sign {
            secret: secret_path,
            message: message_path,
            signature: signature_path,
        } => {
            let signature = calc_signature_path(signature_path, message_path.clone());

            let secret_bytes = fs::read(&secret_path)
                .with_context(|| format!("reading '{}'", secret_path.display()))?;
            let seed = Seed::try_from(secret_bytes.as_slice())
                .map_err(|_| anyhow!("secret seed must be exactly 32 bytes"))?;
            let signing_key = SigningKey::<MlDsa87>::from_seed(&seed);

            let message_bytes = fs::read(&message_path)
                .with_context(|| format!("reading '{}'", message_path.display()))?;
            let sig = signing_key
                .try_sign(&message_bytes)
                .map_err(|_| anyhow!("signing failed"))?;

            fs::write(&signature, sig.encode().as_slice())
                .with_context(|| format!("writing {}", signature.display()))?;
            println!("Wrote signature to '{}'.", signature.display());
        }

        Command::Verify {
            public: public_path,
            message: message_path,
            signature: signature_path,
        } => {
            let signature_path = calc_signature_path(signature_path, message_path.clone());

            let public_bytes = fs::read(&public_path)
                .with_context(|| format!("reading '{}'", public_path.display()))?;
            let encoded_public = EncodedVerifyingKey::<MlDsa87>::try_from(public_bytes.as_slice())
                .map_err(|_| anyhow!("invalid ML-DSA-87 public-key length"))?;
            let verifying_key = VerifyingKey::<MlDsa87>::decode(&encoded_public);

            let message_bytes = fs::read(&message_path)
                .with_context(|| format!("reading '{}'", message_path.display()))?;
            let signature_bytes = fs::read(&signature_path)
                .with_context(|| format!("reading '{}'", signature_path.display()))?;
            let sig = Signature::<MlDsa87>::try_from(signature_bytes.as_slice())
                .map_err(|_| anyhow!("invalid signature encoding"))?;

            if verifying_key.verify(&message_bytes, &sig).is_ok() {
                println!("Signature is valid.");
            } else {
                bail!("signature is invalid.");
            }
        }
    }

    Ok(())
}
