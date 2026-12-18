use std::fs;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::anyhow;
use anyhow::bail;
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, Verifier, VerifyingKey};

use crate::commands::dsa::calc_signature_path;

pub fn verify(
    signature_path: Option<PathBuf>,
    message_path: PathBuf,
    public_path: PathBuf,
) -> anyhow::Result<()> {
    let signature_path = calc_signature_path(signature_path, message_path.clone());

    let public_bytes =
        fs::read(&public_path).with_context(|| format!("reading '{}'", public_path.display()))?;
    let encoded_public = EncodedVerifyingKey::<MlDsa87>::try_from(public_bytes.as_slice())
        .map_err(|_| anyhow!("invalid ML-DSA-87 public-key length"))?;
    let verifying_key = VerifyingKey::<MlDsa87>::decode(&encoded_public);

    let message_bytes =
        fs::read(&message_path).with_context(|| format!("reading '{}'", message_path.display()))?;
    let signature_bytes = fs::read(&signature_path)
        .with_context(|| format!("reading '{}'", signature_path.display()))?;
    let sig = Signature::<MlDsa87>::try_from(signature_bytes.as_slice())
        .map_err(|_| anyhow!("invalid signature encoding"))?;

    if verifying_key.verify(&message_bytes, &sig).is_ok() {
        println!("Signature is valid.");
    } else {
        bail!("signature is invalid.");
    }

    Ok(())
}
