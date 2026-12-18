use std::{
    fs,
    io::{self, Read},
    iter,
    path::PathBuf,
};

use age::{DecryptError, secrecy::SecretString};
use anyhow::Context;
use anyhow::anyhow;
use ml_dsa::{MlDsa87, Seed, Signer, SigningKey};

use crate::commands::dsa::calc_signature_path;

fn prompt_decryption_password() -> io::Result<String> {
    return rpassword::prompt_password("Password for secret key decryption: ");
}

fn decrypt_bytes(encrypted_bytes: Vec<u8>, password: String) -> Result<Vec<u8>, DecryptError> {
    let decryptor = age::Decryptor::new(encrypted_bytes.as_slice())?;
    let identity = age::scrypt::Identity::new(SecretString::from(password));
    let mut reader = decryptor.decrypt(iter::once(&identity as &dyn age::Identity))?;
    let mut secret_bytes = Vec::new();
    reader.read_to_end(&mut secret_bytes)?;

    return Ok(secret_bytes);
}

pub fn sign(
    signature_path: Option<PathBuf>,
    message_path: PathBuf,
    secret_path: PathBuf,
) -> anyhow::Result<()> {
    let signature_path = calc_signature_path(signature_path, message_path.clone());

    let secret_encrypted_bytes =
        fs::read(&secret_path).context(format!("reading '{}'", secret_path.display()))?;
    let password = prompt_decryption_password().context("requesting password")?;
    let secret_bytes =
        decrypt_bytes(secret_encrypted_bytes, password).context("decrypting secret")?;

    let seed = Seed::try_from(secret_bytes.as_slice())
        .map_err(|_| anyhow!("secret seed must be exactly 32 bytes"))?;
    let signing_key = SigningKey::<MlDsa87>::from_seed(&seed);

    let message_bytes =
        fs::read(&message_path).with_context(|| format!("reading '{}'", message_path.display()))?;
    let sig = signing_key
        .try_sign(&message_bytes)
        .map_err(|_| anyhow!("signing failed"))?;

    fs::write(&signature_path, sig.encode().as_slice())
        .with_context(|| format!("writing {}", signature_path.display()))?;
    println!("Wrote signature to '{}'.", signature_path.display());

    Ok(())
}
