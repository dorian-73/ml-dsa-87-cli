use age::secrecy::SecretString;
use anyhow::Context;
use ml_dsa::Generate;
use ml_dsa::KeyExport;
use ml_dsa::Keypair;
use ml_dsa::MlDsa87;
use ml_dsa::SigningKey;
use std::fs;
use std::io;
use std::io::Write;
use std::path::PathBuf;

fn prompt_encryption_password() -> io::Result<String> {
    for _ in 0..3 {
        let pass = rpassword::prompt_password("Password for symmetric encryption on secret key: ")?;
        let confirm = rpassword::prompt_password("Confirm: ")?;

        if pass != confirm {
            println!("Passwords do not match. Try again.");
            continue;
        } else {
            return io::Result::Ok(pass);
        }
    }

    return Err(io::Error::new(
        io::ErrorKind::Other,
        "too much password input attempts",
    ));
}

pub fn generate_keypair(secret_path: PathBuf, public_path: PathBuf) -> anyhow::Result<()> {
    let signing_key = SigningKey::<MlDsa87>::generate();
    let verifying_key = signing_key.verifying_key();

    let password = prompt_encryption_password().context("requesting password")?;
    let encryptor = age::Encryptor::with_user_passphrase(SecretString::from(password));
    let mut writer = encryptor
        .wrap_output(Vec::new())
        .context("creating encryptor")?;
    writer
        .write_all(signing_key.to_bytes().as_slice())
        .context("writing secret to encryptor")?;

    fs::write(
        &secret_path,
        writer.finish().context("finishing encryption")?,
    )
    .context(format!("writing '{}'", secret_path.display()))?;
    //fs::write(&secret_path, signing_key.to_bytes().as_slice())
    //    .with_context(|| format!("writing '{}'", secret_path.display()))?;
    fs::write(&public_path, verifying_key.encode().as_slice())
        .with_context(|| format!("writing '{}'", public_path.display()))?;

    println!(
        "Wrote secret seed to '{}' and public key to '{}'.",
        secret_path.display(),
        public_path.display()
    );

    Ok(())
}
