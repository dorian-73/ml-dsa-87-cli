pub mod generate;
pub mod sign;
pub mod verify;

use std::path::PathBuf;

pub use self::generate::generate_keypair;
pub use self::sign::sign;
pub use self::verify::verify;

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
