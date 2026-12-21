pub(crate) mod cli;
pub(crate) mod control;
pub(crate) mod logs;

use anyhow::Result;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use x25519_dalek::{PublicKey, StaticSecret};
fn secret(text: &str) -> Result<StaticSecret> {
    let bytes: [u8; 32] = B64
        .decode(text)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32-byte key"))?;
    Ok(StaticSecret::from(bytes))
}
pub fn keypair(input: Option<&str>) -> Result<()> {
    let k = if let Some(text) = input {
        secret(text)?
    } else {
        let mut raw = [0; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| anyhow::anyhow!("RNG unavailable"))?;
        StaticSecret::from(raw)
    };
    println!(
        "Private key: {}\nPublic key: {}",
        B64.encode(k.as_bytes()),
        B64.encode(PublicKey::from(&k).as_bytes())
    );
    Ok(())
}
