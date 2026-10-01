extern crate secp256k1;

use secp256k1::{Keypair, PublicKey, SecretKey};

fn main() -> Result<(), getrandom::Error> {
    // First option:
    let keypair = Keypair::random()?;
    let (seckey, pubkey) = (keypair.secret_key(), keypair.public_key());

    assert_eq!(pubkey, PublicKey::from_secret_key(&seckey));

    // Second option:
    let seckey = SecretKey::random()?;
    let _pubkey = PublicKey::from_secret_key(&seckey);
    Ok(())
}
