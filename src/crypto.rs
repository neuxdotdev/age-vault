use crate::error::{Error, Result};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use secrecy::SecretString;
pub fn derive_kek(master_password: &str, salt_bytes: &[u8]) -> Result<SecretString> {
    let salt = SaltString::encode_b64(salt_bytes).map_err(|e| Error::Kdf(e.to_string()))?;
    let argon2 = Argon2::default();
    let password_hash = argon2
        .hash_password(master_password.as_bytes(), &salt)
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(SecretString::from(password_hash.to_string()))
}
pub fn encrypt_secret_key(secret_key: &str, kek: &str) -> Result<Vec<u8>> {
    age_crypto::encrypt_with_passphrase(secret_key.as_bytes(), kek)
        .map(|data| data.to_vec())
        .map_err(Into::into)
}
pub fn decrypt_secret_key(encrypted: &[u8], kek: &str) -> Result<String> {
    let plain = age_crypto::decrypt_with_passphrase(encrypted, kek)?;
    String::from_utf8(plain).map_err(|e| Error::DecryptionFailed(e.to_string()))
}
