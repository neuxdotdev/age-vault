use crate::account::Account;
use crate::error::{Error, Result};
use base64::Engine;
use neuxdb::ColumnType;
use neuxdb::Database;
const ACCOUNTS_TABLE: &str = "accounts";
const METADATA_TABLE: &str = "_metadata";
pub fn init_accounts_table(db: &mut Database) -> Result<()> {
    if db.list_tables().contains(&ACCOUNTS_TABLE.to_string()) {
        return Ok(());
    }
    db.create_table(
        ACCOUNTS_TABLE,
        vec![
            ("id", ColumnType::Text),
            ("name", ColumnType::Text),
            ("role", ColumnType::Text),
            ("public_key", ColumnType::Text),
            ("encrypted_secret_key", ColumnType::Text),
            ("enabled", ColumnType::Bool),
        ],
    )?;
    Ok(())
}
pub fn save_account(db: &mut Database, account: &Account) -> Result<()> {
    let enc_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(&account.encrypted_secret_key);
    let role_str = serde_json::to_string(&account.role)?;
    let row = vec![
        account.id.clone().into(),
        account.name.clone().into(),
        role_str.into(),
        account.public_key.clone().into(),
        enc_key_b64.into(),
        account.enabled.into(),
    ];
    db.insert(ACCOUNTS_TABLE, row)?;
    db.commit()?;
    Ok(())
}
pub fn load_accounts(db: &Database) -> Result<Vec<Account>> {
    let rows = db.select(ACCOUNTS_TABLE, None, None)?;
    let mut accounts = Vec::new();
    for row in rows {
        let id = row[0].to_string();
        let name = row[1].to_string();
        let role: crate::account::Role = serde_json::from_str(&row[2].to_string())?;
        let public_key = row[3].to_string();
        let enc_key_b64 = row[4].to_string();
        let enabled = row[5].to_string().parse::<bool>().map_err(|e| {
            Error::DecryptionFailed(format!("Invalid bool for account {}: {}", id, e))
        })?;
        let encrypted_secret_key = base64::engine::general_purpose::STANDARD
            .decode(&enc_key_b64)
            .map_err(|e| Error::DecryptionFailed(e.to_string()))?;
        accounts.push(Account {
            id,
            name,
            role,
            public_key,
            encrypted_secret_key,
            enabled,
        });
    }
    Ok(accounts)
}
pub fn init_metadata_table(db: &mut Database) -> Result<()> {
    if db.list_tables().contains(&METADATA_TABLE.to_string()) {
        return Ok(());
    }
    db.create_table(
        METADATA_TABLE,
        vec![("key", ColumnType::Text), ("value", ColumnType::Text)],
    )?;
    Ok(())
}
pub fn save_metadata_salt(db: &mut Database, salt: &[u8]) -> Result<()> {
    let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
    let row = vec!["salt".into(), salt_b64.into()];
    db.insert(METADATA_TABLE, row)?;
    Ok(())
}
pub fn load_metadata_salt(db: &Database) -> Result<Vec<u8>> {
    let rows = db.select(
        METADATA_TABLE,
        None,
        Some(&|row| row[0].to_string() == "salt"),
    )?;
    if rows.is_empty() {
        return Err(Error::DecryptionFailed(
            "Salt metadata not found in vault".into(),
        ));
    }
    let salt_b64 = rows[0][1].to_string();
    let salt = base64::engine::general_purpose::STANDARD
        .decode(salt_b64)
        .map_err(|e| Error::DecryptionFailed(format!("Invalid salt base64: {}", e)))?;
    Ok(salt)
}
