use crate::account::Account;
use crate::error::Result;
use base64::Engine;
use neuxdb::ColumnType;
use neuxdb::Database;
const ACCOUNTS_TABLE: &str = "accounts";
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
        let enabled = row[5].to_string().parse::<bool>().unwrap_or(false);
        let encrypted_secret_key = base64::engine::general_purpose::STANDARD
            .decode(&enc_key_b64)
            .map_err(|e| crate::error::Error::DecryptionFailed(e.to_string()))?;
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
