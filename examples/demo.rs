//! Example Demo

use age_vault::{Role, Vault};
use std::error::Error;
use std::path::PathBuf;
fn main() -> Result<(), Box<dyn Error>> {
    let vault_path = PathBuf::from("demo_vault.ndbx");
    let master_password = "demo_super_secret_password";
    println!("Creating vault at {}", vault_path.display());
    let mut vault = Vault::create(&vault_path, master_password)?;
    println!("Adding accounts...");
    let alice = vault.add_account("alice", Role::User)?;
    println!("Added alice: public key {}", alice.public_key);
    let bob = vault.add_account("bob", Role::Admin)?;
    println!("Added bob: public key {}", bob.public_key);
    vault.add_account("carol", Role::Custom("auditor".into()))?;
    let accounts = vault.list_accounts()?;
    println!("\nAccounts in vault:");
    for acc in &accounts {
        println!(
            " - {} (role: {:?}, enabled: {})",
            acc.name, acc.role, acc.enabled
        );
    }
    let secret_message = b"Meet at midnight under the old oak tree.";
    println!("\nEncrypting message for alice and bob...");
    let ciphertext = vault.encrypt_for(&["alice", "bob"], secret_message)?;
    println!("Ciphertext size: {} bytes", ciphertext.len());
    let decrypted_alice = vault.decrypt_with("alice", &ciphertext)?;
    println!(
        "Alice decrypted: {}",
        String::from_utf8_lossy(&decrypted_alice)
    );
    let decrypted_bob = vault.decrypt_with("bob", &ciphertext)?;
    println!("Bob decrypted: {}", String::from_utf8_lossy(&decrypted_bob));
    match vault.decrypt_with("carol", &ciphertext) {
        Ok(_) => println!("Carol unexpectedly decrypted the message!"),
        Err(e) => println!("Carol cannot decrypt: {}", e),
    }
    println!("\nRemoving alice...");
    vault.remove_account("alice")?;
    let remaining = vault.list_accounts()?;
    println!(
        "Remaining accounts: {:?}",
        remaining.iter().map(|a| &a.name).collect::<Vec<_>>()
    );
    std::fs::remove_file(&vault_path)?;
    println!("Demo completed successfully.");
    Ok(())
}
