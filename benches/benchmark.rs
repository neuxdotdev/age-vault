//! Benchmark Check

use age_vault::{Role, Vault};
use criterion::{Criterion, criterion_group, criterion_main};
use std::env;
use std::fs;
use std::hint::black_box;
use uuid::Uuid;
fn temp_db_path() -> String {
    let mut dir = env::temp_dir();
    dir.push(format!("bench_vault_{}.ndbx", Uuid::new_v4()));
    dir.to_string_lossy().into_owned()
}
fn vault_benchmark(c: &mut Criterion) {
    let path = temp_db_path();
    let master_pw = "bench_password123";
    let mut vault = Vault::create(&path, master_pw).expect("create vault for bench");
    vault.add_account("bench_user", Role::User).unwrap();
    c.bench_function("encrypt 1KB", |b| {
        let plaintext = vec![0x41; 1024];
        b.iter(|| {
            vault
                .encrypt_for(&["bench_user"], black_box(&plaintext))
                .unwrap()
        })
    });
    c.bench_function("decrypt 1KB", |b| {
        let plaintext = vec![0x41; 1024];
        let ciphertext = vault.encrypt_for(&["bench_user"], &plaintext).unwrap();
        b.iter(|| {
            vault
                .decrypt_with("bench_user", black_box(&ciphertext))
                .unwrap()
        })
    });
    fs::remove_file(&path).ok();
}
criterion_group!(benches, vault_benchmark);
criterion_main!(benches);
