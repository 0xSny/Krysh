// Measures how long the heavy vault / key operations take. Until they run off the GUI thread,
// each of these numbers is a window freeze.
//
//   krysh_ui_ops_bench

#include "krysh/core/uuid.hpp"
#include "krysh/crypto/crypto_engine.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"
#include "krysh/storage/vault_store.hpp"

#include <QElapsedTimer>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <string>

namespace {

double time_ms(const std::function<void()>& fn) {
    QElapsedTimer t;
    t.start();
    fn();
    return static_cast<double>(t.nsecsElapsed()) / 1e6;
}

}  // namespace

int main() {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("krysh_ui_ops_bench_" + krysh::generate_uuid_v7());
    const auto kdf = krysh::crypto::KdfParams::interactive();  // what the Windows client uses

    std::printf("Krysh blocking-operation benchmark (interactive Argon2id)\n");
    std::unique_ptr<krysh::storage::VaultStore> store;
    std::printf("%-34s %8.1f ms\n", "create vault", time_ms([&] {
                    auto r = krysh::storage::VaultStore::create(dir, "BenchPass#1", kdf);
                    store = std::move(r->store);
                }));
    store.reset();
    std::printf("%-34s %8.1f ms\n", "unlock with password", time_ms([&] {
                    store = std::move(*krysh::storage::VaultStore::open(dir, "BenchPass#1"));
                }));
    std::printf("%-34s %8.1f ms\n", "prepare master password change", time_ms([&] {
                    (void)store->prepare_master_password_change("BenchPass#1", "BenchPass#2", kdf);
                }));
    std::printf("%-34s %8.1f ms\n", "cloud prelogin auth derivation", time_ms([&] {
                    krysh::crypto::PreloginParams p;
                    p.vault_id = store->vault_id();
                    p.salt = store->header().salt;
                    p.kdf_params = store->header().kdf_params;
                    (void)krysh::crypto::derive_sync_auth_hash_from_prelogin("BenchPass#1", p);
                }));
    for (auto [name, type, pass] : {std::tuple{"ssh keygen ed25519", krysh::model::SshKeyType::Ed25519, ""},
                                    std::tuple{"ssh keygen ed25519 + passphrase", krysh::model::SshKeyType::Ed25519, "pp"},
                                    std::tuple{"ssh keygen rsa-2048", krysh::model::SshKeyType::Rsa, ""}}) {
        std::printf("%-34s %8.1f ms\n", name, time_ms([&] {
                        (void)krysh::ssh::generate_ssh_keypair(type, pass, "bench", 2048);
                    }));
    }
    store.reset();
    std::error_code ec;
    fs::remove_all(dir, ec);
    return 0;
}
