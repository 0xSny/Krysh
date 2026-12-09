#ifndef KRYSH_C_API_H
#define KRYSH_C_API_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && !defined(KRYSH_STATIC)
  #if defined(KRYSH_BUILDING_SHARED)
    #define KRYSH_API __declspec(dllexport)
  #else
    #define KRYSH_API __declspec(dllimport)
  #endif
#elif defined(__GNUC__) || defined(__clang__)
  #define KRYSH_API __attribute__((visibility("default")))
#else
  #define KRYSH_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct krysh_vault krysh_vault_t;
typedef struct krysh_terminal krysh_terminal_t;

typedef enum krysh_status {
    KRYSH_OK = 0,
    KRYSH_ERR_INVALID_ARGUMENT = 1,
    KRYSH_ERR_CRYPTO_INIT = 2,
    KRYSH_ERR_CRYPTO_AUTH = 3,
    KRYSH_ERR_CRYPTO_KDF = 4,
    KRYSH_ERR_STORAGE_IO = 5,
    KRYSH_ERR_STORAGE_CORRUPTED = 6,
    KRYSH_ERR_NOT_FOUND = 7,
    KRYSH_ERR_ALREADY_EXISTS = 8,
    KRYSH_ERR_UNSUPPORTED_SCHEMA = 9,
    KRYSH_ERR_SYNC_CONFLICT = 10,
    KRYSH_ERR_SERIALIZATION = 11,
    KRYSH_ERR_NETWORK_FAILED = 12,
    KRYSH_ERR_SSH_HANDSHAKE = 13,
    KRYSH_ERR_SSH_AUTH = 14,
    KRYSH_ERR_HOST_KEY_REJECTED = 15,
    KRYSH_ERR_SSH_CHANNEL = 16,
    KRYSH_ERR_INTERNAL = 255
} krysh_status_t;

typedef struct krysh_import_stats {
    uint64_t inserted;
    uint64_t updated;
    uint64_t skipped;
    uint64_t conflicts;
} krysh_import_stats_t;

typedef struct krysh_terminal_callbacks {
    void* user_data;
    void (*on_state)(void* user_data, int state, const char* error_utf8);
    void (*on_damage)(void* user_data);
    int (*on_verify_host_key)(void* user_data,
                              int status,
                              const char* host_utf8,
                              int port,
                              const char* algorithm_utf8,
                              const char* fingerprint_utf8,
                              const char* public_key_b64,
                              const char* expected_fingerprint_utf8);
} krysh_terminal_callbacks_t;

KRYSH_API krysh_status_t krysh_init(void);
KRYSH_API const char* krysh_version(void);
KRYSH_API void krysh_string_free(char* str);

/* Vault Lifecycle */
KRYSH_API krysh_status_t krysh_vault_create(const char* dir_utf8,
                                            const char* password_utf8,
                                            int use_fast_test_kdf,
                                            krysh_vault_t** out_vault,
                                            char** out_recovery_key,
                                            char** out_error);

KRYSH_API krysh_status_t krysh_vault_open(const char* dir_utf8,
                                          const char* password_utf8,
                                          krysh_vault_t** out_vault,
                                          char** out_error);

KRYSH_API krysh_status_t krysh_vault_open_with_recovery(const char* dir_utf8,
                                                        const char* recovery_key_utf8,
                                                        krysh_vault_t** out_vault,
                                                        char** out_error);

KRYSH_API krysh_status_t krysh_vault_restore_from_header_json(const char* dir_utf8,
                                                              const char* header_json_utf8,
                                                              const char* password_utf8,
                                                              krysh_vault_t** out_vault,
                                                              char** out_error);

KRYSH_API krysh_status_t krysh_derive_sync_auth_hash_from_prelogin_json(
    const char* prelogin_json_utf8,
    const char* password_utf8,
    char** out_auth_hash_hex,
    char** out_vault_id,
    char** out_error);

KRYSH_API void krysh_vault_close(krysh_vault_t* vault);

KRYSH_API const char* krysh_vault_id(const krysh_vault_t* vault);
KRYSH_API const char* krysh_vault_auth_hash_hex(const krysh_vault_t* vault);
KRYSH_API krysh_status_t krysh_vault_header_json(const krysh_vault_t* vault,
                                                 char** out_json,
                                                 char** out_error);
KRYSH_API krysh_status_t krysh_vault_sync_cursor(const krysh_vault_t* vault,
                                                 char** out_cursor,
                                                 char** out_error);

/* Entities CRUD */
KRYSH_API krysh_status_t krysh_vault_put_host_json(krysh_vault_t* vault,
                                                   const char* host_json_utf8,
                                                   const char* existing_id_or_null,
                                                   char** out_id,
                                                   char** out_error);

KRYSH_API krysh_status_t krysh_vault_list_hosts_json(const krysh_vault_t* vault,
                                                     int include_deleted,
                                                     char** out_json,
                                                     char** out_error);

KRYSH_API krysh_status_t krysh_vault_put_ssh_key_json(krysh_vault_t* vault,
                                                      const char* key_json_utf8,
                                                      const char* existing_id_or_null,
                                                      char** out_id,
                                                      char** out_error);

KRYSH_API krysh_status_t krysh_vault_list_ssh_keys_json(const krysh_vault_t* vault,
                                                        int include_deleted,
                                                        char** out_json,
                                                        char** out_error);

KRYSH_API krysh_status_t krysh_vault_put_snippet_json(krysh_vault_t* vault,
                                                      const char* snippet_json_utf8,
                                                      const char* existing_id_or_null,
                                                      char** out_id,
                                                      char** out_error);

KRYSH_API krysh_status_t krysh_vault_list_snippets_json(const krysh_vault_t* vault,
                                                        int include_deleted,
                                                        char** out_json,
                                                        char** out_error);

KRYSH_API krysh_status_t krysh_vault_put_script_json(krysh_vault_t* vault,
                                                     const char* script_json_utf8,
                                                     const char* existing_id_or_null,
                                                     char** out_id,
                                                     char** out_error);

KRYSH_API krysh_status_t krysh_vault_list_scripts_json(const krysh_vault_t* vault,
                                                       int include_deleted,
                                                       char** out_json,
                                                       char** out_error);

KRYSH_API krysh_status_t krysh_vault_list_known_hosts_json(const krysh_vault_t* vault,
                                                           int include_deleted,
                                                           char** out_json,
                                                           char** out_error);

KRYSH_API krysh_status_t krysh_vault_trust_host_key(krysh_vault_t* vault,
                                                    const char* host_utf8,
                                                    int port,
                                                    const char* algorithm_utf8,
                                                    const char* fingerprint_utf8,
                                                    const char* public_key_b64,
                                                    char** out_error);

KRYSH_API krysh_status_t krysh_vault_delete_entity(krysh_vault_t* vault,
                                                   const char* entity_id_utf8,
                                                   char** out_error);

/* Offline & Cloud Zero-Knowledge Sync */
KRYSH_API krysh_status_t krysh_vault_export_bundle_json(const krysh_vault_t* vault,
                                                        char** out_bundle_json,
                                                        char** out_error);

KRYSH_API krysh_status_t krysh_vault_import_bundle_json(krysh_vault_t* vault,
                                                        const char* bundle_json_utf8,
                                                        krysh_import_stats_t* out_stats,
                                                        char** out_error);

KRYSH_API krysh_status_t krysh_vault_list_dirty_records_json(const krysh_vault_t* vault,
                                                             char** out_json,
                                                             char** out_error);

KRYSH_API krysh_status_t krysh_vault_apply_remote_records_json(krysh_vault_t* vault,
                                                               const char* records_json_utf8,
                                                               krysh_import_stats_t* out_stats,
                                                               char** out_error);

KRYSH_API krysh_status_t krysh_vault_mark_records_synced(krysh_vault_t* vault,
                                                         const char* ids_json_utf8,
                                                         const char* new_cursor_utf8,
                                                         char** out_error);

/* Opaque SSH + VT Terminal Engine for Native Mobile/Desktop Shells */
KRYSH_API krysh_terminal_t* krysh_terminal_create(int cols, int rows);
KRYSH_API void krysh_terminal_destroy(krysh_terminal_t* term);

KRYSH_API krysh_status_t krysh_terminal_connect_json(krysh_terminal_t* term,
                                                     krysh_vault_t* vault_or_null,
                                                     const char* connect_json_utf8,
                                                     krysh_terminal_callbacks_t callbacks,
                                                     char** out_error);

KRYSH_API void krysh_terminal_disconnect(krysh_terminal_t* term);
KRYSH_API void krysh_terminal_send_utf8(krysh_terminal_t* term,
                                        const char* utf8_data,
                                        size_t len);
KRYSH_API void krysh_terminal_send_key(krysh_terminal_t* term, int key_code, int modifiers);
KRYSH_API void krysh_terminal_resize(krysh_terminal_t* term, int cols, int rows);

KRYSH_API krysh_status_t krysh_terminal_snapshot_json(const krysh_terminal_t* term,
                                                      int scroll_offset,
                                                      char** out_json,
                                                      char** out_error);

#ifdef __cplusplus
}
#endif

#endif /* KRYSH_C_API_H */
