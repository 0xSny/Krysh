#include "krysh/c_api.h"

#include <stdio.h>

int main(void) {
    if (krysh_init() != KRYSH_OK) {
        fprintf(stderr, "krysh_init failed\n");
        return 1;
    }
    const char* ver = krysh_version();
    if (ver == NULL || ver[0] == '\0') {
        fprintf(stderr, "krysh_version returned empty string\n");
        return 1;
    }

    krysh_terminal_t* term = krysh_terminal_create(80, 24);
    if (term == NULL) {
        fprintf(stderr, "krysh_terminal_create failed\n");
        return 1;
    }
    char* snap = NULL;
    char* err = NULL;
    if (krysh_terminal_snapshot_json(term, 0, &snap, &err) != KRYSH_OK || snap == NULL) {
        fprintf(stderr, "krysh_terminal_snapshot_json failed: %s\n", err ? err : "unknown");
        krysh_string_free(err);
        krysh_terminal_destroy(term);
        return 1;
    }
    krysh_string_free(snap);
    krysh_terminal_destroy(term);

    printf("krysh-core C ABI smoke ok (version=%s)\n", ver);
    return 0;
}
