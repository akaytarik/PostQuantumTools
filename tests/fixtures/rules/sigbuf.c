#include <stdint.h>
#include <string.h>

struct token {
    uint8_t signature[64];
    uint8_t pubkey[65];
};

void copy_sig(struct token *t, const uint8_t *in) {
    memcpy(t->signature, in, sizeof t->signature);
}
