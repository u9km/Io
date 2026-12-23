// chacha20.h — minimal ChaCha20 (RFC 8439), counter starts at 1
#ifndef ANO_CHACHA20_H
#define ANO_CHACHA20_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static inline uint32_t c20_rotl(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

static inline void c20_qr(uint32_t x[16], int a, int b, int c, int d) {
    x[a] += x[b]; x[d] ^= x[a]; x[d] = c20_rotl(x[d], 16);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = c20_rotl(x[b], 12);
    x[a] += x[b]; x[d] ^= x[a]; x[d] = c20_rotl(x[d], 8);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = c20_rotl(x[b], 7);
}

static inline void c20_block(const uint8_t key[32], uint32_t counter,
                             const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t st[16];
    st[0] = 0x61707865; st[1] = 0x3320646e;
    st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) {
        st[4+i] = (uint32_t)key[i*4] |
                  ((uint32_t)key[i*4+1] << 8) |
                  ((uint32_t)key[i*4+2] << 16) |
                  ((uint32_t)key[i*4+3] << 24);
    }
    st[12] = counter;
    st[13] = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8) |
             ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    st[14] = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8) |
             ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    st[15] = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8) |
             ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);

    uint32_t w[16];
    memcpy(w, st, sizeof(w));
    for (int i = 0; i < 10; i++) {
        c20_qr(w, 0, 4, 8, 12); c20_qr(w, 1, 5, 9, 13);
        c20_qr(w, 2, 6, 10, 14); c20_qr(w, 3, 7, 11, 15);
        c20_qr(w, 0, 5, 10, 15); c20_qr(w, 1, 6, 11, 12);
        c20_qr(w, 2, 7, 8, 13); c20_qr(w, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = w[i] + st[i];
        out[i*4]   = (uint8_t)(v & 0xff);
        out[i*4+1] = (uint8_t)((v >> 8) & 0xff);
        out[i*4+2] = (uint8_t)((v >> 16) & 0xff);
        out[i*4+3] = (uint8_t)((v >> 24) & 0xff);
    }
}

static inline void chacha20_xor(uint8_t* data, size_t len,
                                const uint8_t key[32], const uint8_t nonce[12]) {
    // فحص دفاعي — data/key/nonce NULL أو len==0 = لا عمل.
    // يمنع EXC_BAD_ACCESS عند الاستدعاء من مسار خاطئ.
    if (!data || !key || !nonce || len == 0) return;

    uint8_t blk[64];
    uint32_t ctr = 1;
    for (size_t off = 0; off < len; off += 64) {
        c20_block(key, ctr++, nonce, blk);
        size_t n = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < n; i++)
            data[off + i] ^= blk[i];
    }
}
#endif
