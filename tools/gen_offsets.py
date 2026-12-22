#!/usr/bin/env python3
# tools/gen_offsets.py — encrypt 14 known anogs CFF offsets with ChaCha20
import struct, os

OFFSETS = [
    0x3D2B8,  0xF11E4,  0x222474, 0x22ADE4, 0x23387C,
    0x23F818, 0x2479AC, 0xAC224,  0x1576F4, 0x215D88,
    0x2169B0, 0xE1E44,  0xED22C,  0x7E360,
]

KEY = bytes.fromhex(
    "8b4f1d3a2c9e7065a1d3b5f7e9c0a2d4"
    "f6b8c0e2a4d6f8b0c2d4e6f8a0b2c4d6"
)
NONCE = bytes.fromhex("4c5d6e7f8091a2b3c4d5e6f7")

def rotl32(v, n):
    return ((v << n) & 0xffffffff) | (v >> (32 - n))

def qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = rotl32(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = rotl32(x[b], 7)

def chacha_block(key, counter, nonce):
    st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    st += list(struct.unpack("<8I", key))
    st += [counter]
    st += list(struct.unpack("<3I", nonce))
    w = st[:]
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13)
        qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12)
        qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & 0xffffffff for i in range(16)])

def chacha_xor(data, key, nonce):
    out = bytearray()
    counter = 1
    for i in range(0, len(data), 64):
        blk = chacha_block(key, counter, nonce)
        counter = (counter + 1) & 0xffffffff
        for j, b in enumerate(data[i:i+64]):
            out.append(b ^ blk[j])
    return bytes(out)

def main():
    plain = b"".join(struct.pack("<I", o) for o in OFFSETS)
    enc = chacha_xor(plain, KEY, NONCE)

    L = ["#ifndef ENC_OFFSETS_H", "#define ENC_OFFSETS_H", "#include <stdint.h>"]
    L.append("static const uint8_t kOffsetsKey[32] = {")
    L.append("    " + ", ".join(f"0x{b:02x}" for b in KEY))
    L.append("};")
    L.append("static const uint8_t kOffsetsNonce[12] = {")
    L.append("    " + ", ".join(f"0x{b:02x}" for b in NONCE))
    L.append("};")
    L.append(f"static constexpr uint32_t kOffsetsCount = {len(OFFSETS)};")
    L.append(f"static const uint8_t kEncOffsets[{len(enc)}] = {{")
    for i in range(0, len(enc), 12):
        L.append("    " + ", ".join(f"0x{b:02x}" for b in enc[i:i+12]) + ",")
    L.append("};")
    L.append("#endif")

    os.makedirs("src", exist_ok=True)
    with open("src/enc_offsets.h", "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"wrote src/enc_offsets.h ({len(OFFSETS)} offsets, {len(enc)} bytes)")

if __name__ == "__main__":
    main()
