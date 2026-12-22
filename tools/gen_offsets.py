#!/usr/bin/env python3
# tools/gen_offsets.py — encrypt 181 anogs CFF offsets with ChaCha20
import struct, os

OFFSETS = [
    0x19E7D0, 0x19F94C, 0x1A063C, 0x1A23B8, 0x1A3744, 0x1A4F2C, 0x1A578C, 0x1A5DFC,
    0x1A6590, 0x1A6F80, 0x1A7CBC, 0x1A8188, 0x1A847C, 0x1A8770, 0x1A8A64, 0x1A8D58,
    0x1A904C, 0x1A9340, 0x1A9634, 0x1A9928, 0x1A9C1C, 0x1A9F10, 0x1AA204, 0x1AA4F8,
    0x1AA7EC, 0x1AAAE0, 0x1AADD4, 0x1AB0C8, 0x1AB3BC, 0x1AB6B0, 0x1AB9A4, 0x1ABC98,
    0x1ABF8C, 0x1AC280, 0x1AC574, 0x1AC868, 0x1ACB5C, 0x1ACE50, 0x1AD144, 0x1AD438,
    0x1AD72C, 0x1ADA20, 0x1ADD14, 0x1AE008, 0x1AE2FC, 0x1AE5F0, 0x1AE8E4, 0x1AEBD8,
    0x1AEECC, 0x1AF1C0, 0x1AF4B4, 0x1AF7A8, 0x1AFA9C, 0x1AFD90, 0x1B0084, 0x1B0378,
    0x1B066C, 0x1B0960, 0x1B0C54, 0x1B0F48, 0x1B123C, 0x1B1530, 0x1B1824, 0x1B1B18,
    0x1B1E0C, 0x1B2100, 0x1B23F4, 0x1B26E8, 0x1B29DC, 0x1B2CD0, 0x1B2FC4, 0x1B32B8,
    0x1B35AC, 0x1B38A0, 0x1B3B94, 0x1B4920, 0x1B52DC, 0x1B7EA8, 0x1B840C, 0x1CE4C4,
    0x1D1024, 0x1D62D0, 0x1E4604, 0x1E4DEC, 0x1E8EB0, 0x1E9228, 0x1E95A0, 0x1E9918,
    0x1E9C90, 0x1EA008, 0x1EA380, 0x1EA6F8, 0x1EAA70, 0x1EADE8, 0x1EB160, 0x1EB4D8,
    0x1EB850, 0x1EBBC8, 0x1EBF40, 0x1EC2B8, 0x1EC630, 0x1EC9A8, 0x1ECD20, 0x1ED098,
    0x1ED410, 0x1ED788, 0x1EDB00, 0x1EDE78, 0x1EE1F0, 0x1EE568, 0x1EE8E0, 0x1EEC58,
    0x1EEFD0, 0x1EF348, 0x1EF6C0, 0x1EFA38, 0x1EFDB0, 0x1F0128, 0x1F04A0, 0x1F0818,
    0x1F0B90, 0x1F0F08, 0x1F1280, 0x1F15F8, 0x1F1970, 0x1F1CE8, 0x1F2060, 0x1F23D8,
    0x1F2750, 0x1F2AC8, 0x1F2E40, 0x1F31B8, 0x1F3530, 0x1F38A8, 0x1F3C20, 0x1F3F98,
    0x1F4310, 0x1F4688, 0x1F4A00, 0x1F4D78, 0x1F50F0, 0x1F5468, 0x1F57E0, 0x1F5B58,
    0x1F5ED0, 0x1F6248, 0x1F65C0, 0x1F6938, 0x1F71F8, 0x1F7B98, 0x1F8080, 0x1FDB80,
    0x1FE174, 0x1FF1A8, 0x1FFB88, 0x200070, 0x202498, 0x20317C, 0x2033B8, 0x203A3C,
    0x2044A0, 0x20526C, 0x205938, 0x2075C4, 0x20DAD0, 0x20DEC8, 0x20E5B0, 0x210DB8,
    0x2116A4, 0x211E6C, 0x212B20, 0x2139E4, 0x213ECC, 0x214BA4, 0x2152B4, 0x217F74,
    0x218DAC, 0x21A57C, 0x21EA08, 0x23C49C, 0x23DE54,
]

KEY = bytes.fromhex(
    "9e3b7a1c4f2d8b6051a7c3e9d4f0b2a6"
    "c8e1d3f5a7b9c0e2d4f6a8b0c2e4f6a8"
)
NONCE = bytes.fromhex("1a2b3c4d5e6f708192a3b4c5")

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
    out = [(w[i] + st[i]) & 0xffffffff for i in range(16)]
    return struct.pack("<16I", *out)

def chacha_xor(data, key, nonce):
    out = bytearray()
    counter = 1
    for i in range(0, len(data), 64):
        blk = chacha_block(key, counter, nonce)
        counter = (counter + 1) & 0xffffffff
        chunk = data[i:i+64]
        for j, b in enumerate(chunk):
            out.append(b ^ blk[j])
    return bytes(out)

def main():
    plain = b"".join(struct.pack("<I", o) for o in OFFSETS)
    enc = chacha_xor(plain, KEY, NONCE)

    L = []
    L.append("#ifndef ENC_OFFSETS_H")
    L.append("#define ENC_OFFSETS_H")
    L.append("#include <stdint.h>")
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
