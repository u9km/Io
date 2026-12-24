#!/usr/bin/env python3
# tools/gen_st_offsets.py — encrypt 25 ST callsite addresses with ChaCha20
# Each entry: u64 address + u32 replacement instruction (MOV W0, #0 or #-1)
import struct, os

# kind: 'zero' → MOV W0,#0  |  'neg1' → MOV W0,#-1 (only _AnoSDKInit)
OFFSETS = [
    (0x1035F5C6C, 'zero'),   # GetReportData2
    (0x103A79964, 'zero'),   # IoctlOld
    (0x103E11910, 'zero'),   # IoctlOld
    (0x1047EE0DC, 'zero'),   # IoctlOld
    (0x1047EE270, 'zero'),   # IoctlOld
    (0x1047EE484, 'zero'),   # IoctlOld
    (0x1047EE50C, 'zero'),   # IoctlOld
    (0x1047EE5B0, 'neg1'),   # Init
    (0x1047EE6A4, 'zero'),   # IoctlOld
    (0x1047EE6DC, 'zero'),   # IoctlOld
    (0x1047EE89C, 'zero'),   # IoctlOld
    (0x1047EE914, 'zero'),   # GetReportData2
    (0x1047EEBA0, 'zero'),   # SetUserInfo
    (0x1047EEC6C, 'zero'),   # IoctlOld
    (0x1047EEDCC, 'zero'),   # IoctlOld
    (0x1047EEEB4, 'zero'),   # OnResume
    (0x1047EEF2C, 'zero'),   # OnPause
    (0x1047EF0C0, 'zero'),   # OnRecvSignature
    (0x1047EF110, 'zero'),   # GetReportData
    (0x1047EF14C, 'zero'),   # DelReportData
    (0x1047EF528, 'zero'),   # IoctlOld
    (0x1047EFD58, 'zero'),   # Ioctl
    (0x1047EFD70, 'zero'),   # Free
    (0x1047F00DC, 'zero'),   # GetReportData2
    (0x1047F0204, 'zero'),   # GetReportData2
]

INSN_MOV_W0_ZERO = 0x52800000
INSN_MOV_W0_NEG1 = 0x12800000

# different key/nonce from anogs — defense in depth
KEY = bytes.fromhex(
    "a5c3e7f19d2b4860f3c7e9b1d5a7c9e1"
    "0b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a"
)
NONCE = bytes.fromhex("b8d0e2f4a6c8e0f2b4d6e8f0")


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
    plain = bytearray()
    for addr, kind in OFFSETS:
        insn = INSN_MOV_W0_NEG1 if kind == 'neg1' else INSN_MOV_W0_ZERO
        plain += struct.pack("<QI", addr, insn)

    enc = chacha_xor(bytes(plain), KEY, NONCE)

    L = ["#ifndef ENC_ST_OFFSETS_H", "#define ENC_ST_OFFSETS_H", "#include <stdint.h>"]
    L.append("static const uint8_t kStKey[32] = {")
    for i in range(0, 32, 12):
        L.append("    " + ", ".join(f"0x{b:02x}" for b in KEY[i:i+12]) + ",")
    L.append("};")
    L.append("static const uint8_t kStNonce[12] = {")
    L.append("    " + ", ".join(f"0x{b:02x}" for b in NONCE))
    L.append("};")
    L.append(f"static constexpr uint32_t kStCount = {len(OFFSETS)};")
    L.append(f"static constexpr uint32_t kStEntrySize = 12;")
    L.append(f"static const uint8_t kStEncData[{len(enc)}] = {{")
    for i in range(0, len(enc), 12):
        L.append("    " + ", ".join(f"0x{b:02x}" for b in enc[i:i+12]) + ",")
    L.append("};")
    L.append("#endif")

    os.makedirs("src", exist_ok=True)
    with open("src/enc_st_offsets.h", "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"wrote src/enc_st_offsets.h ({len(OFFSETS)} entries, {len(enc)} bytes)")


if __name__ == "__main__":
    main()
