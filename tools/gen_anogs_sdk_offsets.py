#!/usr/bin/env python3
# tools/gen_anogs_sdk_offsets.py — encrypt 14 anogs SDK export offsets
# Same ChaCha20 scheme as gen_st_offsets. New key/nonce (defense in depth).
import struct, os

OFFSETS = [
    0xFF3DC,   # _AnoSDKGetReportData      (ptr)
    0xFF474,   # _AnoSDKGetReportData2     (ptr)
    0xFF478,   # _AnoSDKGetReportData3     (ptr)
    0xFF480,   # _AnoSDKGetReportData4     (ptr)
    0xFF3F8,   # _AnoSDKDelReportData
    0xFF47C,   # _AnoSDKDelReportData3
    0xFF484,   # _AnoSDKDelReportData4
    0xFF300,   # _AnoSDKSetUserInfo
    0xFF34C,   # _AnoSDKSetUserInfoWithLicense
    0xFF39C,   # _AnoSDKOnPause
    0xFF3BC,   # _AnoSDKOnResume
    0xFF488,   # _AnoSDKOnRecvSignature
    0xFF48C,   # _AnoSDKRegistInfoListener
    0xFF470,   # _AnoSDKFree
]

KEY = bytes.fromhex(
    "c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7"
    "092b4d6f8a1c3e5d7f9b2c4e6a8c0e2f"
)
NONCE = bytes.fromhex("d1e3f5a7b9c1e3f5a7b9c1e3")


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

    L = ["#ifndef ENC_ANO_SDK_OFFSETS_H", "#define ENC_ANO_SDK_OFFSETS_H", "#include <stdint.h>"]
    L.append("static const uint8_t kAnoKey[32] = {")
    for i in range(0, 32, 12):
        L.append("    " + ", ".join(f"0x{b:02x}" for b in KEY[i:i+12]) + ",")
    L.append("};")
    L.append("static const uint8_t kAnoNonce[12] = {")
    L.append("    " + ", ".join(f"0x{b:02x}" for b in NONCE))
    L.append("};")
    L.append(f"static constexpr uint32_t kAnoCount = {len(OFFSETS)};")
    L.append(f"static const uint8_t kAnoEncData[{len(enc)}] = {{")
    for i in range(0, len(enc), 12):
        L.append("    " + ", ".join(f"0x{b:02x}" for b in enc[i:i+12]) + ",")
    L.append("};")
    L.append("#endif")

    os.makedirs("src", exist_ok=True)
    with open("src/enc_anogs_sdk_offsets.h", "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"wrote src/enc_anogs_sdk_offsets.h ({len(OFFSETS)} entries, {len(enc)} bytes)")


if __name__ == "__main__":
    main()
