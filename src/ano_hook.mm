// ano_hook.mm — hybrid: 14 known in hook mode (observable) + auto-discovered + imports in patch mode
#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "log_overlay.h"
#include "chacha20.h"
#include "enc_offsets.h"

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>
#include <unistd.h>
#include <dispatch/dispatch.h>
#include <string.h>
#include <stdint.h>

// Externs from runtime_monitor.mm
extern "C" void* rm_cb_for(int id);
extern "C" int   rm_bind_known(uint64_t rvas[14]);
extern "C" void  rm_set_patch_count(uint32_t n);
extern "C" void  rm_alert(const char* msg);

static const char* PATCH_RET  = "C0035FD6";
static const char* PATCH_ZERO = "000080D2C0035FD6";

// ============================================================
// Known 14 — ChaCha20
// ============================================================
static uint32_t g_known_rvas[14] = {0};

static void decrypt_known(void) {
    memcpy(g_known_rvas, kEncOffsets, sizeof(g_known_rvas));
    chacha20_xor((uint8_t*)g_known_rvas, sizeof(g_known_rvas),
                 kOffsetsKey, kOffsetsNonce);
}

// ============================================================
// Slot table (for patch-mode targets)
// ============================================================
struct Slot {
    uint64_t    rva;
    char        image[32];
    char        tag[32];
    const char* patch;
};
static Slot g_slots[512];
static int  g_slot_n = 0;

static int add_slot(uint64_t rva, const char* image, const char* tag, const char* patch) {
    rva &= ~3ULL;
    for (int i = 0; i < g_slot_n; i++)
        if (g_slots[i].rva == rva && strcmp(g_slots[i].image, image) == 0) return 0;
    if (g_slot_n >= 512) return 0;
    g_slots[g_slot_n].rva = rva;
    strncpy(g_slots[g_slot_n].image, image, 31); g_slots[g_slot_n].image[31] = 0;
    strncpy(g_slots[g_slot_n].tag, tag, 31); g_slots[g_slot_n].tag[31] = 0;
    g_slots[g_slot_n].patch = patch;
    g_slot_n++;
    return 1;
}

static bool is_known_rva(uint64_t rva) {
    for (int i = 0; i < 14; i++)
        if (g_known_rvas[i] == (uint32_t)rva) return true;
    return false;
}

// ============================================================
// Has __HOOK_DATA anywhere → PATCHED run
// ============================================================
static bool has_hook_data(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!path) continue;
        if (strncmp(path, "/usr/lib/", 9) == 0) continue;
        if (strncmp(path, "/System/", 8) == 0) continue;
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (strcmp(seg->segname, "__HOOK_DATA") == 0) return true;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return false;
}

// ============================================================
// Runtime stub scan (LC_DYSYMTAB)
// ============================================================
static int runtime_stub_rvas(const char* image_filter, const char* sym_name,
                              uint64_t* out, int max_out)
{
    int found = 0;
    for (uint32_t i = 0; i < _dyld_image_count() && found < max_out; i++) {
        const char* path = _dyld_get_image_name(i);
        if (!path) continue;
        if (strncmp(path, "/usr/lib/", 9) == 0 || strncmp(path, "/System/", 8) == 0) continue;
        if (image_filter && !strstr(path, image_filter)) continue;

        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        struct symtab_command* symtab = nullptr;
        struct dysymtab_command* dysymtab = nullptr;
        struct segment_command_64* linkedit = nullptr;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0) text_vmaddr = seg->vmaddr;
                if (strcmp(seg->segname, "__LINKEDIT") == 0)
                    linkedit = (struct segment_command_64*)seg;
            } else if (cmd->cmd == LC_SYMTAB) symtab = (struct symtab_command*)cmd;
            else if (cmd->cmd == LC_DYSYMTAB) dysymtab = (struct dysymtab_command*)cmd;
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!symtab || !dysymtab || !linkedit || !text_vmaddr) continue;

        const char* lbase = (const char*)(linkedit->vmaddr + slide);
        const struct nlist_64* syms = (const struct nlist_64*)
            (lbase + (symtab->symoff - linkedit->fileoff));
        const char* strs = lbase + (symtab->stroff - linkedit->fileoff);
        const uint32_t* indirect = (const uint32_t*)
            (lbase + (dysymtab->indirectsymoff - linkedit->fileoff));

        cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds && found < max_out; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                struct section_64* sec = (struct section_64*)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects && found < max_out; s++) {
                    const char* sn = sec[s].sectname;
                    if (strcmp(sn, "__stubs") != 0 &&
                        strcmp(sn, "__auth_stubs") != 0) continue;
                    uint32_t ss = sec[s].reserved2;
                    if (ss < 8 || ss > 32)
                        ss = (strcmp(sn, "__auth_stubs") == 0) ? 16 : 12;
                    uint32_t cnt = (uint32_t)(sec[s].size / ss);
                    for (uint32_t k = 0; k < cnt && found < max_out; k++) {
                        uint32_t ii = sec[s].reserved1 + k;
                        if (ii >= dysymtab->nindirectsyms) break;
                        uint32_t si = indirect[ii];
                        if (si & 0xC0000000) continue;
                        if (si >= symtab->nsyms) continue;
                        if (strcmp(strs + syms[si].n_un.n_strx, sym_name) != 0) continue;
                        out[found++] = (sec[s].addr + k * ss) - text_vmaddr;
                    }
                }
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return found;
}

// ============================================================
// Disk Mach-O scanner (same structure as before)
// ============================================================
struct StubSec { uint64_t vmaddr; uint32_t count; uint32_t stub_size; uint32_t ind_base; };
struct StrSec  { uint64_t addr; uint64_t size; uint64_t offset; };
struct MachO {
    const uint8_t* bytes; size_t len;
    uint64_t text_vmaddr, text_offset, text_size;
    StrSec strings[8]; int n_strings;
    const struct nlist_64* syms; const char* strs;
    uint32_t strsize, nsyms;
    const uint32_t* indirect; uint32_t nindirect;
    StubSec stubs[4]; int n_stubs;
};

static NSString* disk_path(const char* name) {
    NSString* bundle = NSBundle.mainBundle.bundlePath;
    NSString* n = [NSString stringWithUTF8String:name];
    NSArray<NSString*>* pats = @[
        [NSString stringWithFormat:@"Frameworks/%@.framework/%@", n, n],
        [NSString stringWithFormat:@"Frameworks/%@.dylib", n],
        [NSString stringWithFormat:@"Frameworks/lib%@.dylib", n],
        [NSString stringWithFormat:@"Frameworks/%@", n],
        n,
    ];
    for (NSString* p in pats) {
        NSString* full = [bundle stringByAppendingPathComponent:p];
        if ([NSFileManager.defaultManager fileExistsAtPath:full]) return full;
    }
    return nil;
}

static bool load_macho(const char* image_name, MachO* m) {
    memset(m, 0, sizeof(*m));
    NSString* path = disk_path(image_name);
    if (!path) return false;
    NSMutableData* data = load_macho_data(path);
    if (!data) return false;
    m->bytes = (const uint8_t*)data.bytes;
    m->len   = data.length;
    if (m->len < sizeof(struct mach_header_64)) return false;
    const struct mach_header_64* hdr = (const struct mach_header_64*)m->bytes;
    if (hdr->magic != MH_MAGIC_64) return false;
    struct symtab_command* symtab = nullptr;
    struct dysymtab_command* dysymtab = nullptr;
    const struct load_command* lc =
        (const struct load_command*)(m->bytes + sizeof(*hdr));
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* seg =
                (const struct segment_command_64*)lc;
            const struct section_64* sec = (const struct section_64*)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                const char* sn = sec[s].sectname;
                if (strcmp(sn, "__text") == 0) {
                    m->text_vmaddr = sec[s].addr;
                    m->text_offset = sec[s].offset;
                    m->text_size   = sec[s].size;
                } else if (strcmp(sn, "__cstring") == 0 ||
                           strcmp(sn, "__objc_methname") == 0 ||
                           strcmp(sn, "__objc_classname") == 0) {
                    if (m->n_strings < 8) {
                        StrSec* ss = &m->strings[m->n_strings++];
                        ss->addr = sec[s].addr; ss->size = sec[s].size; ss->offset = sec[s].offset;
                    }
                } else if (strcmp(sn, "__stubs") == 0 || strcmp(sn, "__auth_stubs") == 0) {
                    if (m->n_stubs < 4) {
                        StubSec* sb = &m->stubs[m->n_stubs++];
                        sb->vmaddr = sec[s].addr; sb->ind_base = sec[s].reserved1;
                        uint32_t ss = sec[s].reserved2;
                        if (ss < 8 || ss > 32) ss = (strcmp(sn, "__auth_stubs") == 0) ? 16 : 12;
                        sb->stub_size = ss; sb->count = (uint32_t)(sec[s].size / ss);
                    }
                }
            }
        } else if (lc->cmd == LC_SYMTAB) symtab = (struct symtab_command*)lc;
        else if (lc->cmd == LC_DYSYMTAB) dysymtab = (struct dysymtab_command*)lc;
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
    }
    if (symtab && symtab->symoff + (size_t)symtab->nsyms * sizeof(struct nlist_64) <= m->len &&
        symtab->stroff + (size_t)symtab->strsize <= m->len) {
        m->syms = (const struct nlist_64*)(m->bytes + symtab->symoff);
        m->strs = (const char*)(m->bytes + symtab->stroff);
        m->strsize = symtab->strsize; m->nsyms = symtab->nsyms;
    }
    if (dysymtab && dysymtab->indirectsymoff +
        (size_t)dysymtab->nindirectsyms * sizeof(uint32_t) <= m->len) {
        m->indirect = (const uint32_t*)(m->bytes + dysymtab->indirectsymoff);
        m->nindirect = dysymtab->nindirectsyms;
    }
    return m->text_size > 0;
}

static uint64_t disk_stub_for(MachO* m, const char* sym_name) {
    if (!m->indirect || !m->syms) return 0;
    for (int s = 0; s < m->n_stubs; s++) {
        StubSec* sb = &m->stubs[s];
        for (uint32_t idx = 0; idx < sb->count; idx++) {
            uint32_t ii = sb->ind_base + idx;
            if (ii >= m->nindirect) break;
            uint32_t si = m->indirect[ii];
            if (si & 0xC0000000) continue;
            if (si >= m->nsyms) continue;
            uint32_t strx = m->syms[si].n_un.n_strx;
            if (strx >= m->strsize) continue;
            if (strcmp(m->strs + strx, sym_name) == 0)
                return sb->vmaddr + idx * sb->stub_size;
        }
    }
    return 0;
}

static inline uint32_t insn_at(MachO* m, uint64_t va) {
    if (va < m->text_vmaddr) return 0;
    uint64_t off = m->text_offset + (va - m->text_vmaddr);
    if (off + 4 > m->len) return 0;
    uint32_t v; memcpy(&v, m->bytes + off, 4); return v;
}

static uint64_t find_func_start(MachO* m, uint64_t pc) {
    uint64_t cur = pc, lo = m->text_vmaddr;
    for (int i = 0; i < 128; i++) {
        if (cur < lo + 4) break;
        cur -= 4;
        uint32_t insn = insn_at(m, cur);
        if ((insn & 0xFFC07FFF) == 0xA9807BFD) return cur;
        if (insn == 0xD503233F) return cur;
    }
    return 0;
}

static int str_lookup_all(MachO* m, const char* sub, uint64_t* out, int max) {
    int found = 0; size_t slen = strlen(sub);
    for (int s = 0; s < m->n_strings && found < max; s++) {
        StrSec* ss = &m->strings[s];
        if (!ss->size || !ss->offset) continue;
        const uint8_t* base = m->bytes + ss->offset;
        for (size_t i = 0; i + slen + 1 <= ss->size && found < max; i++) {
            if (base[i + slen] == 0 && memcmp(base + i, sub, slen) == 0) {
                out[found++] = ss->addr + i;
                i += slen;
            }
        }
    }
    return found;
}

static int find_string_refs(MachO* m, uint64_t target_va, const char* tag) {
    if (!target_va) return 0;
    int found = 0;
    uint64_t lo = m->text_vmaddr & ~3ULL;
    uint64_t end = m->text_vmaddr + m->text_size;
    for (uint64_t pc = lo; pc + 12 <= end; pc += 4) {
        uint32_t insn0 = insn_at(m, pc);
        if ((insn0 & 0x9F000000) != 0x90000000) continue;
        uint64_t immlo = (insn0 >> 29) & 3, immhi = (insn0 >> 5) & 0x7FFFF;
        int64_t imm21 = (int64_t)((immhi << 2) | immlo);
        int64_t imm = imm21 << 12;
        if (imm & (1LL << 32)) imm |= ~((1LL << 33) - 1);
        uint64_t base = (pc & ~0xFFFULL) + (uint64_t)imm;
        for (int d = 4; d <= 12; d += 4) {
            uint32_t insn1 = insn_at(m, pc + d);
            uint32_t kind = insn1 & 0xFF800000;
            if (kind == 0x91000000 || kind == 0x91400000) {
                uint32_t imm12 = (insn1 >> 10) & 0xFFF;
                uint64_t off = (kind == 0x91400000) ? ((uint64_t)imm12 << 12) : (uint64_t)imm12;
                if (base + off == target_va) {
                    uint64_t fs = find_func_start(m, pc);
                    if (fs) found += add_slot(fs - m->text_vmaddr, "anogs", tag, PATCH_RET);
                    break;
                }
            }
        }
    }
    return found;
}

static int find_calls_to(MachO* m, uint64_t stub_va, const char* tag) {
    if (!stub_va) return 0;
    int found = 0;
    uint64_t lo = m->text_vmaddr & ~3ULL;
    uint64_t end = m->text_vmaddr + m->text_size;
    for (uint64_t pc = lo; pc + 4 <= end; pc += 4) {
        uint32_t insn = insn_at(m, pc);
        uint32_t op = insn & 0xFC000000;
        if (op != 0x94000000 && op != 0x14000000) continue;
        int32_t imm26 = (int32_t)(insn & 0x03FFFFFF);
        if (imm26 & 0x02000000) imm26 |= (int32_t)0xFC000000;
        uint64_t target = pc + ((int64_t)imm26 << 2);
        if (target == stub_va) {
            uint64_t fs = find_func_start(m, pc);
            if (fs) found += add_slot(fs - m->text_vmaddr, "anogs", tag, PATCH_RET);
        }
    }
    return found;
}

// ============================================================
// Target lists (same as before)
// ============================================================
static const char* kStrKeywords[] = {
    "TuringShieldWrapper", "TuringShield", "ReportAntiCheat", "AntiCheat",
    "SecItemCopyMatching", "SecItemAdd", "Keychain", "keychain",
    "deviceId", "DeviceID", "device_id",
    "signature", "Signature",
    "SHA256", "SHA-256", "sha256", "sha-256",
    "SHA1", "SHA-1", "sha1", "sha-1",
    "MD5", "md5",
    "AFK", "afk", "IdleCheck", "idle_check",
    "abandon", "Abandon", "desert", "Desert",
    "quitGame", "leaveMatch",
};

static const char* kStubSymbols[] = {
    "_SecItemCopyMatching", "_SecItemAdd", "_SecItemDelete", "_SecItemUpdate",
    "_SecKeyCreateRandomKey", "_SecKeyCopyExternalRepresentation",
    "_CC_MD5", "_CC_SHA1", "_CC_SHA256", "_CC_SHA512",
    "_CCCrypt", "_CCCryptorCreate",
};

static const char* kAnoSDKNames[] = {
    "_AnoSDKGetReportData", "_AnoSDKGetReportData2", "_AnoSDKGetReportData3",
    "_AnoSDKGetReportData4", "_AnoSDKOnRecvSignature",
    "_AnoSDKDelReportData", "_AnoSDKDelReportData3", "_AnoSDKDelReportData4",
    "_AnoSDKSetUserInfo", "_AnoSDKSetUserInfoWithLicense",
    "_AnoSDKOnPause", "_AnoSDKOnResume", "_AnoSDKRegistInfoListener",
    "_AnoSDKFree", "_AnoSDKInit", "_AnoSDKInitEx", "_AnoSDKOnRecvData",
    "_AnoSDKIoctl", "_AnoSDKIoctlOld",
};

static const char* kImportNames[] = {
    "_ptrace", "_vm_read", "_vm_read_overwrite",
    "_vm_region_64", "_vm_region_recurse_64", "_mach_vm_region_recurse",
    "_task_info", "_pid_for_task", "_task_get_special_port",
    "_getmntinfo", "_proc_regionfilename", "_dladdr",
};

// ============================================================
// Discovery (patch mode targets — NOT known 14)
// ============================================================
static void discover_patch_targets(void) {
    MachO anogs;
    bool have_anogs = load_macho("anogs", &anogs);
    int str_hits = 0, stub_hits = 0;
    if (have_anogs) {
        for (size_t i = 0; i < sizeof(kStrKeywords)/sizeof(kStrKeywords[0]); i++) {
            uint64_t vas[16];
            int n = str_lookup_all(&anogs, kStrKeywords[i], vas, 16);
            for (int j = 0; j < n; j++)
                str_hits += find_string_refs(&anogs, vas[j], kStrKeywords[i]);
        }
        for (size_t i = 0; i < sizeof(kStubSymbols)/sizeof(kStubSymbols[0]); i++) {
            uint64_t sva = disk_stub_for(&anogs, kStubSymbols[i]);
            if (sva) stub_hits += find_calls_to(&anogs, sva, kStubSymbols[i]);
        }
        for (size_t i = 0; i < sizeof(kImportNames)/sizeof(kImportNames[0]); i++) {
            uint64_t sva = disk_stub_for(&anogs, kImportNames[i]);
            if (sva) add_slot(sva - anogs.text_vmaddr, "anogs", kImportNames[i], PATCH_ZERO);
        }
    }

    // Runtime stub scan for imports (ST + anogs if loaded)
    for (size_t i = 0; i < sizeof(kImportNames)/sizeof(kImportNames[0]); i++) {
        for (uint32_t j = 0; j < _dyld_image_count(); j++) {
            const char* p = _dyld_get_image_name(j);
            if (!p || strncmp(p, "/usr/lib/", 9) == 0 || strncmp(p, "/System/", 8) == 0) continue;
            const char* base = strrchr(p, '/');
            base = base ? base + 1 : p;
            uint64_t rvas[4];
            int n = runtime_stub_rvas(base, kImportNames[i], rvas, 4);
            for (int k = 0; k < n; k++)
                add_slot(rvas[k], base, kImportNames[i], PATCH_ZERO);
        }
    }

    // AnoSDK exports in ShadowTrackerExtra
    for (size_t i = 0; i < sizeof(kAnoSDKNames)/sizeof(kAnoSDKNames[0]); i++) {
        uint64_t rvas[4];
        int n = runtime_stub_rvas("ShadowTrackerExtra", kAnoSDKNames[i], rvas, 4);
        for (int k = 0; k < n; k++)
            add_slot(rvas[k], "ShadowTrackerExtra", kAnoSDKNames[i], PATCH_ZERO);
    }

    HUDLog(HUD_INFO, "discovery: %d str + %d stub → %d patch slots",
           str_hits, stub_hits, g_slot_n);
}

// ============================================================
// Install
// ============================================================
static void install_all(void) {
    decrypt_known();
    bool patched_run = has_hook_data();

    HUDLog(patched_run ? HUD_OK : HUD_INFO,
           "===== start: %s run =====", patched_run ? "PATCHED" : "FRESH");

    if (patched_run) {
        // Run 2: bind callbacks for known 14
        int bound = rm_bind_known((uint64_t*)g_known_rvas);
        HUDLog(HUD_OK, "bound %d/14 known callbacks", bound);
        rm_set_patch_count(14);
    } else {
        // Run 1: write hook blocks for known 14 (hook mode, NULL patch)
        int ok = 0, fail = 0;
        for (int i = 0; i < 14; i++) {
            NSString* res = InitOffsetForPatchHook("anogs", g_known_rvas[i], NULL);
            if (!res) {
                ok++;
                HUDLog(HUD_OK, "hookmode known[%02d] rva=0x%x", i, g_known_rvas[i]);
            } else {
                fail++;
                HUDLog(HUD_ERR, "hookmode known[%02d] FAIL 0x%x -- %s",
                       i, g_known_rvas[i], res.UTF8String);
            }
        }

        // Auto-discovery + imports + AnoSDK → patch mode
        discover_patch_targets();

        int pok = 0, pfail = 0;
        for (int i = 0; i < g_slot_n; i++) {
            // Skip known 14 (already done in hook mode)
            if (strcmp(g_slots[i].image, "anogs") == 0 &&
                is_known_rva(g_slots[i].rva)) continue;

            NSString* res = InitOffsetForPatchHook(g_slots[i].image,
                                                   g_slots[i].rva,
                                                   g_slots[i].patch);
            if (!res) {
                pok++;
            } else {
                pfail++;
                HUDLog(HUD_ERR, "PATCH [%s] 0x%llx [%s] -- %s",
                       g_slots[i].image, g_slots[i].rva,
                       g_slots[i].tag, res.UTF8String);
            }
        }

        int flushed = FlushPatchHook();
        HUDLog(HUD_OK, "flush=%d  hook=%d/%d  patch=%d/%d",
               flushed, ok, fail, pok, pfail);

        if (ok + pok > 0) {
            HUDLog(HUD_WARN, "RESTART REQUIRED — run 2 will bind callbacks");
        }
        rm_set_patch_count(ok + pok);
    }
}

extern "C" void install_anosdk_hooks(void) {
    static bool started = false;
    if (started) return;
    started = true;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        for (int i = 0; i < 200; i++) {
            bool st = false;
            for (uint32_t j = 0; j < _dyld_image_count(); j++) {
                const char* p = _dyld_get_image_name(j);
                if (p && strstr(p, "ShadowTrackerExtra")) { st = true; break; }
            }
            if (st) break;
            usleep(50 * 1000);
        }
        install_all();
    });
}

extern "C" void anosdk_force_restart(void) {
    HUDLog(HUD_WARN, "force exit");
    exit(0);
}

__attribute__((constructor))
static void ano_ctor(void) { install_anosdk_hooks(); }
