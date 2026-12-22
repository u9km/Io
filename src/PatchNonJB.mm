// PatchNonJB.mm — static inline hook framework for non-jailbroken iOS
// Changes over the original:
//   * nil = success (was: any NSString = success; could not distinguish)
//   * deferred flush via FlushPatchHook() — one disk write per image,
//     not per patch (kills ~1.5GB redundant I/O on a 50MB binary)
//   * thread-safe cache guarded by pthread_mutex
//   * resolve_image_path handles basename ("anogs"), framework path
//     ("Frameworks/anogs.framework/anogs" / "anogs.dylib"), and absolute
//   * fat binaries: accept ARM64 + ARM64E, correct 64-bit fat_arch_64
//   * add_hook_section: re-fetches buffer pointers after replaceBytes
//     (NSMutableData can reallocate) and saves sizes before appends

#include "dobby.h"
#include "PatchNonJB.h"

#include <libgen.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach-o/dyld.h>
#include <mach/vm_page_size.h>
#include <Foundation/Foundation.h>
#include <pthread.h>
#include <cstring>
#include <cstdlib>
#include <cstdint>

#pragma GCC diagnostic ignored "-Warc-performSelector-leaks"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wincomplete-implementation"
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#pragma GCC diagnostic ignored "-W#warnings"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wformat"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"

#ifndef NSSENCRYPT
#define NSSENCRYPT(str) @str
#endif

// C++ declarations matching symbols in lib/libdobby.a
int dobby_create_instrument_bridge(void *targetData);
bool dobby_static_inline_hook(StaticInlineHookBlock *hookBlock,
                              StaticInlineHookBlock *hookBlockRVA,
                              unsigned long long funcRVA,
                              void *funcData,
                              unsigned long long targetRVA,
                              void *targetData,
                              unsigned long long InstrumentBridgeRVA,
                              void *patchBytes,
                              int patchSize);

#define STATIC_HOOK_CODEPAGE_SIZE PAGE_SIZE
#define STATIC_HOOK_DATAPAGE_SIZE PAGE_SIZE

// ============================================================
// Process-wide cache — guarded by g_lock
// ============================================================
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSString*, NSMutableData*>* gCache = nil;      // fullPath -> macho
static NSMutableDictionary<NSString*, NSString*>*      gSavePaths = nil; // fullPath -> save path

static void ensure_cache(void)
{
    if (!gCache) {
        gCache = [[NSMutableDictionary alloc] init];
        gSavePaths = [[NSMutableDictionary alloc] init];
    }
}

// ============================================================
// RVA ↔ data helpers
// ============================================================
uint64_t va2rva(struct mach_header_64* header, uint64_t va)
{
    uint64_t rva = va;
    uint64_t header_vaddr = UINT64_MAX;

    struct load_command* lc = (struct load_command*)((UInt64)header + sizeof(*header));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)lc;
            if (seg->fileoff == 0 && seg->filesize > 0) {
                if (header_vaddr != UINT64_MAX) return 0;
                header_vaddr = seg->vmaddr;
            }
        }
        lc = (struct load_command*)((char*)lc + lc->cmdsize);
    }
    if (header_vaddr != UINT64_MAX) rva -= header_vaddr;
    return rva;
}

void* rva2data(struct mach_header_64* header, uint64_t rva)
{
    uint64_t header_vaddr = UINT64_MAX;
    struct load_command* lc = (struct load_command*)((UInt64)header + sizeof(*header));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)lc;
            if (seg->fileoff == 0 && seg->filesize > 0) {
                if (header_vaddr != UINT64_MAX) return NULL;
                header_vaddr = seg->vmaddr;
            }
        }
        lc = (struct load_command*)((char*)lc + lc->cmdsize);
    }
    if (header_vaddr != UINT64_MAX) rva += header_vaddr;

    lc = (struct load_command*)((UInt64)header + sizeof(*header));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)lc;
            uint64_t seg_vmaddr_start = seg->vmaddr;
            uint64_t seg_vmaddr_end   = seg_vmaddr_start + seg->vmsize;
            if ((uint64_t)rva >= seg_vmaddr_start && (uint64_t)rva < seg_vmaddr_end) {
                uint64_t offset = (uint64_t)rva - seg_vmaddr_start;
                if (offset > seg->filesize) return NULL;
                return (void*)((uint64_t)header + seg->fileoff + offset);
            }
        }
        lc = (struct load_command*)((char*)lc + lc->cmdsize);
    }
    return NULL;
}

// ============================================================
// Image path resolution
//   - absolute path → use as-is
//   - relative with '/' → bundle + rel, existence-checked
//   - basename → match loaded images (name or name.dylib);
//     fallback to bundle patterns (Framework / Frameworks/*.dylib)
// ============================================================
static NSString* resolve_image_path(const char* name_or_path)
{
    if (!name_or_path || !name_or_path[0]) return nil;
    NSString* bundle = NSBundle.mainBundle.bundlePath;

    if (name_or_path[0] == '/') {
        NSString* full = [NSString stringWithUTF8String:name_or_path];
        if ([NSFileManager.defaultManager fileExistsAtPath:full]) return full;
        return nil;
    }

    if (strchr(name_or_path, '/')) {
        NSString* full = [bundle stringByAppendingPathComponent:
                          [NSString stringWithUTF8String:name_or_path]];
        if ([NSFileManager.defaultManager fileExistsAtPath:full]) return full;
        return nil;
    }

    size_t nlen = strlen(name_or_path);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* full = _dyld_get_image_name(i);
        if (!full) continue;
        const char* base = strrchr(full, '/');
        base = base ? base + 1 : full;
        if (strcmp(base, name_or_path) == 0)
            return [NSString stringWithUTF8String:full];
        if (strncmp(base, name_or_path, nlen) == 0 &&
            strcmp(base + nlen, ".dylib") == 0)
            return [NSString stringWithUTF8String:full];
    }

    NSString* name = [NSString stringWithUTF8String:name_or_path];
    NSArray<NSString*>* patterns = @[
        [NSString stringWithFormat:@"Frameworks/%@.framework/%@", name, name],
        [NSString stringWithFormat:@"Frameworks/%@.dylib", name],
        [NSString stringWithFormat:@"Frameworks/%@", name],
        name,
    ];
    for (NSString* pat in patterns) {
        NSString* full = [bundle stringByAppendingPathComponent:pat];
        if ([NSFileManager.defaultManager fileExistsAtPath:full]) return full;
    }
    return nil;
}

static NSString* relative_from_bundle(NSString* full_path)
{
    NSString* bundle = NSBundle.mainBundle.bundlePath;
    if ([full_path hasPrefix:bundle]) {
        NSString* rel = [full_path substringFromIndex:bundle.length];
        if ([rel hasPrefix:@"/"]) rel = [rel substringFromIndex:1];
        return rel;
    }
    return [full_path lastPathComponent];
}

// ============================================================
// Load Mach-O (extract first ARM64 slice from fat, if needed)
// Accepts arm64 and arm64e — checks CPU_TYPE only, not subtype.
// ============================================================
NSMutableData* load_macho_data(NSString* path)
{
    NSMutableData* macho = [NSMutableData dataWithContentsOfFile:path];
    if (!macho) return nil;

    UInt32 magic = *(uint32_t*)macho.mutableBytes;

    if (magic == FAT_CIGAM) {
        struct fat_header* fathdr = (struct fat_header*)macho.mutableBytes;
        struct fat_arch* archdr = (struct fat_arch*)((UInt64)fathdr + sizeof(*fathdr));
        uint32_t nfat = __builtin_bswap32(fathdr->nfat_arch);
        for (uint32_t i = 0; i < nfat; i++) {
            if (__builtin_bswap32(archdr[i].cputype) == CPU_TYPE_ARM64) {
                uint32_t off = __builtin_bswap32(archdr[i].offset);
                uint32_t sz  = __builtin_bswap32(archdr[i].size);
                return [NSMutableData dataWithData:
                        [macho subdataWithRange:NSMakeRange(off, sz)]];
            }
        }
        return nil;
    }

    if (magic == FAT_CIGAM_64) {
        struct fat_header* fathdr = (struct fat_header*)macho.mutableBytes;
        struct fat_arch_64* archdr = (struct fat_arch_64*)((UInt64)fathdr + sizeof(*fathdr));
        uint32_t nfat = __builtin_bswap32(fathdr->nfat_arch);
        for (uint32_t i = 0; i < nfat; i++) {
            if (__builtin_bswap32(archdr[i].cputype) == CPU_TYPE_ARM64) {
                uint64_t off = __builtin_bswap64(archdr[i].offset);
                uint64_t sz  = __builtin_bswap64(archdr[i].size);
                return [NSMutableData dataWithData:
                        [macho subdataWithRange:NSMakeRange(off, sz)]];
            }
        }
        return nil;
    }

    if (magic == MH_MAGIC_64) return macho;
    return nil;
}

// ============================================================
// Append __HOOK_TEXT and __HOOK_DATA segments
// ============================================================
NSMutableData* add_hook_section(NSMutableData* macho)
{
    struct mach_header_64* header = (struct mach_header_64*)macho.mutableBytes;

    uint64_t vm_end = 0;
    uint64_t min_section_offset = 0;
    uint64_t linkedit_cmd_offset = 0;
    uint64_t linkedit_fileoff = 0;
    uint64_t linkedit_filesize = 0;
    bool     found_linkedit = false;

    struct load_command* lc = (struct load_command*)((UInt64)header + sizeof(*header));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit_cmd_offset = (uint64_t)seg - ((uint64_t)header + sizeof(*header));
                linkedit_fileoff = seg->fileoff;
                linkedit_filesize = seg->filesize;
                found_linkedit = true;
            } else if (seg->vmsize && vm_end < (seg->vmaddr + seg->vmsize)) {
                vm_end = seg->vmaddr + seg->vmsize;
            }

            struct section_64* sec = (struct section_64*)((uint64_t)seg + sizeof(*seg));
            for (uint32_t j = 0; j < seg->nsects; j++)
                if (min_section_offset < sec[j].offset)
                    min_section_offset = sec[j].offset;
        }
        lc = (struct load_command*)((char*)lc + lc->cmdsize);
    }
    if (!found_linkedit || !min_section_offset || !vm_end) return nil;

    uint32_t orig_ncmds = header->ncmds;
    uint32_t orig_sizeofcmds = header->sizeofcmds;

    // Snapshot load commands BEFORE we mutate anything.
    unsigned char* cmds = (unsigned char*)malloc(orig_sizeofcmds);
    memcpy(cmds, (unsigned char*)header + sizeof(*header), orig_sizeofcmds);

    NSRange linkedit_range = NSMakeRange(linkedit_fileoff, linkedit_filesize);
    NSData* linkedit_data = [macho subdataWithRange:linkedit_range];

    [macho replaceBytesInRange:linkedit_range withBytes:nil length:0];

    // Re-fetch header after possible buffer reallocation.
    header = (struct mach_header_64*)macho.mutableBytes;

    struct segment_command_64 text_seg = {
        .cmd      = LC_SEGMENT_64,
        .cmdsize  = sizeof(struct segment_command_64) + sizeof(struct section_64),
        .segname  = {"__HOOK_TEXT"},
        .vmaddr   = vm_end,
        .vmsize   = STATIC_HOOK_CODEPAGE_SIZE,
        .fileoff  = macho.length,
        .filesize = STATIC_HOOK_CODEPAGE_SIZE,
        .maxprot  = VM_PROT_READ | VM_PROT_EXECUTE,
        .initprot = VM_PROT_READ | VM_PROT_EXECUTE,
        .nsects   = 1,
        .flags    = 0
    };
    struct section_64 text_sec = {
        .sectname = {"__hook_text"},
        .segname  = {"__HOOK_TEXT"},
        .addr     = text_seg.vmaddr,
        .size     = text_seg.vmsize,
        .offset   = (uint32_t)text_seg.fileoff,
        .align    = 0, .reloff = 0, .nreloc = 0,
        .flags    = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        .reserved1 = 0, .reserved2 = 0, .reserved3 = 0
    };
    struct segment_command_64 data_seg = {
        .cmd      = LC_SEGMENT_64,
        .cmdsize  = sizeof(struct segment_command_64) + sizeof(struct section_64),
        .segname  = {"__HOOK_DATA"},
        .vmaddr   = text_seg.vmaddr + text_seg.vmsize,
        .vmsize   = STATIC_HOOK_DATAPAGE_SIZE,
        .fileoff  = text_seg.fileoff + text_seg.filesize,
        .filesize = STATIC_HOOK_DATAPAGE_SIZE,
        .maxprot  = VM_PROT_READ | VM_PROT_WRITE,
        .initprot = VM_PROT_READ | VM_PROT_WRITE,
        .nsects   = 1,
        .flags    = 0
    };
    struct section_64 data_sec = {
        .sectname = {"__hook_data"},
        .segname  = {"__HOOK_DATA"},
        .addr     = data_seg.vmaddr,
        .size     = data_seg.vmsize,
        .offset   = (uint32_t)data_seg.fileoff,
        .align    = 0, .reloff = 0, .nreloc = 0,
        .flags    = 0,
        .reserved1 = 0, .reserved2 = 0, .reserved3 = 0
    };

    unsigned char* patch = (unsigned char*)header + sizeof(*header) + linkedit_cmd_offset;
    memcpy(patch, &text_seg, sizeof(text_seg)); patch += sizeof(text_seg);
    memcpy(patch, &text_sec, sizeof(text_sec)); patch += sizeof(text_sec);
    memcpy(patch, &data_seg, sizeof(data_seg)); patch += sizeof(data_seg);
    memcpy(patch, &data_sec, sizeof(data_sec)); patch += sizeof(data_sec);
    memcpy(patch, cmds + linkedit_cmd_offset, orig_sizeofcmds - linkedit_cmd_offset);
    free(cmds);

    struct segment_command_64* linkedit_seg = (struct segment_command_64*)patch;
    header->ncmds = orig_ncmds + 2;
    header->sizeofcmds = orig_sizeofcmds + text_seg.cmdsize + data_seg.cmdsize;

    linkedit_seg->fileoff = macho.length + text_seg.filesize + data_seg.filesize;
    linkedit_seg->vmaddr  = vm_end + text_seg.vmsize + data_seg.vmsize;

    uint64_t fixoffset = text_seg.filesize + data_seg.filesize;
    struct load_command* load_cmd = (struct load_command*)((uint64_t)header + sizeof(*header));
    for (uint32_t i = 0; i < header->ncmds;
         i++, load_cmd = (struct load_command*)((uint64_t)load_cmd + load_cmd->cmdsize)) {
        switch (load_cmd->cmd) {
            case LC_DYLD_INFO:
            case LC_DYLD_INFO_ONLY: {
                struct dyld_info_command* tmp = (struct dyld_info_command*)load_cmd;
                tmp->rebase_off    += fixoffset;
                tmp->bind_off      += fixoffset;
                if (tmp->weak_bind_off) tmp->weak_bind_off += fixoffset;
                if (tmp->lazy_bind_off) tmp->lazy_bind_off += fixoffset;
                if (tmp->export_off)    tmp->export_off    += fixoffset;
            } break;
            case LC_SYMTAB: {
                struct symtab_command* tmp = (struct symtab_command*)load_cmd;
                if (tmp->symoff) tmp->symoff += fixoffset;
                if (tmp->stroff) tmp->stroff += fixoffset;
            } break;
            case LC_DYSYMTAB: {
                struct dysymtab_command* tmp = (struct dysymtab_command*)load_cmd;
                if (tmp->tocoff)         tmp->tocoff         += fixoffset;
                if (tmp->modtaboff)      tmp->modtaboff      += fixoffset;
                if (tmp->extrefsymoff)   tmp->extrefsymoff   += fixoffset;
                if (tmp->indirectsymoff) tmp->indirectsymoff += fixoffset;
                if (tmp->extreloff)      tmp->extreloff      += fixoffset;
                if (tmp->locreloff)      tmp->locreloff      += fixoffset;
            } break;
            case LC_FUNCTION_STARTS:
            case LC_DATA_IN_CODE:
            case LC_CODE_SIGNATURE:
            case LC_SEGMENT_SPLIT_INFO:
            case LC_DYLIB_CODE_SIGN_DRS:
            case LC_LINKER_OPTIMIZATION_HINT: {
                struct linkedit_data_command* tmp = (struct linkedit_data_command*)load_cmd;
                if (tmp->dataoff) tmp->dataoff += fixoffset;
            } break;
        }
    }

    if (min_section_offset < (sizeof(struct mach_header_64) + header->sizeofcmds))
        return nil;

    // Save sizes BEFORE appends — appends may reallocate the buffer.
    uint64_t text_vmsize = text_seg.vmsize;
    uint64_t data_vmsize = data_seg.vmsize;

    unsigned char* codepage = (unsigned char*)malloc(text_vmsize);
    memset(codepage, 0xFF, text_vmsize);
    [macho appendBytes:codepage length:text_vmsize];
    free(codepage);

    unsigned char* datapage = (unsigned char*)malloc(data_vmsize);
    memset(datapage, 0, data_vmsize);
    [macho appendBytes:datapage length:data_vmsize];
    free(datapage);

    [macho appendData:linkedit_data];
    return macho;
}

// ============================================================
// Helpers
// ============================================================
bool hex2bytes(const char* bytes, unsigned char* buffer)
{
    size_t len = strlen(bytes);
    for (size_t i = 0; i < len; i++) {
        char _byte = bytes[i];
        if (_byte >= '0' && _byte <= '9')      _byte -= '0';
        else if (_byte >= 'a' && _byte <= 'f') _byte -= 'a' - 10;
        else if (_byte >= 'A' && _byte <= 'F') _byte -= 'A' - 10;
        else return false;

        buffer[i / 2] &= (i + 1) % 2 ? 0x0F : 0xF0;
        buffer[i / 2] |= _byte << (((i + 1) % 2) * 4);
    }
    return true;
}

uint64_t calc_patch_hash(uint64_t vaddr, const char* patch)
{
    return [[[NSString stringWithUTF8String:patch] lowercaseString] hash] ^ vaddr;
}

// ============================================================
// InitOffsetForPatchHook — patch in memory (run 1)
//   Returns nil on success, error message on failure.
//   File write is deferred to FlushPatchHook().
// ============================================================
NSString* InitOffsetForPatchHook(const char* machoPath, uint64_t vaddr, const char* patch)
{
    pthread_mutex_lock(&g_lock);
    ensure_cache();

    NSString* fullPath = resolve_image_path(machoPath);
    if (!fullPath) {
        pthread_mutex_unlock(&g_lock);
        return [NSString stringWithFormat:NSSENCRYPT("Can't resolve image: %s"), machoPath];
    }

    NSMutableData* macho = gCache[fullPath];
    if (!macho) {
        macho = load_macho_data(fullPath);
        if (!macho) {
            pthread_mutex_unlock(&g_lock);
            return [NSString stringWithFormat:NSSENCRYPT("Can't read file:\n%s"),
                    fullPath.UTF8String];
        }
        gCache[fullPath] = macho;

        NSString* rel = relative_from_bundle(fullPath);
        gSavePaths[fullPath] = [NSString stringWithFormat:
                                NSSENCRYPT("%@/Documents/PATCH-NONJB/%@"),
                                NSHomeDirectory(), rel];
    }

    uint32_t cryptid = 0;
    struct mach_header_64* header = NULL;
    struct segment_command_64* text_seg = NULL;
    struct segment_command_64* data_seg = NULL;

    while (true) {
        header = (struct mach_header_64*)macho.mutableBytes;
        text_seg = NULL;
        data_seg = NULL;
        cryptid = 0;

        struct load_command* lc = (struct load_command*)((UInt64)header + sizeof(*header));
        for (uint32_t i = 0; i < header->ncmds; i++) {
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)lc;
                if (strcmp(seg->segname, "__HOOK_TEXT") == 0) text_seg = seg;
                if (strcmp(seg->segname, "__HOOK_DATA") == 0) data_seg = seg;
            }
            if (lc->cmd == LC_ENCRYPTION_INFO_64) {
                struct encryption_info_command_64* info =
                    (struct encryption_info_command_64*)lc;
                cryptid = info->cryptid;
            }
            lc = (struct load_command*)((char*)lc + lc->cmdsize);
        }
        if (text_seg && data_seg) break;
        macho = add_hook_section(macho);
        if (!macho) {
            [gCache removeObjectForKey:fullPath];
            pthread_mutex_unlock(&g_lock);
            return NSSENCRYPT("add_hook_section error!");
        }
        gCache[fullPath] = macho;
    }

    if (cryptid != 0) {
        [gCache removeObjectForKey:fullPath];
        pthread_mutex_unlock(&g_lock);
        return NSSENCRYPT("this app is not decrypted!");
    }

    uint64_t funcRVA = vaddr & ~(4 - 1);
    void* funcData = rva2data(header, funcRVA);
    if (!funcData) {
        [gCache removeObjectForKey:fullPath];
        pthread_mutex_unlock(&g_lock);
        return NSSENCRYPT("Invalid offset!");
    }

    NSMutableData* patchBytes = nil;
    void* patch_bytes = NULL;
    uint64_t patch_size = 0;

    if (patch && patch[0]) {
        uint64_t patch_end = vaddr + (strlen(patch) + 1) / 2;
        uint64_t code_end = (patch_end + 4 - 1) & ~(4 - 1);
        patch_size = code_end - funcRVA;

        patchBytes = [[NSMutableData alloc] initWithLength:patch_size];
        patch_bytes = patchBytes.mutableBytes;
        memcpy(patch_bytes, funcData, patch_size);
        if (!hex2bytes(patch, (uint8_t*)patch_bytes + vaddr % 4)) {
            [gCache removeObjectForKey:fullPath];
            pthread_mutex_unlock(&g_lock);
            return NSSENCRYPT("The bytes to patch are incorrect!");
        }
    } else if (vaddr % 4) {
        [gCache removeObjectForKey:fullPath];
        pthread_mutex_unlock(&g_lock);
        return NSSENCRYPT("The offset is not aligned!");
    }

    uint64_t targetRVA = va2rva(header, text_seg->vmaddr);
    void* targetData = rva2data(header, targetRVA);
    uint64_t InstrumentBridgeRVA = targetRVA;

    uint64_t dataRVA = va2rva(header, data_seg->vmaddr);
    void* dataData = rva2data(header, dataRVA);

    StaticInlineHookBlock* hookBlock = (StaticInlineHookBlock*)dataData;
    StaticInlineHookBlock* hookBlockRVA = NULL;

    for (size_t i = 0; i < STATIC_HOOK_CODEPAGE_SIZE / sizeof(StaticInlineHookBlock); i++) {
        if (hookBlock[i].hook_vaddr == funcRVA) {
            if (patch && patch[0] &&
                hookBlock[i].patch_hash != calc_patch_hash(vaddr, patch)) {
                pthread_mutex_unlock(&g_lock);
                return NSSENCRYPT("The bytes to patch have changed, revert to original file and try again");
            }
            // Already patched with the same parameters — idempotent success.
            pthread_mutex_unlock(&g_lock);
            return nil;
        }

        if (funcRVA > hookBlock[i].hook_vaddr &&
            (funcRVA < (hookBlock[i].hook_vaddr + hookBlock[i].hook_size) ||
             funcRVA < (hookBlock[i].hook_vaddr + hookBlock[i].patch_size))) {
            pthread_mutex_unlock(&g_lock);
            return NSSENCRYPT("The offset is occupied!");
        }

        if (hookBlock[i].hook_vaddr == 0) {
            hookBlock = &hookBlock[i];
            hookBlockRVA = (StaticInlineHookBlock*)(dataRVA + i * sizeof(StaticInlineHookBlock));

            if (i == 0) {
                int codesize = dobby_create_instrument_bridge(targetData);
                targetRVA += codesize;
                targetData = (void*)((uint8_t*)targetData + codesize);
            } else {
                StaticInlineHookBlock* lastBlock = hookBlock - 1;
                targetRVA = lastBlock->code_vaddr + lastBlock->code_size;
                targetData = rva2data(header, targetRVA);
            }
            break;
        }
    }

    if (!hookBlockRVA) {
        pthread_mutex_unlock(&g_lock);
        return NSSENCRYPT("HOOK count full!");
    }

    if (!dobby_static_inline_hook(hookBlock, hookBlockRVA, funcRVA, funcData,
                                  targetRVA, targetData, InstrumentBridgeRVA,
                                  patch_bytes, (int)patch_size)) {
        [gCache removeObjectForKey:fullPath];
        pthread_mutex_unlock(&g_lock);
        return NSSENCRYPT("can not patch the offset");
    }

    if (patch && patch[0]) {
        hookBlock->patch_size = patch_size;
        hookBlock->patch_hash = calc_patch_hash(vaddr, patch);
    }

    pthread_mutex_unlock(&g_lock);
    return nil;   // success
}

// ============================================================
// FlushPatchHook — write all cached, patched machos to Documents.
// Call once at the end of the install loop.
// ============================================================
int FlushPatchHook(void)
{
    pthread_mutex_lock(&g_lock);
    int written = 0;

    if (gCache && gSavePaths) {
        for (NSString* fullPath in gCache) {
            NSString* savePath = gSavePaths[fullPath];
            if (!savePath) continue;
            NSMutableData* macho = gCache[fullPath];

            NSString* saveDir = [savePath stringByDeletingLastPathComponent];
            [NSFileManager.defaultManager createDirectoryAtPath:saveDir
                                    withIntermediateDirectories:YES
                                                     attributes:nil
                                                          error:nil];

            if ([macho writeToFile:savePath atomically:NO]) written++;
        }
    }

    pthread_mutex_unlock(&g_lock);
    return written;
}

// ============================================================
// Runtime lookups
// ============================================================
void* find_module_by_path(const char* machoPath)
{
    NSString* full = resolve_image_path(machoPath);
    if (!full) return NULL;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* fpath = _dyld_get_image_name(i);
        if (!fpath) continue;
        if ([full isEqualToString:[NSString stringWithUTF8String:fpath]])
            return (void*)_dyld_get_image_header(i);
    }
    return NULL;
}

StaticInlineHookBlock* find_hook_block(void* base, uint64_t vaddr)
{
    struct segment_command_64* text_seg = NULL;
    struct segment_command_64* data_seg = NULL;
    struct mach_header_64* header = (struct mach_header_64*)base;

    struct load_command* lc = (struct load_command*)((UInt64)header + sizeof(*header));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)lc;
            if (strcmp(seg->segname, "__HOOK_TEXT") == 0) text_seg = seg;
            if (strcmp(seg->segname, "__HOOK_DATA") == 0) data_seg = seg;
        }
        lc = (struct load_command*)((char*)lc + lc->cmdsize);
    }
    if (!text_seg || !data_seg) return NULL;

    StaticInlineHookBlock* hookBlock =
        (StaticInlineHookBlock*)((uint64_t)header + va2rva(header, data_seg->vmaddr));
    for (size_t i = 0; i < STATIC_HOOK_CODEPAGE_SIZE / sizeof(StaticInlineHookBlock); i++) {
        if (hookBlock[i].hook_vaddr == (uint64_t)vaddr)
            return &hookBlock[i];
    }
    return NULL;
}

// ============================================================
// Public runtime API
// ============================================================
BOOL PatchOffset(const char* machoPath, uint64_t vaddr, const char* patch, bool isOn)
{
    void* base = find_module_by_path(machoPath);
    if (!base) return NO;

    StaticInlineHookBlock* hookBlock = find_hook_block(base, vaddr & ~3);
    if (!hookBlock) return NO;

    if (hookBlock->patch_hash != calc_patch_hash(vaddr, patch)) return NO;

    if (isOn)
        hookBlock->target_replace = (void*)((uint64_t)base + hookBlock->patched_vaddr);
    else
        hookBlock->target_replace = NULL;

    return YES;
}

void* HookOffset(const char* machoPath, uint64_t vaddr, void* replace)
{
    void* base = find_module_by_path(machoPath);
    if (!base) return NULL;

    StaticInlineHookBlock* hookBlock = find_hook_block(base, vaddr);
    if (!hookBlock) return NULL;

    hookBlock->target_replace = replace;
    return (void*)((uint64_t)base + hookBlock->original_vaddr);
}
