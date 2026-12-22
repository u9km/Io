// AnoHook.mm — iOS arm64 non-jailbroken GOT hook for AnoSDK functions
// Technique: fishhook-style rebinding of __la_symbol_ptr / __got
// Patches data segments only — no code signing issue, no jailbreak needed
// Build: clang -target arm64-apple-ios14.0 -dynamiclib -framework Foundation

#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <mach-o/nlist.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <cstring>
#include <cstdint>

struct rebinding {
    const char* symbol_name;
    void*       replacement;
};

// Returns 0 in x0 on arm64 — caller reads 0 for int, bool, void*, void.
extern "C" void* anohook_stub_zero(void) { return nullptr; }

static const struct rebinding kRebindings[] = {
    { "_AnoSDKGetReportData",          reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKGetReportData2",         reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKGetReportData3",         reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKGetReportData4",         reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKDelReportData",          reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKDelReportData3",         reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKDelReportData4",         reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKSetUserInfo",            reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKSetUserInfoWithLicense", reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKOnPause",                reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKOnResume",               reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKOnRecvSignature",        reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKRegistInfoListener",     reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKFree",                   reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKInit",                   reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKInitEx",                 reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKIoctl",                  reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKIoctlOld",               reinterpret_cast<void*>(&anohook_stub_zero) },
    { "_AnoSDKOnRecvData",             reinterpret_cast<void*>(&anohook_stub_zero) },
};

static constexpr size_t kRebindCount = sizeof(kRebindings) / sizeof(kRebindings[0]);

// Make a data page writable via COW — safe on non-jailbroken iOS
static bool make_writable(void* addr, size_t size) {
    vm_address_t page = (vm_address_t)addr & ~((vm_address_t)vm_page_size - 1);
    vm_size_t ps = size + ((vm_address_t)addr - page);
    ps = (ps + vm_page_size - 1) & ~((vm_address_t)vm_page_size - 1);
    return vm_protect(mach_task_self(), page, ps, false,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS;
}

static void process_image(const struct mach_header* mh, intptr_t slide) {
    const struct mach_header_64* header = (const struct mach_header_64*)mh;
    if (header->magic != MH_MAGIC_64) return;

    struct symtab_command*    symtab   = nullptr;
    struct dysymtab_command*  dysymtab = nullptr;
    struct segment_command_64* linkedit = nullptr;

    const struct load_command* cmd = (const struct load_command*)(header + 1);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        switch (cmd->cmd) {
            case LC_SYMTAB:     symtab   = (struct symtab_command*)cmd;   break;
            case LC_DYSYMTAB:   dysymtab = (struct dysymtab_command*)cmd; break;
            case LC_SEGMENT_64: {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                if (strcmp(seg->segname, "__LINKEDIT") == 0) linkedit = seg;
                break;
            }
        }
        cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
    }
    if (!symtab || !dysymtab || !linkedit) return;

    const char* linkedit_base = (const char*)((uintptr_t)slide + linkedit->vmaddr);
    const struct nlist_64* sym_table = (const struct nlist_64*)(linkedit_base + symtab->symoff);
    const char*            str_table = linkedit_base + symtab->stroff;
    const uint32_t*        ind_table = (const uint32_t*)(linkedit_base + dysymtab->indirectsymoff);

    cmd = (const struct load_command*)(header + 1);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (cmd->cmd != LC_SEGMENT_64) {
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
            continue;
        }
        struct segment_command_64* seg = (struct segment_command_64*)cmd;
        if (strcmp(seg->segname, "__DATA") != 0 &&
            strcmp(seg->segname, "__DATA_CONST") != 0) {
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
            continue;
        }

        struct section_64* sect = (struct section_64*)(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; j++, sect++) {
            uint32_t type = sect->flags & SECTION_TYPE;
            if (type != S_LAZY_SYMBOL_POINTERS &&
                type != S_NON_LAZY_SYMBOL_POINTERS) continue;

            void**   ptrs      = (void**)((uintptr_t)slide + sect->addr);
            uint32_t n         = (uint32_t)(sect->size / sizeof(void*));
            uint32_t ind_start = sect->reserved1;

            for (uint32_t k = 0; k < n; k++) {
                uint32_t sym_idx = ind_table[ind_start + k];
                if (sym_idx & INDIRECT_SYMBOL_LOCAL) continue;
                if (sym_idx & INDIRECT_SYMBOL_ABS)   continue;

                const char* sym_name = str_table + sym_table[sym_idx].n_un.n_strx;

                for (size_t r = 0; r < kRebindCount; r++) {
                    if (strcmp(sym_name, kRebindings[r].symbol_name) != 0) continue;
                    if (ptrs[k] == kRebindings[r].replacement) continue;

                    void** slot = &ptrs[k];
                    if (!make_writable(slot, sizeof(void*))) {
                        NSLog(@"[AnoHook] vm_protect FAILED for %s", sym_name);
                        continue;
                    }
                    void* old_val = *slot;
                    *slot = kRebindings[r].replacement;
                    NSLog(@"[AnoHook] rebound %s @ %p  %p -> %p",
                          sym_name, slot, old_val, kRebindings[r].replacement);
                }
            }
        }
        cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
    }
}

static void on_image_added(const struct mach_header* mh, intptr_t slide) {
    @autoreleasepool {
        process_image(mh, slide);
    }
}

__attribute__((constructor))
static void anohook_init(void) {
    @autoreleasepool {
        NSLog(@"[AnoHook] init — registering image callback");
        _dyld_register_func_for_add_image(&on_image_added);
    }
}
