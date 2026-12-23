// PatchNonJB.mm — hex2bytes + مدخل rwx الذي يبحث عنه pnjb_resolve().
// إطار الـ static inline hook (dobby وما شابه) أُزيل — ano_hook.mm
// يرقّع الذاكرة الحيّة مباشرة ويحتاج فقط هذين التصديرين.

#include "PatchNonJB.h"
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <mach/mach.h>
#include <mach/vm_page_size.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

extern "C" bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size) {
    if (!hex || !buffer) return false;
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0) return false;

    size_t n = len / 2;
    if (n > buffer_size) return false;

    // تحقّق مُسبق قبل الكتابة — يتفادى الكتابة الجزئية عند وجود حرف فاسد
    // في منتصف السلسلة.
    for (size_t i = 0; i < n; i++) {
        if (hex_nibble(hex[i*2]) < 0 || hex_nibble(hex[i*2+1]) < 0) return false;
    }
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i*2]);
        int lo = hex_nibble(hex[i*2+1]);
        buffer[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

// pnjb_resolve() في ano_hook.mm يبحث عن هذا الاسم أولاً.
// التوقيع يطابق typedef المتوقّع: kern_return_t (*)(void*, size_t).
//
// السلوك: حاذِ النطاق على حدود الصفحات، ثم vm_protect(R|W|X|COPY).
// VM_PROT_COPY يُنشئ نسخة خاصة مجهولة من صفحات __TEXT — النواة حينئذ
// تسمح بـ RWX على النسخة لأنها لم تعد موقّعة رقمياً من الصورة الأصلية.
// هذه هي التقنية القياسية على iOS غير المكسور.
extern "C" kern_return_t patchnonjb_make_rwx(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) {
        return KERN_INVALID_ADDRESS;
    }
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);

    return vm_protect(mach_task_self(), start, span, false,
                       VM_PROT_READ | VM_PROT_WRITE |
                       VM_PROT_EXECUTE | VM_PROT_COPY);
}
