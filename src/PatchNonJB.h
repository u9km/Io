// PatchNonJB.h — minimal, matches PatchNonJB.mm
#ifndef PATCH_NONJB_H
#define PATCH_NONJB_H

#include <cstddef>
#include <mach/mach.h>

#ifdef __cplusplus
extern "C" {
#endif

// مساعد قديم — ما زال مُنفَّذاً في PatchNonJB.mm لأجل نداءات تاريخية.
// ano_hook.mm يستخدم hex2bytes_sized الخاص به؛ هذا ليس على المسار الساخن.
bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size);

// اجعل [addr, addr+size) قابل للقراءة+الكتابة+التنفيذ عبر COW.
// pnjb_resolve() في ano_hook.mm يبحث عن هذا الاسم بالضبط — إن وُجد،
// مسار الترقيع يناديه؛ وإن لم يوجد، يتراجع إلى vm_protect(R|W|X|COPY) الخام.
// يُعيد KERN_SUCCESS عند النجاح.
kern_return_t patchnonjb_make_rwx(void* addr, size_t size);

#ifdef __cplusplus
}
#endif

#endif
