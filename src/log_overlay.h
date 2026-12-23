// log_overlay.h — AnoHook Pro Telemetry HUD interface
// v2 — declarations complete; adds HUDLogSetSuspendMode, stdbool for C,
//       time.h at top, timer destructor no longer uses builtin_return_address.

#pragma once
#import <Foundation/Foundation.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

void install_log_overlay(void);

// متوافقة 100% مع كودك القديم
void HUDLog(int level, const char* fmt, ...) __attribute__((format(printf, 2, 3)));

// سجل مفصل بالموقع والملف والدالة وعنوان الاستدعاء
void HUDLogEx(int level,
              const char* file,
              int line,
              const char* func,
              const void* callerAddr,
              const char* fmt, ...) __attribute__((format(printf, 6, 7)));

// طباعة ذاكرة Hex + ASCII مع العنوان الفعلي
void HUDLogHex(int level, const char* label, const void* data, size_t len);

// تحليل مؤشر (اسم المكتبة + الأوفست بدون ASLR + اسم الرمز)
void HUDLogAddr(int level, const char* label, const void* addr);

// طباعة Call Stack كامل مع فك الأوفستات عبر dladdr
void HUDLogBacktrace(int level, const char* reason, int maxFrames);

// الحصول على مسار ملف السجل المحفوظ حالياً داخل Documents
const char* HUDLogGetFilePath(void);

// تفعيل/تعطيل NSLog أثناء نافذة تعليق الخيوط (يمنع جمود os_log).
// ano_hook.mm يناديها قبل/بعد patch_with_suspend اختيارياً.
// إن لم تُنادَ، g_suspend_mode يبقى false والسلوك الافتراضي كما هو.
void HUDLogSetSuspendMode(bool suspended);

#ifdef __cplusplus
}

// مؤقت قياس أداء تلقائي (RAII) خاص بـ Objective-C++
class AnoHookScopeTimer {
public:
    AnoHookScopeTimer(const char* name, const char* file, int line, const char* func)
        : name_(name), file_(file), line_(line), func_(func) {
        clock_gettime(CLOCK_MONOTONIC, &start_);
    }
    ~AnoHookScopeTimer() {
        struct timespec end;
        clock_gettime(CLOCK_MONOTONIC, &end);
        double us = (end.tv_sec - start_.tv_sec) * 1e6 +
                    (end.tv_nsec - start_.tv_nsec) / 1e3;
        // __builtin_return_address(0) داخل destructor يُعيد عنوان cleanup
        // الحاوية، ليس مفيداً. الملف/السطر/الدالة كافية للسياق — مرّر NULL.
        if (us >= 1000.0) {
            HUDLogEx('D', file_, line_, func_, NULL,
                     "⏱ [%s] finished in %.3f ms", name_, us / 1000.0);
        } else {
            HUDLogEx('D', file_, line_, func_, NULL,
                     "⏱ [%s] finished in %.1f µs", name_, us);
        }
    }
private:
    const char* name_;
    const char* file_;
    int line_;
    const char* func_;
    struct timespec start_;
};

#define HUD_CONCAT_IMPL(a, b) a##b
#define HUD_CONCAT(a, b) HUD_CONCAT_IMPL(a, b)
#define HUD_SCOPE_TIMER(label) \
    AnoHookScopeTimer HUD_CONCAT(_hud_timer_, __LINE__)(label, __FILE__, __LINE__, __func__)
#endif

// ماكروز السجلات المتقدمة
#define HUD_INF(fmt, ...)  HUDLogEx('I', __FILE__, __LINE__, __func__, __builtin_return_address(0), fmt, ##__VA_ARGS__)
#define HUD_OK(fmt, ...)   HUDLogEx('O', __FILE__, __LINE__, __func__, __builtin_return_address(0), fmt, ##__VA_ARGS__)
#define HUD_WRN(fmt, ...)  HUDLogEx('W', __FILE__, __LINE__, __func__, __builtin_return_address(0), fmt, ##__VA_ARGS__)
#define HUD_ERR(fmt, ...)  HUDLogEx('E', __FILE__, __LINE__, __func__, __builtin_return_address(0), fmt, ##__VA_ARGS__)
#define HUD_DBG(fmt, ...)  HUDLogEx('D', __FILE__, __LINE__, __func__, __builtin_return_address(0), fmt, ##__VA_ARGS__)
#define HUD_HOOK(fmt, ...) HUDLogEx('H', __FILE__, __LINE__, __func__, __builtin_return_address(0), fmt, ##__VA_ARGS__)

#define HUD_ADDR(label, ptr)      HUDLogAddr('H', label, (const void*)(ptr))
#define HUD_BT(reason)            HUDLogBacktrace('W', reason, 16)
#define HUD_HEX(label, ptr, len)  HUDLogHex('D', label, (const void*)(ptr), (size_t)(len))
