#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// تهيئة مبكرة (تعمل تلقائياً في constructor ويمكن استدعاؤها بأمان أكثر من مرة)
void CrashDiag_Bootstrap(void);

// استدعاؤها من try_build_overlay_on_main() في log_overlay.mm بعد بناء نافذة الـ HUD فعلياً
void CrashDiag_OnHUDReady(void);

// تفعيل sigaltstack تلقائياً للخيط الحالي (يُستدعى داخل append_record_pure_cpp وأي Worker Thread)
void CrashDiag_EnsureThreadAltStack(void);

// مزامنة المرحلة مع sbxk (phase=) لتُحفظ حتى في حالات SIGKILL / OOM / _exit
void CrashDiag_SetPhase(const char* phase);

// تسجيل Breadcrumb من log_overlay.mm (آمن خيطياً وبدون Deadlock مع Signal Handler)
void CrashDiag_RecordBreadcrumb(uint64_t seq, const char* level_tag, const char* thread_tag, const char* body);

// فحص شامل: task_get_exception_ports + thread_get_exception_ports + مالكي sigaction + رموز CrashSight/UQMCrash
void CrashDiag_InspectRuntimeHandlers(const char* stage);

// تثبيت معالجات Layer 2 الاحتياطية:
//   chain_existing = false -> يثبّت فقط على الإشارات غير المحجوزة (SIG_DFL) لعدم مزاحمة _sbxk_on_signal
//   chain_existing = true  -> يلتقط المسجلات + FP Stack Walk بـ Async-Safe ثم يمرّر الإشارة والـ siginfo لـ _sbxk_on_signal
void CrashDiag_InstallFallbackHandlers(bool chain_existing);

// تمرير مؤشرات دوال CrashSight إن كانت محلولة لديك مسبقاً (CS_IsLastCrash_t / CS_GetCrashTid_t)
void CrashDiag_RegisterCrashSightProbes(bool (*is_last_crash_fn)(void), int64_t (*get_crash_tid_fn)(void));

// نقاط مراقبة سلبية تُستدعى من الـ Hooks الحالية لديك (Pass-through Observation)
void CrashDiag_OnUQMCrashInit(void);
void CrashDiag_OnReportExceptionJson(const char* tag, const char* json_payload);
void CrashDiag_OnReportStuck(const char* detail);
void CrashDiag_OnReportLogInfo(const char* msg);

#ifdef __cplusplus
}
#endif
