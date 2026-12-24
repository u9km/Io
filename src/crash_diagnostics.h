// crash_diagnostics.h — Unified 3-Layer iOS arm64 Crash Diagnostics
// v24: + SDK call tracking (RecordSDKCall / MarkBootStep / DumpSDKAnalysis / AnalyzeBootCrash)
// Public C API. Matches crash_diagnostics.mm v24 exactly.
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
//  Bootstrap + lifecycle
// ============================================================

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

// ============================================================
//  Runtime inspection + fallback handlers
// ============================================================

// فحص شامل: task_get_exception_ports + thread_get_exception_ports + مالكي sigaction + رموز CrashSight/UQMCrash
void CrashDiag_InspectRuntimeHandlers(const char* stage);

// تثبيت معالجات Layer 2 الاحتياطية:
//   chain_existing = false -> يثبّت فقط على الإشارات غير المحجوزة (SIG_DFL) لعدم مزاحمة _sbxk_on_signal
//   chain_existing = true  -> يلتقط المسجلات + FP Stack Walk بـ Async-Safe ثم يمرّر الإشارة والـ siginfo لـ _sbxk_on_signal
void CrashDiag_InstallFallbackHandlers(bool chain_existing);

// تمرير مؤشرات دوال CrashSight إن كانت محلولة لديك مسبقاً (CS_IsLastCrash_t / CS_GetCrashTid_t)
void CrashDiag_RegisterCrashSightProbes(bool (*is_last_crash_fn)(void), int64_t (*get_crash_tid_fn)(void));

// ============================================================
//  CrashSight / UQMCrash observation hooks
// ============================================================

// نقاط مراقبة سلبية تُستدعى من الـ Hooks الحالية لديك (Pass-through Observation)
void CrashDiag_OnUQMCrashInit(void);
void CrashDiag_OnReportExceptionJson(const char* tag, const char* json_payload);
void CrashDiag_OnReportStuck(const char* detail);
void CrashDiag_OnReportLogInfo(const char* msg);

// ============================================================
//  [v24] SDK call tracking + boot crash analysis
// ============================================================

// SDK IDs — must match kAnoSDKNames order in ano_hook.mm
#define CD_SDK_ID_GETREPORTDATA       1   // _AnoSDKGetReportData
#define CD_SDK_ID_GETREPORTDATA2      2   // _AnoSDKGetReportData2
#define CD_SDK_ID_GETREPORTDATA3      3   // _AnoSDKGetReportData3
#define CD_SDK_ID_GETREPORTDATA4      4   // _AnoSDKGetReportData4
#define CD_SDK_ID_ONRECVSIG           5   // _AnoSDKOnRecvSignature
#define CD_SDK_ID_DELREPORTDATA       6   // _AnoSDKDelReportData
#define CD_SDK_ID_DELREPORTDATA3      7   // _AnoSDKDelReportData3
#define CD_SDK_ID_DELREPORTDATA4      8   // _AnoSDKDelReportData4
#define CD_SDK_ID_SETUSERINFO         9   // _AnoSDKSetUserInfo
#define CD_SDK_ID_SETUSERINFOLIC      10  // _AnoSDKSetUserInfoWithLicense
#define CD_SDK_ID_ONPAUSE             11  // _AnoSDKOnPause
#define CD_SDK_ID_ONRESUME            12  // _AnoSDKOnResume
#define CD_SDK_ID_REGINFO             13  // _AnoSDKRegistInfoListener
#define CD_SDK_ID_FREE                14  // _AnoSDKFree
#define CD_SDK_ID_INIT                15  // _AnoSDKInit
#define CD_SDK_ID_INITEX              16  // _AnoSDKInitEx
#define CD_SDK_ID_ONRECVDATA          17  // _AnoSDKOnRecvData
#define CD_SDK_ID_IOCTL               18  // _AnoSDKIoctl
#define CD_SDK_ID_IOCTLOLD            19  // _AnoSDKIoctlOld
#define CD_SDK_ID_VMREAD              20  // _vm_read
#define CD_SDK_ID_VMREADOW            21  // _vm_read_overwrite

// Mark a boot milestone (also sets phase + records a breadcrumb).
// Recognised milestone names: "BOTH_DISCOVERED" | "BATCH_START" | "BATCH_DONE" |
// "BOOT_COMPLETE" | "BOOT_TIMEOUT" | "HUD_READY".
// BOOT_COMPLETE / HUD_READY additionally stamp g_boot_complete_ms — used by
// the correlation analyzer to flag SDK calls that happen before boot completes.
void CrashDiag_MarkBootStep(const char* step);

// Record one SDK call. sdk_id = CD_SDK_ID_*; ret_val = return value that was
// actually handed back to the game (0, -1, or a valid pointer). Appends to a
// 128-entry ring, updates per-ID counters + first/last timestamps, and drops a
// breadcrumb for the first 64 calls (crash-survivable).
void CrashDiag_RecordSDKCall(uint32_t sdk_id, uint64_t ret_val);

// Emit the current session's SDK summary via HUDLog:
//   - total calls, boot_step, boot_complete_ms, last_id, last_ms
//   - per-ID call count + first/last timestamps
//   - last 128 ring entries
// Called automatically from CrashDiag_OnHUDReady().
void CrashDiag_DumpSDKAnalysis(void);

// Correlate SDK activity with the boot-phase crash:
//   - Current session: was any SDK called before BOOT_COMPLETE?
//   - Previous session (via L3 report): parse [HOK][SDK] breadcrumbs and
//     surface the last call before the crash.
// Prints a CORRELATION verdict via HUDLog.
// Called automatically from CrashDiag_OnHUDReady().
void CrashDiag_AnalyzeBootCrash(void);

#ifdef __cplusplus
}
#endif
