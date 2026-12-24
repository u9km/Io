#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// دورة الحياة والـ HUD
void CrashDiag_Bootstrap(void);
void CrashDiag_OnHUDReady(void);
void CrashDiag_EnsureThreadAltStack(void);

// Layer 1: المراحل والـ Breadcrumbs واللقطات الفورية
void CrashDiag_SetPhase(const char* phase);
void CrashDiag_RecordBreadcrumb(uint64_t seq, const char* level_tag, const char* thread_tag, const char* body);
void CrashDiag_SnapshotNow(const char* reason);

// Layer 2: المعالجات والتدقيق
void CrashDiag_InstallFallbackHandlers(bool chain_existing);
void CrashDiag_InspectRuntimeHandlers(const char* stage);

// CrashSight / UQMCrash Bridge
void CrashDiag_RegisterCrashSightProbes(bool (*is_last_crash_fn)(void), int64_t (*get_crash_tid_fn)(void));
void CrashDiag_OnUQMCrashInit(void);
void CrashDiag_OnReportExceptionJson(const char* tag, const char* json_payload);
void CrashDiag_OnReportStuck(const char* detail);
void CrashDiag_OnReportLogInfo(const char* msg);

// [v24/v25] تتبع SDK ومراحل الإقلاع
void CrashDiag_MarkBootStep(const char* step);
void CrashDiag_RecordSDKCall(uint32_t sdk_id, uint64_t ret_val);
void CrashDiag_DumpSDKAnalysis(void);
void CrashDiag_AnalyzeBootCrash(void);

// [v25] فحص أحدث مكتبات Mach-O والأوامر الداخلية (Load Commands)
// custom_only = true لعرض مكتبات التطبيق والـ SDKs والـ dylibs غير الموجودة في dyld shared cache فقط
void CrashDiag_DumpRecentMachOImages(uint32_t max_count, bool custom_only);
// فحص تفصيلي لمكتبة معينة بالاسم الجزئي (LC_UUID / LC_BUILD_VERSION / LC_ENCRYPTION_INFO_64 / LC_LOAD_DYLIB / LC_SYMTAB)
void CrashDiag_InspectMachOImage(const char* name_substr);

#ifdef __cplusplus
}
#endif
