#pragma once
#import <Foundation/Foundation.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void install_log_overlay(void);

// الدالة الأصلية (متوافقة تماماً مع كودك الحالي)
void HUDLog(int level, const char* fmt, ...) __attribute__((format(printf, 2, 3)));

// دالة موسعة تتضمن الملف والسطر والدالة
void HUDLogEx(int level,
              const char* file,
              int line,
              const char* func,
              const char* fmt, ...) __attribute__((format(printf, 5, 6)));

// طباعة محتوى ذاكرة أو Buffer بصيغة Hex + ASCII
void HUDLogHex(int level, const char* label, const void* data, size_t len);

#ifdef __cplusplus
}
#endif

// ماكروز مختصرة لإظهار الملف والسطر والدالة تلقائياً
#define HUD_INF(fmt, ...)  HUDLogEx('I', __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define HUD_OK(fmt, ...)   HUDLogEx('O', __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define HUD_WRN(fmt, ...)  HUDLogEx('W', __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define HUD_ERR(fmt, ...)  HUDLogEx('E', __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define HUD_DBG(fmt, ...)  HUDLogEx('D', __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define HUD_HOOK(fmt, ...) HUDLogEx('H', __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
