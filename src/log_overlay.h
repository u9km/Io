// log_overlay.h — Production-grade, crash-free iOS arm64 HUD logger
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HUD_LEVEL_INF = 'I',
    HUD_LEVEL_OK  = 'O',
    HUD_LEVEL_WRN = 'W',
    HUD_LEVEL_ERR = 'E',
    HUD_LEVEL_DBG = 'D',
    HUD_LEVEL_HOK = 'H'
} HUDLogLevel;

void install_log_overlay(void);

void HUDLog(int level, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
void HUDLogEx(int level, const char* file, int line, const char* func, const char* fmt, ...)
    __attribute__((format(printf, 5, 6)));
void HUDLogHex(int level, const char* label, const void* data, size_t len);
void HUDLogBacktrace(int level, const char* label, int max_frames);

void HUDLogClear(void);
void HUDLogSetVisible(bool visible);

#define HUD_INF(fmt, ...) HUDLogEx(HUD_LEVEL_INF, __FILE__, __LINE__, __FUNCTION__, fmt, ##__VA_ARGS__)
#define HUD_OK(fmt, ...)  HUDLogEx(HUD_LEVEL_OK,  __FILE__, __LINE__, __FUNCTION__, fmt, ##__VA_ARGS__)
#define HUD_WRN(fmt, ...) HUDLogEx(HUD_LEVEL_WRN, __FILE__, __LINE__, __FUNCTION__, fmt, ##__VA_ARGS__)
#define HUD_ERR(fmt, ...) HUDLogEx(HUD_LEVEL_ERR, __FILE__, __LINE__, __FUNCTION__, fmt, ##__VA_ARGS__)
#define HUD_DBG(fmt, ...) HUDLogEx(HUD_LEVEL_DBG, __FILE__, __LINE__, __FUNCTION__, fmt, ##__VA_ARGS__)
#define HUD_HOK(fmt, ...) HUDLogEx(HUD_LEVEL_HOK, __FILE__, __LINE__, __FUNCTION__, fmt, ##__VA_ARGS__)

#ifdef __cplusplus
}
#endif
