// log_overlay.h — enhanced log with stats + categories
#ifndef LOG_OVERLAY_H
#define LOG_OVERLAY_H

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void install_log_overlay(void);
void HUDLog(int level, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
void HUDSetStats(uint32_t hits, uint32_t images, uint32_t patches, uint32_t alerts);

// Category codes — single char, passed as `level`
#define HUD_INFO  'I'   // cyan
#define HUD_OK    'O'   // green
#define HUD_WARN  'W'   // yellow
#define HUD_ERR   'E'   // red
#define HUD_HIT   'H'   // magenta
#define HUD_PATCH 'P'   // lime
#define HUD_DYLIB 'D'   // amber
#define HUD_ALERT 'A'   // red, bold

#ifdef __cplusplus
}
#endif
#endif
