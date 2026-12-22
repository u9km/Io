// log_overlay.h — simple HUD overlay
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

#ifdef __cplusplus
}
#endif
#endif
