// language: Objective-C header, file: log_overlay.h, target: iOS arm64
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// Arm the overlay. Safe to call from constructor or later — main-thread dispatched.
void install_log_overlay(void);

// Feed the overlay. Formats printf-style, does NSLog too.
// level: 'I' info (cyan), 'O' ok (green), 'W' warn (yellow), 'E' error (red)
void HUDLog(int level, const char* fmt, ...) __attribute__((format(printf, 2, 3)));

#define HUD_INFO(...) HUDLog('I', __VA_ARGS__)
#define HUD_OK(...)   HUDLog('O', __VA_ARGS__)
#define HUD_WARN(...) HUDLog('W', __VA_ARGS__)
#define HUD_ERR(...)  HUDLog('E', __VA_ARGS__)

#ifdef __cplusplus
}
#endif
