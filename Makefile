# Makefile — builds AnoHook.dylib for iOS arm64 (Linux cross-compile)
# Usage: make SDK=/path/to/iPhoneOS.sdk

SDK ?= /opt/theos/sdks/iPhoneOS.sdk
TARGET := arm64-apple-ios14.0
OUT := build/AnoHook.dylib
SRC := src/AnoHook.mm

CC := clang

CFLAGS := -target $(TARGET) \
          -isysroot $(SDK) \
          -F$(SDK)/System/Library/Frameworks \
          -I$(SDK)/usr/include \
          -O2 -fPIC -fno-exceptions -fno-rtti \
          -Wall -Wextra -Wno-unused-parameter \
          -std=c++17

LDFLAGS := -target $(TARGET) \
           -isysroot $(SDK) \
           -F$(SDK)/System/Library/Frameworks \
           -L$(SDK)/usr/lib \
           -dynamiclib \
           -install_name @rpath/AnoHook.dylib \
           -framework Foundation \
           -fuse-ld=lld

all: $(OUT)

$(OUT): $(SRC)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) $< -o $@

clean:
	rm -rf build

.PHONY: all clean
