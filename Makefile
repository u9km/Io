# ============================================================
# Makefile — build AnoHook.dylib for iOS arm64 from Linux
# ============================================================
# Usage:
#   make                                  # auto-detect SDK
#   make SDK=/path/to/iPhoneOS.sdk        # explicit SDK
#
# Requirements:
#   - clang + lld              (apt: clang lld)
#   - iOS SDK                  (theos/sdks or extracted from Xcode)
#   - lib/libdobby.a           arm64-ios build of Dobby (StaticInlineHook)
#   - src/PatchNonJB.h/.mm
#   - src/ano_hook.h/.mm
#   - src/main.mm
#   - src/dobby.h
#   - src/ESP/mahoa.h          provides NSSENCRYPT

# ---------- Configuration ----------
SDK        ?= $(shell ls -d /tmp/sdks/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -1)
ifeq ($(strip $(SDK)),)
  SDK := /opt/theos/sdks/iPhoneOS.sdk
endif

DOBBY_LIB  ?= lib/libdobby.a
TARGET     := arm64-apple-ios14.0
OUT        := build/AnoHook.dylib

SRCS := src/PatchNonJB.mm \
        src/ano_hook.mm \
        src/main.mm
OBJS := $(patsubst src/%.mm,build/obj/%.o,$(SRCS))

CC := clang

CFLAGS := -target $(TARGET) \
          -isysroot $(SDK) \
          -F$(SDK)/System/Library/Frameworks \
          -I$(SDK)/usr/include \
          -Isrc \
          -O2 -fPIC \
          -fno-exceptions -fno-rtti \
          -fvisibility=hidden \
          -Wall -Wextra \
          -Wno-unused-parameter \
          -Wno-deprecated-declarations \
          -Wno-format \
          -std=c++17

LD_FLAGS := -target $(TARGET) \
            -isysroot $(SDK) \
            -F$(SDK)/System/Library/Frameworks \
            -L$(SDK)/usr/lib \
            -dynamiclib \
            -install_name @rpath/AnoHook.dylib \
            -fuse-ld=lld

# ---------- Targets ----------
.PHONY: all clean

all: $(OUT)

build/obj/%.o: src/%.mm
	@mkdir -p $(dir $@)
	@echo "  CC  $<"
	@$(CC) $(CFLAGS) -c $< -o $@

$(OUT): $(OBJS)
	@if [ ! -f "$(DOBBY_LIB)" ]; then \
	  echo "ERROR: $(DOBBY_LIB) not found"; \
	  echo "  build Dobby (with StaticInlineHook) for arm64-apple-ios and place it at $(DOBBY_LIB)"; \
	  exit 1; \
	fi
	@if ! file "$(DOBBY_LIB)" 2>/dev/null | grep -q 'ar archive'; then \
	  echo "ERROR: $(DOBBY_LIB) is not a static archive"; \
	  file "$(DOBBY_LIB)"; \
	  exit 1; \
	fi
	@if command -v llvm-nm >/dev/null 2>&1; then \
	  echo "  CHK $(DOBBY_LIB):"; \
	  llvm-nm -g "$(DOBBY_LIB)" 2>/dev/null | grep -E 'static_inline|instrument_bridge' || \
	    echo "  WARN: static_inline / instrument_bridge symbols NOT found in $(DOBBY_LIB)"; \
	fi
	@mkdir -p $(dir $@)
	@echo "  LD  $@"
	@$(CC) $(LD_FLAGS) $(OBJS) $(DOBBY_LIB) -framework Foundation -lc++ -o $@
	@echo "  OK  $@"

clean:
	@rm -rf build
