TARGET := iphone:clang:latest:15.0
# WeType 主 App 与键盘扩展都是 arm64e 进程（A12+），统一编 arm64e。
ARCHS ?= arm64e

# 版本号单一来源：直接从 control 读，注入到二进制里供日志打印。
# 目的：日志首行就能确认「设备上跑的到底是哪一版」，不再靠猜。
WTS_VER := $(shell sed -n 's/^Version: *//p' $(THEOS_PROJECT_DIR)/control)

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := WeTypeSpoof
WeTypeSpoof_FILES := Tweak.xm
WeTypeSpoof_CFLAGS := -fobjc-arc -Oz -Wno-deprecated-declarations -DWTS_VERSION='"$(WTS_VER)"'
WeTypeSpoof_LDFLAGS := -Wl,-dead_strip

include $(THEOS_MAKE_PATH)/tweak.mk

after-stage::
	$(ECHO_NOTHING)find "$(THEOS_STAGING_DIR)" -type f -name '*.plist' -exec chmod 644 {} \;$(ECHO_END)
	$(ECHO_NOTHING)find "$(THEOS_STAGING_DIR)" \( -name '._*' -o -name '.DS_Store' \) -delete$(ECHO_END)
	$(ECHO_NOTHING)find "$(THEOS_STAGING_DIR)" -type f -name '*.dylib' -exec ldid -S {} \;$(ECHO_END)
