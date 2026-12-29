CXX            ?= g++
CC             ?= gcc
PREFIX         ?= /usr/local
DESTDIR        ?=
USE_SYSTEM_ORT ?= 0

HARDEN_C := -fstack-protector-strong -fstack-clash-protection -fcf-protection -D_FORTIFY_SOURCE=2
HARDEN_L := -Wl,-z,relro,-z,now
override CXXFLAGS += -std=c++20 -O2 -Wall -Wextra -Wpedantic $(HARDEN_C)
override CFLAGS   += -std=c11 -O2 -Wall -Wextra -fPIC $(HARDEN_C)

# Auto-detect system onnxruntime-cpu (Arch official repo) vs local bundled SDK
LOCAL_ORT := $(CURDIR)/third_party/onnxruntime
ifeq ($(USE_SYSTEM_ORT),1)
  ORT_INC     := -I/usr/include/onnxruntime -I/usr/include/onnxruntime/core/session
  ORT_LIB_DEV := -L/usr/lib
  ORT_LIB_SYS := -L/usr/lib
else ifneq ($(wildcard $(LOCAL_ORT)/include/onnxruntime_cxx_api.h),)
  ORT_INC     := -I$(LOCAL_ORT)/include
  ORT_LIB_DEV := -L$(LOCAL_ORT)/lib -Wl,-rpath,$(LOCAL_ORT)/lib
  ORT_LIB_SYS := -L$(LOCAL_ORT)/lib -Wl,-rpath,/usr/local/lib/irhello
else
  ORT_INC     := -I/usr/include/onnxruntime -I/usr/include/onnxruntime/core/session
  ORT_LIB_DEV := -L/usr/lib
  ORT_LIB_SYS := -L/usr/lib
endif

CRYPTO_LIBS  := -lcrypto
SYSTEMD_LIBS := -lsystemd

SDL2_CFLAGS := $(shell pkg-config --cflags sdl2 2>/dev/null)
SDL2_LIBS   := $(shell pkg-config --libs sdl2 2>/dev/null)

QT6_MOC     := $(shell command -v /usr/lib/qt6/moc 2>/dev/null || command -v moc 2>/dev/null)
QT6_CFLAGS  := $(shell pkg-config --cflags Qt6Widgets Qt6Gui Qt6Core 2>/dev/null)
QT6_LIBS    := $(shell pkg-config --libs Qt6Widgets Qt6Gui Qt6Core 2>/dev/null)
KF6_INC     := -I/usr/include/KF6/KWidgetsAddons -I/usr/include/KF6/KCoreAddons \
               -I/usr/include/KF6/KXmlGui -I/usr/include/KF6/KIconThemes \
               -I/usr/include/KF6/KI18n
KF6_LIBS    := -lKF6XmlGui -lKF6WidgetsAddons -lKF6CoreAddons -lKF6IconThemes -lKF6I18n
HAS_KDE_UI  := $(if $(and $(QT6_MOC),$(QT6_LIBS),$(wildcard /usr/include/KF6/KXmlGui/KMainWindow)),1,)

CORE_SRCS   := src/security.cpp src/config.cpp src/camera.cpp src/face_engine.cpp src/liveness.cpp src/store.cpp src/verifier.cpp
CORE_OBJS   := $(CORE_SRCS:src/%.cpp=build/%.o)
CLI_OBJS    := $(CORE_OBJS) build/main.o
DAEMON_OBJS := $(CORE_OBJS) build/session_policy.o build/daemon.o

.PHONY: all check clean install print-ort-lib

all: build/irhello build/irhello-system build/irhellod build/irhellod-system build/pam_irhello.so \
     $(if $(SDL2_LIBS),build/irhello-preview) \
     $(if $(HAS_KDE_UI),build/irhello-ui build/irhello-ui-system)

build:
	mkdir -p build

HEADERS := $(wildcard src/*.hpp src/*.h)

build/%.o: src/%.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -fPIC $(ORT_INC) -c $< -o $@

build/irhello: $(CLI_OBJS)
	$(CXX) $(CXXFLAGS) -pie $(CLI_OBJS) $(ORT_LIB_DEV) -lonnxruntime $(CRYPTO_LIBS) $(HARDEN_L) -o $@

build/irhello-system: $(CLI_OBJS)
	$(CXX) $(CXXFLAGS) -pie $(CLI_OBJS) $(ORT_LIB_SYS) -lonnxruntime $(CRYPTO_LIBS) $(HARDEN_L) -o $@

build/irhellod: $(DAEMON_OBJS)
	$(CXX) $(CXXFLAGS) -pie $(DAEMON_OBJS) $(ORT_LIB_DEV) -lonnxruntime $(CRYPTO_LIBS) $(SYSTEMD_LIBS) $(HARDEN_L) -o $@

build/irhellod-system: $(DAEMON_OBJS)
	$(CXX) $(CXXFLAGS) -pie $(DAEMON_OBJS) $(ORT_LIB_SYS) -lonnxruntime $(CRYPTO_LIBS) $(SYSTEMD_LIBS) $(HARDEN_L) -o $@

build/preview.o: src/preview.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -fPIC $(ORT_INC) $(SDL2_CFLAGS) -c $< -o $@

build/irhello-preview: $(CORE_OBJS) build/preview.o
	$(CXX) $(CXXFLAGS) -pie $(CORE_OBJS) build/preview.o $(ORT_LIB_DEV) -lonnxruntime $(CRYPTO_LIBS) $(SDL2_LIBS) $(HARDEN_L) -o $@

build/moc_kde_ui.cpp: src/kde_ui.hpp $(HEADERS) | build
	$(QT6_MOC) $(QT6_CFLAGS) $(KF6_INC) $< -o $@

build/kde_ui.o: src/kde_ui.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -fPIC $(ORT_INC) $(QT6_CFLAGS) $(KF6_INC) -c $< -o $@

build/moc_kde_ui.o: build/moc_kde_ui.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -fPIC $(ORT_INC) $(QT6_CFLAGS) $(KF6_INC) -c $< -o $@

build/irhello-ui: $(CORE_OBJS) build/kde_ui.o build/moc_kde_ui.o
	$(CXX) $(CXXFLAGS) -pie $(CORE_OBJS) build/kde_ui.o build/moc_kde_ui.o $(ORT_LIB_DEV) -lonnxruntime $(CRYPTO_LIBS) $(KF6_LIBS) $(QT6_LIBS) $(HARDEN_L) -o $@

build/irhello-ui-system: $(CORE_OBJS) build/kde_ui.o build/moc_kde_ui.o
	$(CXX) $(CXXFLAGS) -pie $(CORE_OBJS) build/kde_ui.o build/moc_kde_ui.o $(ORT_LIB_SYS) -lonnxruntime $(CRYPTO_LIBS) $(KF6_LIBS) $(QT6_LIBS) $(HARDEN_L) -o $@

build/session_policy.o: src/session_policy.c src/session_policy.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/pam_irhello.so: src/pam_irhello.c src/auth_limits.h src/session_policy.h build/session_policy.o | build
	$(CC) $(CFLAGS) -shared $< build/session_policy.o -lpam $(SYSTEMD_LIBS) $(HARDEN_L) -o $@

# Needs no root and never touches the camera, PAM or the installed daemon (see tests/run.sh)
check: build/irhellod build/irhello $(CORE_OBJS) build/session_policy.o
	CC="$(CC)" CXX="$(CXX)" tests/run.sh

print-ort-lib:
	@echo "$(ORT_LIB_DEV)"

install: all
	install -Dm755 build/irhello-system "$(DESTDIR)$(PREFIX)/bin/irhello"
	install -Dm755 build/irhellod-system "$(DESTDIR)$(PREFIX)/bin/irhellod"
	install -Dm755 scripts/pam-setup.sh "$(DESTDIR)$(PREFIX)/bin/irhello-pam"
	install -Dm755 build/pam_irhello.so "$(DESTDIR)/usr/lib/security/pam_irhello.so"
	install -Dm644 systemd/irhellod.socket "$(DESTDIR)/usr/lib/systemd/system/irhellod.socket"
	sed "s|/usr/bin/irhellod|$(PREFIX)/bin/irhellod|g" systemd/irhellod.service > build/irhellod.service.inst
	install -Dm644 build/irhellod.service.inst "$(DESTDIR)/usr/lib/systemd/system/irhellod.service"
	install -Dm644 systemd/irhello-restart.hook "$(DESTDIR)/usr/share/libalpm/hooks/irhello-restart.hook"
	install -Dm644 config.ini "$(DESTDIR)/etc/irhello/config.ini"
	install -Dm644 LICENSE "$(DESTDIR)$(PREFIX)/share/licenses/irhello/LICENSE"
	if [ -x build/irhello-ui-system ]; then \
		install -Dm755 build/irhello-ui-system "$(DESTDIR)$(PREFIX)/bin/irhello-ui"; \
		install -Dm644 irhello-ui.desktop "$(DESTDIR)$(PREFIX)/share/applications/irhello-ui.desktop"; \
		install -Dm644 assets/irhello.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/512x512/apps/irhello.png"; \
		install -Dm644 assets/icons/irhello-256.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/irhello.png"; \
		install -Dm644 assets/icons/irhello-128.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/128x128/apps/irhello.png"; \
		install -Dm644 assets/icons/irhello-64.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/64x64/apps/irhello.png"; \
		install -Dm644 assets/icons/irhello-48.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/48x48/apps/irhello.png"; \
	fi

clean:
	rm -rf build
