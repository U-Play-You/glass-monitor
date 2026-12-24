#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./build.sh                 -> Local development build ("build/Glass Monitor.app")
#   ./build.sh --install       -> Local development build + install to "/Applications/Glass Monitor.app"
#   GLASS_SIGN_IDENTITY="Developer ID Application: ..." ./build.sh --release
#                              -> Distribution build (strict Developer ID + Hardened Runtime + Timestamp, no ad-hoc fallback)

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_NAME="GlassMonitor"
APP_BUNDLE_NAME="Glass Monitor"
BUNDLE_ID="com.uplayyou.glassmonitor"
APP_BUNDLE="$BUILD_DIR/${APP_BUNDLE_NAME}.app"
SDKROOT="$(/usr/bin/xcrun --sdk macosx --show-sdk-path)"
ARCH="$(/usr/bin/uname -m)"
TARGET="${ARCH}-apple-macos14.0"

RELEASE_MODE=0
DEBUG_MODE=0
UNIVERSAL_MODE=0
DO_INSTALL=0
INSTALL_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --release) RELEASE_MODE=1 ;;
    --debug) DEBUG_MODE=1 ;;
    --universal) UNIVERSAL_MODE=1 ;;
    --install) DO_INSTALL=1 ;;
    --install-only) DO_INSTALL=1; INSTALL_ONLY=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [[ "$INSTALL_ONLY" -eq 0 ]]; then
echo "==> SDK: $SDKROOT"
echo "==> Target: $TARGET"

/bin/rm -rf "$APP_BUNDLE" "$BUILD_DIR/${APP_NAME}.app"
/bin/mkdir -p "$BUILD_DIR/ModuleCache" "$BUILD_DIR/tmp"
export TMPDIR="$BUILD_DIR/tmp"
/bin/mkdir -p "$APP_BUNDLE/Contents/MacOS"
/bin/mkdir -p "$APP_BUNDLE/Contents/Resources"

/bin/cp "$ROOT_DIR/Resources/App-Info.plist" "$APP_BUNDLE/Contents/Info.plist"
if [[ -n "${GLASS_BUNDLE_VERSION:-}" ]]; then
  if [[ ! "${GLASS_BUNDLE_VERSION}" =~ ^[0-9A-Za-z._-]+$ ]]; then
    echo "ERROR: Invalid GLASS_BUNDLE_VERSION '${GLASS_BUNDLE_VERSION}'" >&2
    exit 1
  fi
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString '${GLASS_BUNDLE_VERSION}'" "$APP_BUNDLE/Contents/Info.plist"
fi
if [[ -n "${GLASS_BUILD_NUMBER:-}" ]]; then
  if [[ ! "${GLASS_BUILD_NUMBER}" =~ ^[0-9A-Za-z._-]+$ ]]; then
    echo "ERROR: Invalid GLASS_BUILD_NUMBER '${GLASS_BUILD_NUMBER}'" >&2
    exit 1
  fi
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion '${GLASS_BUILD_NUMBER}'" "$APP_BUNDLE/Contents/Info.plist"
fi
if [[ -f "$ROOT_DIR/Resources/AppIcon.icns" ]]; then
  /bin/cp "$ROOT_DIR/Resources/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

SOURCES=(
  "$ROOT_DIR/Core/MonitorModels.swift"
  "$ROOT_DIR/Core/VaultSecurity.swift"
  "$ROOT_DIR/Core/MonitorDatabase.swift"
  "$ROOT_DIR/Core/PrivateSSHAgent.swift"
  "$ROOT_DIR/Core/SSHTelemetryClient.swift"
  "$ROOT_DIR/Views/GlassCardViews.swift"
  "$ROOT_DIR/Views/SettingsView.swift"
  "$ROOT_DIR/App/GlassMonitorApp.swift"
)

SWIFTC_OPT_FLAGS=(-O)
if [[ "$DEBUG_MODE" -eq 1 ]]; then
  SWIFTC_OPT_FLAGS=(-Onone -g -DDEBUG)
fi

if [[ "$UNIVERSAL_MODE" -eq 1 ]]; then
  echo "==> Compiling ${APP_NAME} Universal Binary (arm64 + x86_64, Classic Edition, debug=${DEBUG_MODE})..."
  /bin/mkdir -p "$BUILD_DIR/ModuleCache-arm64" "$BUILD_DIR/ModuleCache-x86_64"
  /usr/bin/swiftc \
    -parse-as-library \
    -target "arm64-apple-macos14.0" \
    -sdk "$SDKROOT" \
    -module-cache-path "$BUILD_DIR/ModuleCache-arm64" \
    -module-name "$APP_NAME" \
    "${SWIFTC_OPT_FLAGS[@]}" \
    "${SOURCES[@]}" \
    -lsqlite3 \
    -framework SwiftUI \
    -framework AppKit \
    -framework Foundation \
    -framework Network \
    -framework Security \
    -framework CryptoKit \
    -framework LocalAuthentication \
    -o "$BUILD_DIR/${APP_NAME}-arm64"
  /usr/bin/swiftc \
    -parse-as-library \
    -target "x86_64-apple-macos14.0" \
    -sdk "$SDKROOT" \
    -module-cache-path "$BUILD_DIR/ModuleCache-x86_64" \
    -module-name "$APP_NAME" \
    "${SWIFTC_OPT_FLAGS[@]}" \
    "${SOURCES[@]}" \
    -lsqlite3 \
    -framework SwiftUI \
    -framework AppKit \
    -framework Foundation \
    -framework Network \
    -framework Security \
    -framework CryptoKit \
    -framework LocalAuthentication \
    -o "$BUILD_DIR/${APP_NAME}-x86_64"
  /usr/bin/lipo -create -output "$APP_BUNDLE/Contents/MacOS/${APP_NAME}" \
    "$BUILD_DIR/${APP_NAME}-arm64" "$BUILD_DIR/${APP_NAME}-x86_64"
  /bin/rm -f "$BUILD_DIR/${APP_NAME}-arm64" "$BUILD_DIR/${APP_NAME}-x86_64"
else
  echo "==> Compiling ${APP_NAME} (Classic Edition, debug=${DEBUG_MODE})..."
  /usr/bin/swiftc \
    -parse-as-library \
    -target "$TARGET" \
    -sdk "$SDKROOT" \
    -module-cache-path "$BUILD_DIR/ModuleCache" \
    -module-name "$APP_NAME" \
    "${SWIFTC_OPT_FLAGS[@]}" \
    "${SOURCES[@]}" \
    -lsqlite3 \
    -framework SwiftUI \
    -framework AppKit \
    -framework Foundation \
    -framework Network \
    -framework Security \
    -framework CryptoKit \
    -framework LocalAuthentication \
    -o "$APP_BUNDLE/Contents/MacOS/${APP_NAME}"
fi

SIGN_IDENTITY="${GLASS_SIGN_IDENTITY:-}"

if [[ "$RELEASE_MODE" -eq 1 ]]; then
  if [[ -z "$SIGN_IDENTITY" || "$SIGN_IDENTITY" == "-" ]]; then
    echo "ERROR: --release requires an explicit GLASS_SIGN_IDENTITY (e.g. 'Developer ID Application: ...')." >&2
    exit 1
  fi
  if [[ "$SIGN_IDENTITY" != Developer\ ID\ Application:* ]]; then
    echo "ERROR: --release identity must be a 'Developer ID Application:' certificate." >&2
    exit 1
  fi
  echo "==> Signing distribution bundle with Developer ID + Hardened Runtime + Timestamp..."
  /usr/bin/codesign --force --options runtime --timestamp \
    --sign "$SIGN_IDENTITY" \
    --identifier "$BUNDLE_ID" \
    "$APP_BUNDLE"
else
  if [[ -z "$SIGN_IDENTITY" ]]; then
    SIGN_IDENTITY="-"
    echo "==> Local build: using ad-hoc signature '-' + Hardened Runtime (debug=${DEBUG_MODE})."
  else
    echo "==> Local build: signing with '$SIGN_IDENTITY' (debug=${DEBUG_MODE})..."
  fi
  if [[ "$DEBUG_MODE" -eq 1 ]]; then
    /usr/bin/codesign --force --sign "$SIGN_IDENTITY" --identifier "$BUNDLE_ID" "$APP_BUNDLE"
  else
    /usr/bin/codesign --force --options runtime --sign "$SIGN_IDENTITY" --identifier "$BUNDLE_ID" "$APP_BUNDLE"
  fi
fi

/usr/bin/codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
if [[ "$DEBUG_MODE" -eq 0 ]]; then
  CODESIGN_INFO="$(/usr/bin/codesign -dvvv "$APP_BUNDLE" 2>&1)"
  if [[ "$CODESIGN_INFO" != *runtime* ]]; then
    echo "ERROR: Hardened Runtime flag missing on signed bundle!" >&2
    exit 1
  fi
fi
echo "==> Build succeeded: $APP_BUNDLE"
fi

if [[ "$DO_INSTALL" -eq 1 ]]; then
  INSTALL_APP="/Applications/${APP_BUNDLE_NAME}.app"
  LEGACY_APP="/Applications/${APP_NAME}.app"
  STAGING_APP="/Applications/.${APP_NAME}.staging.app"
  LAUNCH_AGENT_PLIST="$HOME/Library/LaunchAgents/${BUNDLE_ID}.plist"
  echo "==> Installing atomically to $INSTALL_APP ..."
  /usr/bin/pkill -x "$APP_NAME" 2>/dev/null || true
  for _ in {1..25}; do
    /usr/bin/pgrep -x "$APP_NAME" >/dev/null 2>&1 || break
    /bin/sleep 0.1
  done
  /bin/rm -rf "$STAGING_APP"
  /bin/cp -R "$APP_BUNDLE" "$STAGING_APP"
  /usr/bin/codesign --verify --deep --strict "$STAGING_APP"
  /bin/rm -rf "$INSTALL_APP" "$LEGACY_APP"
  /bin/mv "$STAGING_APP" "$INSTALL_APP"
  /usr/bin/touch "$INSTALL_APP"
  if [[ -f "$LAUNCH_AGENT_PLIST" && -f "$ROOT_DIR/Resources/${BUNDLE_ID}.plist" ]]; then
    /bin/cp "$ROOT_DIR/Resources/${BUNDLE_ID}.plist" "$LAUNCH_AGENT_PLIST"
  fi
  /usr/bin/open -a "$INSTALL_APP" --args --background
  echo "==> Installed and launched in background: $INSTALL_APP"
fi
