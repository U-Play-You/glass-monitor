#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./build.sh                 -> Local development build (ad-hoc signing allowed)
#   ./build.sh --install       -> Local development build + install to /Applications
#   GLASS_SIGN_IDENTITY="Developer ID Application: ..." ./build.sh --release
#                              -> Distribution build (strict Developer ID + Hardened Runtime + Timestamp, no ad-hoc fallback)

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_NAME="GlassMonitor"
BUNDLE_ID="com.uplayyou.glassmonitor"
APP_BUNDLE="$BUILD_DIR/${APP_NAME}.app"
SDKROOT="$(/usr/bin/xcrun --sdk macosx --show-sdk-path)"
ARCH="$(/usr/bin/uname -m)"
TARGET="${ARCH}-apple-macos14.0"

RELEASE_MODE=0
DO_INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --release) RELEASE_MODE=1 ;;
    --install) DO_INSTALL=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

echo "==> SDK: $SDKROOT"
echo "==> Target: $TARGET"

/bin/rm -rf "$APP_BUNDLE"
/bin/mkdir -p "$BUILD_DIR/ModuleCache" "$BUILD_DIR/tmp"
export TMPDIR="$BUILD_DIR/tmp"
/bin/mkdir -p "$APP_BUNDLE/Contents/MacOS"
/bin/mkdir -p "$APP_BUNDLE/Contents/Resources"

/bin/cp "$ROOT_DIR/Resources/App-Info.plist" "$APP_BUNDLE/Contents/Info.plist"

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

echo "==> Compiling ${APP_NAME} (Release Edition)..."
/usr/bin/swiftc \
  -parse-as-library \
  -target "$TARGET" \
  -sdk "$SDKROOT" \
  -module-cache-path "$BUILD_DIR/ModuleCache" \
  -module-name "$APP_NAME" \
  -O \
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
    echo "==> Local dev build: using ad-hoc signature '-' (NOT for public distribution)."
  else
    echo "==> Local dev build: signing with '$SIGN_IDENTITY'..."
  fi
  if [[ "$SIGN_IDENTITY" == "-" ]]; then
    /usr/bin/codesign --force --sign "-" --identifier "$BUNDLE_ID" "$APP_BUNDLE"
  else
    /usr/bin/codesign --force --options runtime --sign "$SIGN_IDENTITY" --identifier "$BUNDLE_ID" "$APP_BUNDLE"
  fi
fi

/usr/bin/codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
echo "==> Build succeeded: $APP_BUNDLE"

if [[ "$DO_INSTALL" -eq 1 ]]; then
  INSTALL_APP="/Applications/${APP_NAME}.app"
  STAGING_APP="/Applications/.${APP_NAME}.staging.app"
  echo "==> Installing atomically to $INSTALL_APP ..."
  /usr/bin/pkill -x "$APP_NAME" 2>/dev/null || true
  /bin/sleep 0.4
  /bin/rm -rf "$STAGING_APP"
  /bin/cp -R "$APP_BUNDLE" "$STAGING_APP"
  /usr/bin/codesign --verify --deep --strict "$STAGING_APP"
  /bin/rm -rf "$INSTALL_APP"
  /bin/mv "$STAGING_APP" "$INSTALL_APP"
  /usr/bin/open "$INSTALL_APP"
  echo "==> Installed and launched: $INSTALL_APP"
fi
