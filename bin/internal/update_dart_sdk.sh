#!/usr/bin/env bash
# Copyright 2014 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.


# ---------------------------------- NOTE ---------------------------------- #
#
# Please keep the logic in this file consistent with the logic in the
# `update_dart_sdk.ps1` script in the same directory to ensure that Flutter
# continues to work across all platforms!
#
# -------------------------------------------------------------------------- #

set -e

FLUTTER_ROOT="$(dirname "$(dirname "$(dirname "${BASH_SOURCE[0]}")")")"

DART_SDK_PATH="$FLUTTER_ROOT/bin/cache/dart-sdk"
DART_SDK_PATH_OLD="$DART_SDK_PATH.old"
ENGINE_STAMP="$FLUTTER_ROOT/bin/cache/engine-dart-sdk.stamp"
OS="$(uname -s)"

source "$FLUTTER_ROOT/bin/internal/shorebird_bootstrap.sh"
shorebird_bootstrap_describe "$FLUTTER_ROOT/bin/internal"
if [[ "$SB_PROFILE" != legacy ]]; then
  shorebird_bootstrap_verify_installation "${FLUTTER_ROOT%/flutter}"
  exit
fi

ENGINE_VERSION=$(< "$FLUTTER_ROOT/bin/cache/engine.stamp")
ENGINE_REALM=$(< "$FLUTTER_ROOT/bin/cache/engine.realm")
ENGINE_REALM="${ENGINE_REALM//[[:space:]]/}"

# Open Shorebird: verified custom Dart SDK resolution (shorebird_dart_sdk.sh).
source "$FLUTTER_ROOT/bin/internal/shorebird_dart_sdk.sh"

if shorebird::dart_sdk_needs_update; then
  command -v curl > /dev/null 2>&1 || {
    >&2 echo
    >&2 echo 'Missing "curl" tool. Unable to download Dart SDK.'
    case "$OS" in
      Darwin)
        >&2 echo 'Consider running "brew install curl".'
        ;;
      Linux)
        >&2 echo 'Consider running "sudo apt-get install curl".'
        ;;
      *)
        >&2 echo "Please install curl."
        ;;
    esac
    echo
    exit 1
  }
  command -v unzip > /dev/null 2>&1 || {
    >&2 echo
    >&2 echo 'Missing "unzip" tool. Unable to extract Dart SDK.'
    case "$OS" in
      Darwin)
        echo 'Consider running "brew install unzip".'
        ;;
      Linux)
        echo 'Consider running "sudo apt-get install unzip".'
        ;;
      *)
        echo "Please install unzip."
        ;;
    esac
    echo
    exit 1
  }

  if [ -n "$FLUTTER_HOST_ARCH" ]; then
    # FLUTTER_HOST_ARCH can be set to override the host architecture detection.
    ARCH="$FLUTTER_HOST_ARCH"
  elif [ "$OS" = 'Darwin' ]; then
    # `uname -m` may be running in Rosetta mode, instead query sysctl
    # Allow non-zero exit so we can do control flow
    set +e
    # -n means only print value, not key
    QUERY="sysctl -n hw.optional.arm64"
    # Do not wrap $QUERY in double quotes, otherwise the args will be treated as
    # part of the command
    QUERY_RESULT=$($QUERY 2>/dev/null)
    if [ $? -eq 1 ]; then
      # If this command fails, we're certainly not on ARM
      ARCH='x64'
    elif [ "$QUERY_RESULT" = '0' ]; then
      # If this returns 0, we are also not on ARM
      ARCH='x64'
    elif [ "$QUERY_RESULT" = '1' ]; then
      ARCH='arm64'
    else
      >&2 echo "'$QUERY' returned unexpected output: '$QUERY_RESULT'"
      exit 1
    fi
    set -e
  else
    # On x64 stdout is "uname -m: x86_64"
    # On arm64 stdout is "uname -m: aarch64, arm64_v8a"
    case "$(uname -m)" in
      x86_64)
        ARCH="x64"
        ;;
      riscv64)
        ARCH="riscv64"
        ;;
      *)
        ARCH="arm64"
        ;;
    esac
  fi

  case "$OS" in
    Darwin)
      DART_ZIP_NAME="dart-sdk-darwin-${ARCH}.zip"
      IS_USER_EXECUTABLE="-perm +100"
      ;;
    Linux)
      DART_ZIP_NAME="dart-sdk-linux-${ARCH}.zip"
      IS_USER_EXECUTABLE="-perm /u+x"
      ;;
    MINGW* | MSYS* )
      DART_ZIP_NAME="dart-sdk-windows-x64.zip"
      IS_USER_EXECUTABLE="-perm /u+x"
      ;;
    *)
      echo "Unknown operating system. Cannot install Dart SDK."
      exit 1
      ;;
  esac

  >&2 echo "Downloading $OS $ARCH Dart SDK from Flutter engine $ENGINE_VERSION..."

  # Use the default find if possible.
  if [ -e /usr/bin/find ]; then
    FIND=/usr/bin/find
  else
    FIND=find
  fi

  # Open Shorebird: the SDK is patched, so it never comes from
  # FLUTTER_STORAGE_BASE_URL's official origin. Sets DART_SDK_URL and the
  # pinned digest, or exits with the precise reason none is usable.
  shorebird::resolve_dart_sdk "$DART_ZIP_NAME"

  # Create a temporary directory for extraction to ensure atomicity
  DART_SDK_PATH_TEMP="$FLUTTER_ROOT/bin/cache/dart-sdk.tmp"
  rm -rf -- "$DART_SDK_PATH_TEMP"
  mkdir -m 755 -p -- "$DART_SDK_PATH_TEMP"

  # Open Shorebird: content-addressed, so a verified archive left here (or
  # pre-seeded for offline use) is reused without network access.
  DART_SDK_ZIP="$FLUTTER_ROOT/bin/cache/${DART_SDK_PIN%% *}-$DART_ZIP_NAME"
  if [[ -z "$DART_SDK_PIN" ]]; then
    DART_SDK_ZIP="$FLUTTER_ROOT/bin/cache/$DART_ZIP_NAME"
  fi

  # Range errors (curl exit 33) are retried without resuming inside
  # shorebird::fetch_dart_sdk, which also verifies the digest before unzip.
  shorebird::fetch_dart_sdk "$DART_SDK_ZIP" || {
    >&2 echo
    >&2 echo "Failed to retrieve the Dart SDK from: $DART_SDK_URL"
    >&2 echo "If you're located in China, please see this page:"
    >&2 echo "  https://flutter.dev/community/china"
    >&2 echo
    rm -f -- "$DART_SDK_ZIP"
    rm -rf -- "$DART_SDK_PATH_TEMP"
    exit 1
  }
  unzip -o -q "$DART_SDK_ZIP" -d "$DART_SDK_PATH_TEMP" || {
    >&2 echo
    >&2 echo "It appears that the downloaded file is corrupt; please try again."
    >&2 echo "If this problem persists, please report the problem at:"
    >&2 echo "  https://github.com/flutter/flutter/issues/new?template=01_activation.yml"
    >&2 echo
    rm -f -- "$DART_SDK_ZIP"
    rm -rf -- "$DART_SDK_PATH_TEMP"
    exit 1
  }
  rm -f -- "$DART_SDK_ZIP"

  if [ ! -d "$DART_SDK_PATH_TEMP/dart-sdk" ]; then
    >&2 echo "Dart SDK extraction failed: '$DART_SDK_PATH_TEMP/dart-sdk' not found."
    rm -rf -- "$DART_SDK_PATH_TEMP"
    exit 1
  fi

  # The unzip might have extracted LICENSE.dart_sdk_archive.md to the temp dir
  if [ -f "$DART_SDK_PATH_TEMP/LICENSE.dart_sdk_archive.md" ]; then
    mv "$DART_SDK_PATH_TEMP/LICENSE.dart_sdk_archive.md" "$FLUTTER_ROOT/bin/cache/LICENSE.dart_sdk_archive.md"
  fi

  $FIND "$DART_SDK_PATH_TEMP/dart-sdk" -type d -exec chmod 755 {} +
  $FIND "$DART_SDK_PATH_TEMP/dart-sdk" -type f $IS_USER_EXECUTABLE -exec chmod a+x,a+r {} +

  # Move old SDK to a temporary location in case it is still in use (e.g. by an IDE).
  if [ -d "$DART_SDK_PATH" ]; then
    rm -rf "$DART_SDK_PATH_OLD"
    mv "$DART_SDK_PATH" "$DART_SDK_PATH_OLD"
  fi

  # Move the extracted SDK to the final location
  mv "$DART_SDK_PATH_TEMP/dart-sdk" "$DART_SDK_PATH" || {
    >&2 echo "Failed to move Dart SDK to final destination."
    rm -rf -- "$DART_SDK_PATH_TEMP"
    exit 1
  }
  rm -rf -- "$DART_SDK_PATH_TEMP"

  echo "$ENGINE_VERSION" > "$ENGINE_STAMP"

  shorebird::record_dart_sdk_identity

  # delete any temporary sdk path
  if [ -d "$DART_SDK_PATH_OLD" ]; then
    rm -rf "$DART_SDK_PATH_OLD"
  fi
fi
