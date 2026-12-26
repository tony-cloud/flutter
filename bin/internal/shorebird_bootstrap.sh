# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# The CLI ships the same helper in its trusted bin/internal directory. Keep
# both copies identical. These files run from the protected installation.
shorebird_bootstrap_error() {
  printf 'Shorebird bootstrap: %s\n' "$*" >&2
  exit 2
}

shorebird_bootstrap_assert() {
  local name="$1" expected="$2"
  if [[ -n "${!name+x}" && "${!name}" != "$expected" ]]; then
    shorebird_bootstrap_error "$name disagrees with the installed distribution."
  fi
}

shorebird_bootstrap_base() {
  local base="$1"
  while [[ "$base" == */ ]]; do base="${base%/}"; done
  case "$base" in
    */releases/latest|*/releases/latest/*|*'?'*|*'#'*|*'@'*)
      return 1
      ;;
  esac
  [[ "$base" =~ ^https://[^/[:space:]]+(/[^[:space:]]*)?$ ]] ||
    [[ "${2:-}" == loopback && "$base" =~ ^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?(/[^[:space:]]*)?$ ]] ||
    return 1
  printf '%s\n' "$base"
}

shorebird_bootstrap_host() {
  local system machine
  system="$(uname -s)"
  machine="$(uname -m)"
  case "$system" in
    Darwin)
      system=darwin
      if [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == 1 ]]; then machine=arm64; fi
      ;;
    Linux) system=linux ;;
    MINGW*|MSYS*)
      system=windows
      machine="${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-$machine}}"
      ;;
    *) return 1 ;;
  esac
  case "$machine" in
    x86_64|AMD64) printf '%s-x64\n' "$system" ;;
    aarch64|arm64|ARM64) printf '%s-arm64\n' "$system" ;;
    *) return 1 ;;
  esac
}

# Read only the flat scalar JSON emitted by the authenticated distribution.
# This covers the existing v1 legacy and v2/v3 release descriptors.
shorebird_bootstrap_descriptor() {
  LC_ALL=C awk '
    { source = source $0 "\n" }
    END {
      if (!sub(/^[[:space:]]*\{[[:space:]]*/, "", source)) exit 1
      if (!sub(/[[:space:]]*\}[[:space:]]*$/, "", source)) exit 1
      while (length(source)) {
        if (!match(source, /^"[a-z_]+"[[:space:]]*:[[:space:]]*/)) exit 1
        key = substr(source, 2, index(substr(source, 2), "\"") - 1)
        source = substr(source, RLENGTH + 1)
        if (seen[key]++) exit 1
        if (!match(source, /^("[A-Za-z0-9_:.+\/=-]+"|null|true|false|[1-9][0-9]*)/)) exit 1
        value = substr(source, 1, RLENGTH)
        source = substr(source, RLENGTH + 1)
        if (key == "contract_version" || key == "min_delegations_version") {
          if (value !~ /^[1-9][0-9]*$/) exit 1
        } else if (key == "development_exceptions") {
          if (value != "true" && value != "false") exit 1
        } else if (value != "null" && value !~ /^"/) exit 1
        gsub(/"/, "", value)
        print key, value
        if (!length(source)) break
        if (!sub(/^[[:space:]]*,[[:space:]]*/, "", source) || !length(source)) exit 1
      }
    }
  ' "$1"
}

shorebird_bootstrap_signed_identity() {
  printf '%s' '__SHOREBIRD_SIGNED_IOS_IDENTITY__'
}

shorebird_bootstrap_signed_claim() {
  local record="$1/.shorebird-install/signed-ios.json" macos="$1/.shorebird-install/signed-macos.json"
  local layout="$1/flutter/bin/cache/shorebird/layout" authority="$1/.shorebird-install/cache-authority.json"
  [[ "$(shorebird_bootstrap_signed_identity)" =~ ^[0-9A-F]{40}$ ||
     -e "$record" || -L "$record" || -e "$macos" || -L "$macos" ||
     ( -f "$layout" && "$(< "$layout")" =~ ^shorebird-apple-signed-(ios|macos)-v1$ ) ||
     ( -f "$authority" && "$(< "$authority")" =~ shorebird-apple-signed-(ios|macos)-v1 ) ]]
}

# Select pins from a trusted bin/internal directory, prior to loading any
# script from a writable Flutter installation.
shorebird_bootstrap_describe() {
  SB_INTERNAL="$1"
  SB_PROFILE=legacy
  SB_TOOLCHAIN=
  SB_LINEAGE=none
  SB_RELEASE_ROOT=
  SB_FLOOR=
  local key value document schema= version= development= lineage_field=
  if [[ -e "$SB_INTERNAL/toolchain_security.json" || -L "$SB_INTERNAL/toolchain_security.json" ]]; then
    document="$(shorebird_bootstrap_descriptor "$SB_INTERNAL/toolchain_security.json")" ||
      shorebird_bootstrap_error 'Invalid installed toolchain descriptor.'
    while read -r key value; do
      case "$key" in
        schema) schema="$value" ;;
        contract_version) version="$value" ;;
        security_profile) SB_PROFILE="$value" ;;
        toolchain_id) SB_TOOLCHAIN="$value" ;;
        diversification_profile_id) SB_LINEAGE="$value" lineage_field=1 ;;
        release_root) SB_RELEASE_ROOT="$value" ;;
        min_delegations_version) SB_FLOOR="$value" ;;
        development_exceptions) development="$value" ;;
        *) shorebird_bootstrap_error 'Unknown installed toolchain descriptor field.' ;;
      esac
    done <<< "$document"
    [[ "$schema" == open-shorebird.toolchain-security && "$development" =~ ^(true|false)$ ]] ||
      shorebird_bootstrap_error 'Invalid installed toolchain descriptor.'
  fi

  case "$SB_PROFILE" in
    legacy)
      local root="${SB_INTERNAL%/bin/internal}"
      if shorebird_bootstrap_signed_claim "${root%/flutter}"; then
        shorebird_bootstrap_error 'Signed Apple requires the installed hardened toolchain descriptor.'
      fi
      if [[ "${SHOREBIRD_SECURITY_PROFILE:-legacy}" != legacy || -e "$SB_INTERNAL/shorebird_install.tsv" ]] || {
        [[ -f "$SB_INTERNAL/shorebird_dart_sdk.pins" ]] &&
          LC_ALL=C awk '$1=="contract_version" && $2~/^[23]$/ {found=1} END{exit !found}' "$SB_INTERNAL/shorebird_dart_sdk.pins"
      }; then
        shorebird_bootstrap_error 'A hardened SDK requires an installed hardened toolchain descriptor.'
      fi
      return 0
      ;;
    hardened) [[ "$version" == 2 && -z "$lineage_field" ]] ||
      shorebird_bootstrap_error 'Invalid canonical toolchain descriptor.' ;;
    hardened-diversified) [[ "$version" == 3 && "$SB_LINEAGE" =~ ^sha256:[0-9a-f]{64}$ ]] ||
      shorebird_bootstrap_error 'Invalid diversified toolchain descriptor.' ;;
    *) shorebird_bootstrap_error 'Unknown installed security profile.' ;;
  esac

  [[ "$SB_TOOLCHAIN" =~ ^sha256:[0-9a-f]{64}$ &&
     "$SB_RELEASE_ROOT" =~ ^[A-Za-z0-9+/]+={0,2}$ &&
     "$SB_FLOOR" =~ ^[1-9][0-9]*$ ]] ||
    shorebird_bootstrap_error 'Invalid installed toolchain identity or release root.'
  shorebird_bootstrap_assert SHOREBIRD_SECURITY_PROFILE "$SB_PROFILE"
  shorebird_bootstrap_assert SHOREBIRD_TOOLCHAIN_ID "$SB_TOOLCHAIN"
  shorebird_bootstrap_assert SHOREBIRD_DIVERSIFICATION_PROFILE_ID "${SB_LINEAGE#none}"
  shorebird_bootstrap_assert SHOREBIRD_RELEASE_ROOT "$SB_RELEASE_ROOT"
  shorebird_bootstrap_assert SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION "$SB_FLOOR"

  local official="${FLUTTER_STORAGE_BASE_URL:-}"
  while [[ "$official" == */ ]]; do official="${official%/}"; done
  [[ "${SHOREBIRD_ORIGIN_MODE:-split}" == split &&
     -z "${SHOREBIRD_DOWNLOAD_URL:-}${SHOREBIRD_FLUTTER_STORAGE_BASE_URL:-}" &&
     "$official" != http://localhost:8080/download.flutter.io ]] ||
    shorebird_bootstrap_error 'The installed toolchain requires split artifact origins.'
  SB_HOST="$(shorebird_bootstrap_host)" || shorebird_bootstrap_error 'Unsupported SDK host.'
  SB_ZIP="dart-sdk-$SB_HOST.zip"
  shorebird_bootstrap_read_lock
}

shorebird_bootstrap_read_lock() {
  local lock="$SB_INTERNAL/shorebird_dart_sdk.pins" line key value a b c d extra
  local seen=' ' assets=' ' schema= version= profile= identity= lineage= scope= count=0
  SB_ENGINE= SB_DART= SB_UPSTREAM= SB_CATALOG= SB_FLAT= SB_ARCHIVE_SHA= SB_ARCHIVE_SIZE=
  SB_MEMBERS_SHA= SB_MEMBERS_SIZE= SB_LOCAL_SCOPE_SHA= SB_LOCAL_SCOPE=
  [[ -f "$lock" ]] || shorebird_bootstrap_error 'The installed SDK pins are missing.'
  [[ "$(wc -c < "$lock" | tr -d '[:space:]')" == \
    "$(LC_ALL=C tr -d '\000' < "$lock" | wc -c | tr -d '[:space:]')" ]] ||
    shorebird_bootstrap_error 'Invalid characters in the installed SDK lock.'
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    read -r key value a b c d extra <<< "$line"
    if [[ "$key" == asset ]]; then
      [[ "$value" =~ ^dart-sdk-(darwin|linux|windows)-(arm64|x64)\.zip$ &&
         "$a" =~ ^[0-9a-f]{64}$ && "$b" =~ ^[1-9][0-9]{0,17}$ &&
         "$c" =~ ^[0-9a-f]{64}$ && "$d" =~ ^[1-9][0-9]{0,17}$ &&
         -z "$extra" && "$assets" != *" $value "* ]] ||
        shorebird_bootstrap_error 'Malformed or duplicate SDK asset pin.'
      assets+="$value "
      count=$((count + 1))
      if [[ "$value" == "$SB_ZIP" ]]; then
        SB_ARCHIVE_SHA="$a" SB_ARCHIVE_SIZE="$b" SB_MEMBERS_SHA="$c" SB_MEMBERS_SIZE="$d"
      fi
      continue
    fi
    [[ -n "$value" && -z "$a" && "$seen" != *" $key "* ]] ||
      shorebird_bootstrap_error 'Malformed or duplicate SDK lock field.'
    seen+="$key "
    case "$key" in
      schema) schema="$value" ;;
      contract_version) version="$value" ;;
      engine_revision) SB_ENGINE="$value" ;;
      dart_sdk_revision) SB_DART="$value" ;;
      upstream_engine_revision) SB_UPSTREAM="$value" ;;
      catalog_sha256) SB_CATALOG="$value" ;;
      security_profile) profile="$value" ;;
      toolchain_id) identity="$value" ;;
      diversification_profile_id) lineage="$value" ;;
      local_scope) scope="$value"; SB_LOCAL_SCOPE="$value" ;;
      local_scope_sha256) SB_LOCAL_SCOPE_SHA="$value" ;;
      base_url) SB_FLAT="$(shorebird_bootstrap_base "$value")" ||
        shorebird_bootstrap_error 'Invalid immutable SDK release base.' ;;
      *) shorebird_bootstrap_error 'Unknown SDK lock field.' ;;
    esac
  done < "$lock"
  [[ "$schema" == open-shorebird.dart-sdk-lock &&
     "$profile" == "$SB_PROFILE" && "$identity" == "$SB_TOOLCHAIN" && "$lineage" == "$SB_LINEAGE" &&
     "$SB_ENGINE" =~ ^[0-9a-f]{40}$ && "$SB_DART" =~ ^[0-9a-f]{40}$ &&
     "$SB_UPSTREAM" =~ ^[0-9a-f]{40}$ && "$SB_CATALOG" =~ ^[0-9a-f]{64}$ ]] ||
    shorebird_bootstrap_error 'SDK lock disagrees with the installed toolchain descriptor.'
  case "$version" in
    2) [[ "$count" == 6 && -z "$scope$SB_LOCAL_SCOPE_SHA" ]] ||
        shorebird_bootstrap_error 'SDK lock v2 requires all six host pins.' ;;
    3) [[ "$count" == 1 && "$SB_HOST" == darwin-arm64 && "$(/usr/bin/uname -m)" == arm64 &&
          "$SB_PROFILE" == hardened &&
          ( "$scope" == darwin-arm64-android-arm64-native-runtime ||
            "$scope" == darwin-arm64-macos-arm64-interpreter-full ||
            "$scope" == darwin-arm64-ios-arm64-aot-link ) &&
          "$SB_LOCAL_SCOPE_SHA" =~ ^[0-9a-f]{64}$ && -z "$SB_FLAT" ]] ||
        shorebird_bootstrap_error 'SDK lock v3 requires the protected native Darwin arm64 P4 scope.' ;;
    *) shorebird_bootstrap_error 'Unsupported installed SDK lock version.' ;;
  esac
  [[ -n "$SB_ARCHIVE_SHA" ]] ||
    shorebird_bootstrap_error "No installed SDK asset pin for $SB_HOST."
  shorebird_bootstrap_assert SHOREBIRD_DART_SDK_SHA256 "$SB_ARCHIVE_SHA"
}

# The selected verifier cannot attest to the filesystem it came from.
shorebird_bootstrap_check_apple_mount() {
  local root="$1" verifier="$2"
  local path parent info owner mode data_only=1
  local mount_paths=() paths=()
  case "$root" in
    /) return 1 ;;
    /*) ;;
    *) return 1 ;;
  esac
  case "$verifier" in
    "$root/bin/internal/shorebird_sdk_members.pl"|"$root/flutter/bin/internal/shorebird_sdk_members.pl") ;;
    *) return 1 ;;
  esac
  [[ -f "$verifier" && ! -L "$verifier" ]] || return 1
  path="$verifier"
  while true; do
    if [[ "$data_only" == 1 ]]; then
      mount_paths+=(D "$path")
    else
      mount_paths+=(A "$path")
    fi
    paths+=("$path")
    [[ "$path" == "$root" ]] && data_only=0
    [[ "$path" == / ]] && break
    parent="${path%/*}"
    path="${parent:-/}"
    [[ -d "$path" && ! -L "$path" ]] || return 1
  done
  [[ "$data_only" == 0 ]] || return 1
  # Keep the probe in sync with the Dart, Ruby and Perl consumers.
  /usr/bin/env -i LC_ALL=C /usr/bin/perl -T -e '
sub read_boot_mount {
    my ($path) = @_;
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $path, $buffer) == 0 or die "Cannot inspect Apple mount\n";
    my ($owner, $flags, $extended) = map { unpack("L", substr($buffer, $_, 4)) } (56, 64, 2136);
    substr($buffer, 72, 5) eq "apfs\0" && $owner == 0 &&
        ($flags & 0x1000) && !($flags & 0x200000) or die "Invalid Apple mount\n";
    return [substr($buffer, 48, 8), $flags, $extended];
}

sub boot_mounts {
    $^O eq "darwin" && length(pack("J", 0)) == 8 or die "Unsupported Apple mount layout\n";
    my $system = read_boot_mount("/");
    my $data = read_boot_mount("/System/Volumes/Data");
    ($system->[1] & 0x4001) == 0x4001 && ($data->[2] & 1) && $system->[0] ne $data->[0]
        or die "Cannot identify the Apple boot mounts\n";
    return ($system->[0], $data->[0]);
}

sub require_boot_mount {
    my ($role, $path, $system, $data) = @_;
    ($role eq "D" || $role eq "A") && $path =~ m{\A(/[^\x00]*)\z}
        or die "Invalid Apple mount path\n";
    $path = $1;
    $path eq "/" || ($path !~ m{//|/\.\.?(?:/|\z)|/\z}) or die "Invalid Apple mount path\n";
    my @info = lstat($path);
    @info && (-d _ || ($role eq "D" && -f _)) or die "Invalid Apple mount object: $path\n";
    my $mount = read_boot_mount($path);
    ($mount->[0] eq $data && ($mount->[2] & 1)) ||
        ($role eq "A" && $mount->[0] eq $system && ($mount->[1] & 0x4001) == 0x4001)
        or die "Apple path is outside the boot Data volume: $path\n";
}

@ARGV && @ARGV % 2 == 0 or die "Missing Apple mount paths\n";
my @mounts = boot_mounts();
while (@ARGV) {
    require_boot_mount(shift @ARGV, shift @ARGV, @mounts);
}
' -- "${mount_paths[@]}" || return 1
  data_only=1
  for path in "${paths[@]}"; do
    info="$(/usr/bin/stat -f '%u %p' "$path")" || return 1
    read -r owner mode <<< "$info"
    [[ "$mode" =~ ^[0-7]+$ && "$owner" == 0 ]] || return 1
    if [[ "$path" == "$verifier" ]]; then
      (( (8#$mode & 07777) == 0644 )) || return 1
    elif [[ "$data_only" == 1 ]]; then
      (( (8#$mode & 07777) == 0755 )) || return 1
    else
      (( !(8#$mode & 0022) || (8#$mode & 01000) )) || return 1
    fi
    [[ "$path" == "$root" ]] && data_only=0
  done
  local acl
  acl="$(/bin/ls -lde "${paths[@]}")" || return 1
  local writing_acl='^[[:space:]]+[0-9]+: .*\ballow\b.*\b(write[[:alnum:]_]*|append|delete[[:alnum:]_]*|add_file|add_subdirectory|chown)\b'
  while IFS= read -r info; do
    [[ "$info" =~ $writing_acl ]] && return 1
  done <<< "$acl"
  return 0
}

# A signed layout is a request for verification. Only the pinned launcher can
# admit the image, including this bootstrap and the installed Perl verifier.
shorebird_bootstrap_verify_signed_apple() {
  local root="$1" parent="${1%/*}" mount launcher requirement
  local identity platform other
  case "$SB_LOCAL_SCOPE" in
    darwin-arm64-ios-arm64-aot-link) platform=ios other=macos ;;
    darwin-arm64-macos-arm64-interpreter-full) platform=macos other=ios ;;
    *) return 1 ;;
  esac
  identity="$(shorebird_bootstrap_signed_identity)"
  mount="${parent%/*}"
  launcher="$mount/shorebird"
  local record="$root/.shorebird-install/signed-$platform.json" conflict="$root/.shorebird-install/signed-$other.json"
  [[ -f "$record" && ! -L "$record" && ! -e "$conflict" && ! -L "$conflict" &&
     -f "$root/flutter/bin/cache/shorebird/layout" && ! -L "$root/flutter/bin/cache/shorebird/layout" &&
     "$(< "$root/flutter/bin/cache/shorebird/layout")" == "shorebird-apple-signed-$platform-v1" &&
     "$identity" =~ ^[0-9A-F]{40}$ &&
     "$SB_HOST" == darwin-arm64 && "$SB_PROFILE" == hardened &&
     ( "$SB_INTERNAL" == "$root/bin/internal" || "$SB_INTERNAL" == "$root/flutter/bin/internal" ) &&
     -f "$launcher" && -x "$launcher" && ! -L "$launcher" ]] || return 1
  # Check the mount before the signature check so a writable copy cannot
  # replace the executable between codesign and --verify-install.
  /usr/bin/env -i LC_ALL=C /usr/bin/perl -T -e '
    my ($mount, $root, $cli) = @ARGV;
    $^O eq "darwin" && length(pack("J", 0)) == 8 && $> && $> == $< or die "Invalid Apple host\n";
    $root =~ m{\A/} && $root !~ m{//|/\.\.?(?:/|\z)|/\z} or die "Invalid installation path\n";
    $cli eq "$mount/shorebird" && $cli =~ m{\A(/[^\x00-\x1f]+/shorebird)\z} or die "Invalid launcher path\n";
    $cli = $1;
    my @file = lstat $cli;
    @file && -f _ && $file[3] == 1 or die "Invalid launcher\n";
    my $path = $root;
    my $image = 1;
    while ($path) {
        my @info = lstat $path;
        @info && -d _ && (!$image || $info[0] == $file[0]) or die "Invalid installation ancestor\n";
        $image = 0 if $path eq $mount;
        $path =~ s{/[^/]+\z}{} or die "Invalid installation ancestor\n";
    }
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $cli, $buffer) == 0 or die "Cannot inspect launcher mount\n";
    my $flags = unpack("L", substr($buffer, 64, 4));
    substr($buffer, 72, 5) eq "apfs\0" && ($flags & 0x201001) == 0x1001 &&
        unpack("Z*", substr($buffer, 88, 1024)) eq $mount or die "Invalid launcher mount\n";
  ' -- "$mount" "$root" "$launcher" || return 1
  requirement='anchor apple generic and identifier "org.open-shorebird.signed-'"$platform"'-cli" and certificate leaf[subject.OU] = "43FN6K7B4C" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf = H"'"$identity"'"'
  /usr/bin/env -i LC_ALL=C /usr/bin/codesign --verify --strict -R "=$requirement" "$launcher" || return 1
  /usr/bin/env -i LC_ALL=C "$launcher" --verify-install "$root"
}

shorebird_bootstrap_verify_installation() {
  local root="$1" parent="${1%/*}" marker
  marker="$SB_TOOLCHAIN"$'\t'"$SB_HOST"
  [[ "${root##*/}" == "$SB_HOST" && "${parent##*/}" == "${SB_TOOLCHAIN#sha256:}" &&
     ! -L "$SB_INTERNAL/shorebird_install.tsv" &&
     -f "$SB_INTERNAL/shorebird_install.tsv" &&
     "$(< "$SB_INTERNAL/shorebird_install.tsv")" == "$marker" ]] ||
    shorebird_bootstrap_error 'Select the authenticated toolchain installation for this host.'
  if shorebird_bootstrap_signed_claim "$root"; then
    local target=iOS
    if [[ "$SB_LOCAL_SCOPE" == darwin-arm64-macos-arm64-interpreter-full ]]; then target=macOS; fi
    [[ -z "${FLUTTER_TOOL_ARGS:-}${DART_VM_OPTIONS:-}" ]] &&
      shorebird_bootstrap_verify_signed_apple "$root" ||
      shorebird_bootstrap_error "Signed $target verification failed. Select the authenticated read-only installation."
    export SHOREBIRD_ARTIFACT_OFFLINE=1
    return
  fi
  local args=()
  if [[ -n "$SB_LOCAL_SCOPE_SHA" ]]; then
    args=("$SB_LOCAL_SCOPE_SHA" "$SB_TOOLCHAIN" "$SB_CATALOG" "$SB_ENGINE" "$SB_UPSTREAM" "$SB_DART"
      "$SB_RELEASE_ROOT" "$SB_FLOOR" "$SB_ARCHIVE_SHA" "$SB_ARCHIVE_SIZE" "$SB_MEMBERS_SHA" "$SB_MEMBERS_SIZE"
      "$SB_LOCAL_SCOPE")
  fi
  if [[ "$SB_LOCAL_SCOPE" == darwin-arm64-macos-arm64-interpreter-full ||
        "$SB_LOCAL_SCOPE" == darwin-arm64-ios-arm64-aot-link ]]; then
    [[ -z "${FLUTTER_TOOL_ARGS:-}${DART_VM_OPTIONS:-}" ]] ||
      shorebird_bootstrap_error 'The protected Apple toolchain uses its installed Dart and Flutter tool inputs.'
    shorebird_bootstrap_check_apple_mount "$root" "$SB_INTERNAL/shorebird_sdk_members.pl" ||
      shorebird_bootstrap_error 'Select a protected Apple installation on the boot Data volume.'
    export SHOREBIRD_ARTIFACT_OFFLINE=1
    /usr/bin/env -i LC_ALL=C \
      /usr/bin/perl "$SB_INTERNAL/shorebird_sdk_members.pl" "$root" "${args[@]}" ||
      shorebird_bootstrap_error 'Apple toolchain verification failed. Select the protected installation and enrolled build account.'
    return
  fi
  perl "$SB_INTERNAL/shorebird_sdk_members.pl" "$root" ${args[@]+"${args[@]}"} ||
    shorebird_bootstrap_error 'Installed toolchain verification failed. Repair it with the authenticated installer.'
}

shorebird_bootstrap_forward_offline() {
  local arg
  for arg in "$@"; do
    if [[ "$arg" == --offline ]]; then export SHOREBIRD_ARTIFACT_OFFLINE=1; fi
  done
}
