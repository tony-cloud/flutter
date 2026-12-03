#!/usr/bin/env python3
# Copyright 2026 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Check installation-key entry points and private bridges on a final binary."""

import argparse
from pathlib import Path
import subprocess
import sys


REQUIRED = {
    "shorebird_begin_installation_enrollment_v3",
    "shorebird_complete_installation_enrollment_v3",
    "shorebird_free_string",
    "shorebird_init_selection_v3",
    "shorebird_set_installation_key_provider_v3",
}

PRIVATE = {
    "shorebird_admit_installed_yaml",
    "shorebird_admission_open",
    "shorebird_commit_load_source",
    "shorebird_dynamic_operation_allowed",
    "shorebird_has_installation_key_provider_v3",
    "shorebird_init_selection_v3_with_host",
    "shorebird_init_with_host",
    "shorebird_open_admitted_linux_base",
    "shorebird_open_linux_bundled_base",
    "shorebird_record_configuration_refusal",
    "shorebird_reject_staged_patch",
    "shorebird_resolve_interpreter_key_v3",
    "shorebird_validate_patch_source",
}
PRIVATE_PREFIXES = ("shorebird_bind_", "shorebird_last_admission_")


def exports(tool: str, binary_format: str, binary: Path) -> set[str]:
    if binary_format == "pe":
        output = subprocess.check_output(
            [tool, "--coff-exports", str(binary)], text=True
        )
        return {
            line.strip().removeprefix("Name: ")
            for line in output.splitlines()
            if line.strip().startswith("Name: ")
        }

    flags = ["--defined-only", "--extern-only", "--format=posix"]
    if binary_format == "elf":
        flags.append("--dynamic")
    output = subprocess.check_output([tool, *flags, str(binary)], text=True)
    prefix = "_" if binary_format == "macho" else ""
    return {
        line.split()[0].removeprefix(prefix).split("@")[0]
        for line in output.splitlines()
        if line.strip()
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("elf", "macho", "pe"), required=True)
    parser.add_argument("--tool", help="Path to llvm-nm or (for PE) llvm-readobj")
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    tool = args.tool or ("llvm-readobj" if args.format == "pe" else "llvm-nm")
    try:
        symbols = exports(tool, args.format, args.binary)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Could not inspect exports in {args.binary}: {error}", file=sys.stderr)
        return 1
    missing = REQUIRED - symbols
    leaked = {
        symbol
        for symbol in symbols
        if symbol in PRIVATE or symbol.startswith(PRIVATE_PREFIXES)
    }
    if missing:
        print(f"Missing public exports: {', '.join(sorted(missing))}", file=sys.stderr)
    if leaked:
        print(f"Exported private symbols: {', '.join(sorted(leaked))}", file=sys.stderr)
    if missing or leaked:
        return 1
    print(f"Installation provider exports verified for {args.binary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
