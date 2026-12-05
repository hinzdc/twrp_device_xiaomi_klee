#!/usr/bin/env python3
"""Remove recovery-only duplicates from the stock platform vendor ramdisk."""

import argparse
import pathlib
import shutil
import struct
import subprocess
import sys

REMOVE_PATHS = {
    "system/bin/recovery",
    "system/bin/fastbootd",
}
REQUIRED_PLATFORM_PATHS = {
    "lib/modules/adsp.ko",
    "system/bin/update_engine_sideload",
}
REQUIRED_RECOVERY_PATHS = {
    "system/bin/fastbootd",
    "system/bin/recovery",
    "system/bin/update_engine_sideload",
}


def normalize_path(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def cpio_paths(data: bytes) -> set[str]:
    paths: set[str] = set()
    position = 0

    while position + 110 <= len(data):
        header = data[position : position + 110]
        if header[:6] not in (b"070701", b"070702"):
            raise RuntimeError("invalid newc CPIO header")

        fields = [int(header[6 + index * 8 : 14 + index * 8], 16) for index in range(13)]
        position += 110
        name_size = fields[11]
        name_end = position + name_size
        if name_size < 1 or name_end > len(data) or data[name_end - 1] != 0:
            raise RuntimeError("invalid newc CPIO pathname")

        name = data[position : name_end - 1].decode("utf-8", errors="surrogateescape")
        position = (name_end + 3) & ~3
        file_end = position + fields[6]
        if file_end > len(data):
            raise RuntimeError("truncated newc CPIO payload")
        position = (file_end + 3) & ~3

        if name == "TRAILER!!!":
            return paths
        paths.add(normalize_path(name))

    raise RuntimeError("newc CPIO archive has no trailer")


def trim_cpio(data: bytes) -> tuple[bytes, int]:
    output = bytearray()
    position = 0
    removed = 0
    removed_paths: set[str] = set()
    removed_inodes: set[tuple[int, int, int]] = set()
    retained_inodes: set[tuple[int, int, int]] = set()

    while position + 110 <= len(data):
        record_start = position
        header = data[position : position + 110]
        if header[:6] not in (b"070701", b"070702"):
            raise RuntimeError("invalid newc CPIO header")

        fields = [int(header[6 + index * 8 : 14 + index * 8], 16) for index in range(13)]
        position += 110
        name_size = fields[11]
        name_end = position + name_size
        if name_size < 1 or name_end > len(data) or data[name_end - 1] != 0:
            raise RuntimeError("invalid newc CPIO pathname")

        name = data[position : name_end - 1].decode("utf-8", errors="surrogateescape")
        normalized = normalize_path(name)
        position = (name_end + 3) & ~3
        file_end = position + fields[6]
        if file_end > len(data):
            raise RuntimeError("truncated newc CPIO payload")
        position = (file_end + 3) & ~3

        if name == "TRAILER!!!":
            output.extend(data[record_start:])
            break

        remove = (
            normalized == "res"
            or normalized.startswith("res/")
            or normalized in REMOVE_PATHS
        )
        inode = (fields[7], fields[8], fields[0])
        if remove:
            removed += 1
            removed_paths.add(normalized)
            removed_inodes.add(inode)
        else:
            output.extend(data[record_start:position])
            retained_inodes.add(inode)
    else:
        raise RuntimeError("newc CPIO archive has no trailer")

    if removed_inodes & retained_inodes:
        raise RuntimeError("a removed recovery-only entry shares a CPIO inode with retained data")

    required_removed = {"res", *REMOVE_PATHS}
    if not required_removed.issubset(removed_paths):
        missing = ", ".join(sorted(required_removed - removed_paths))
        raise RuntimeError(f"stock ramdisk lacks expected recovery-only paths: {missing}")

    return bytes(output), removed


def unpack_lz4(path: pathlib.Path) -> bytes:
    lz4 = shutil.which("lz4")
    if not lz4:
        raise RuntimeError("lz4 is required to trim the stock vendor ramdisk")
    result = subprocess.run(
        [lz4, "-d", "-c", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=pathlib.Path)
    parser.add_argument("--recovery-fragment", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    arguments = parser.parse_args()

    try:
        platform_cpio = unpack_lz4(arguments.input)
        platform_paths = cpio_paths(platform_cpio)
        missing_platform = REQUIRED_PLATFORM_PATHS - platform_paths
        if missing_platform:
            raise RuntimeError(
                "stock platform ramdisk lacks required paths: "
                + ", ".join(sorted(missing_platform))
            )

        # Require the recovery fragment's copies before dropping platform duplicates.
        recovery_paths = cpio_paths(unpack_lz4(arguments.recovery_fragment))
        missing_recovery = REQUIRED_RECOVERY_PATHS - recovery_paths
        if missing_recovery:
            raise RuntimeError(
                "recovery fragment lacks required binaries: "
                + ", ".join(sorted(missing_recovery))
            )

        trimmed_cpio, removed = trim_cpio(platform_cpio)
        trimmed_paths = cpio_paths(trimmed_cpio)
        if REQUIRED_PLATFORM_PATHS - trimmed_paths:
            raise RuntimeError("trimming removed a required platform ramdisk path")
        if {"res", *REMOVE_PATHS} & trimmed_paths:
            raise RuntimeError("recovery-only paths remain in the trimmed ramdisk")

        lz4 = shutil.which("lz4")
        if not lz4:
            raise RuntimeError("lz4 is required to compress the trimmed vendor ramdisk")
        result = subprocess.run(
            [lz4, "-l", "-9", "-c"],
            input=trimmed_cpio,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_bytes(result.stdout)
        print(
            "Trimmed stock platform ramdisk: "
            f"{arguments.input.stat().st_size} -> {len(result.stdout)} bytes; "
            f"removed {removed} recovery-only entries"
        )
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Stock vendor ramdisk trim failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
