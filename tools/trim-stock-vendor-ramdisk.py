#!/usr/bin/env python3
"""Prune stock recovery-only entries and AVB first-stage mount flags from stock_vendor_ramdisk."""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

REMOVE_PATHS = {
    "miui.factoryreset.rc",
    "system/bin/adbd",
    "system/bin/fastbootd",
    "system/bin/hw/android.hardware.boot-service.mtk_recovery",
    "system/bin/hw/android.hardware.health-service.example_recovery",
    "system/bin/logcat",
    "system/bin/logd",
    "system/bin/recovery",
    "system/bin/servicemanager",
    "system/bin/sh",
    "system/bin/toolbox",
    "system/bin/toybox",
    "system/bin/update_engine_sideload",
    "system/etc/init/android.hardware.boot-service.mtk_recovery.rc",
    "system/etc/init/android.hardware.health-service.example_recovery.rc",
    "system/etc/init/recovery-persist.rc",
    "system/etc/init/recovery-refresh.rc",
    "system/etc/init/servicemanager.recovery.rc",
    "system/etc/recovery.fstab",
    "system/etc/security/otacerts.zip",
    "system/etc/vintf/manifest/android.hardware.boot-service.mtk.xml",
    "system/etc/vintf/manifest/android.hardware.health-service.example.xml",
    "system/lib64/librecovery_ui.so",
}
FIRST_STAGE_FSTAB = "first_stage_ramdisk/fstab.mt6899"
REQUIRED_PLATFORM_PATHS = {
    FIRST_STAGE_FSTAB,
    "lib/modules/adsp.ko",
    "lib/modules/modules.dep",
    "lib/modules/modules.load",
    "lib/modules/modules.load.recovery",
}
REQUIRED_RECOVERY_PATHS = {
    "system/bin/fastbootd",
    "system/bin/logcat",
    "system/bin/logd",
    "system/bin/minadbd",
    "system/bin/recovery",
    "system/bin/servicemanager",
    "system/bin/update_engine_sideload",
    "system/etc/recovery.fstab",
    "system/etc/vintf/manifest.xml",
    "vendor/etc/vintf/manifest/android.hardware.boot-service.mtk.xml",
}


def normalize_path(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def is_avb_flag(flag: str) -> bool:
    return flag == "avb" or flag.startswith("avb=") or flag.startswith("avb_keys=")


def strip_fstab_avb_flags(fstab_bytes: bytes) -> tuple[bytes, int]:
    text = fstab_bytes.decode("utf-8")
    stripped_count = 0
    out_lines: list[str] = []

    for line in text.splitlines(keepends=True):
        trimmed = line.lstrip()
        if not trimmed or trimmed.startswith("#"):
            out_lines.append(line)
            continue

        parts = re.split(r"(\s+)", line)
        token_indices = [idx for idx, part in enumerate(parts) if idx % 2 == 0 and part != ""]
        if len(token_indices) >= 5:
            mgr_idx = token_indices[4]
            flags = parts[mgr_idx].split(",")
            kept_flags = [flag for flag in flags if not is_avb_flag(flag)]
            stripped_count += len(flags) - len(kept_flags)
            parts[mgr_idx] = ",".join(kept_flags)
            out_lines.append("".join(parts))
        else:
            out_lines.append(line)

    return "".join(out_lines).encode("utf-8"), stripped_count


def fstab_has_avb_flags(fstab_bytes: bytes) -> bool:
    text = fstab_bytes.decode("utf-8")
    for line in text.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        columns = trimmed.split()
        if len(columns) >= 5 and any(is_avb_flag(flag) for flag in columns[4].split(",")):
            return True
    return False


def build_cpio_record(magic: bytes, fields: list[int], raw_name: bytes, payload: bytes) -> bytes:
    updated_fields = list(fields)
    updated_fields[6] = len(payload)
    updated_fields[11] = len(raw_name)
    updated_fields[12] = 0

    record = bytearray(magic)
    for value in updated_fields:
        record.extend(f"{value:08X}".encode("ascii"))
    record.extend(raw_name)
    while len(record) % 4 != 0:
        record.append(0)
    record.extend(payload)
    while len(record) % 4 != 0:
        record.append(0)
    return bytes(record)


def parse_cpio_entries(data: bytes) -> dict[str, bytes]:
    entries: dict[str, bytes] = {}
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
        payload = data[position:file_end]
        position = (file_end + 3) & ~3

        if name == "TRAILER!!!":
            return entries
        entries[normalize_path(name)] = payload

    raise RuntimeError("newc CPIO archive has no trailer")


def trim_cpio(data: bytes) -> tuple[bytes, int, int]:
    output = bytearray()
    position = 0
    removed = 0
    avb_stripped = 0
    removed_inodes: set[tuple[int, int, int]] = set()
    retained_inodes: set[tuple[int, int, int]] = set()

    while position + 110 <= len(data):
        record_start = position
        header = data[position : position + 110]
        magic = header[:6]
        if magic not in (b"070701", b"070702"):
            raise RuntimeError("invalid newc CPIO header")

        fields = [int(header[6 + index * 8 : 14 + index * 8], 16) for index in range(13)]
        position += 110
        name_size = fields[11]
        name_end = position + name_size
        if name_size < 1 or name_end > len(data) or data[name_end - 1] != 0:
            raise RuntimeError("invalid newc CPIO pathname")

        raw_name = data[position:name_end]
        name = raw_name[:-1].decode("utf-8", errors="surrogateescape")
        normalized = normalize_path(name)
        position = (name_end + 3) & ~3
        file_end = position + fields[6]
        if file_end > len(data):
            raise RuntimeError("truncated newc CPIO payload")
        payload = data[position:file_end]
        position = (file_end + 3) & ~3

        if name == "TRAILER!!!":
            output.extend(data[record_start:])
            break

        remove = (
            normalized == "res"
            or normalized.startswith("res/")
            or normalized in REMOVE_PATHS
            or normalized.startswith("system/etc/vintf/manifest/")
        )
        inode = (fields[7], fields[8], fields[0])
        if remove:
            removed += 1
            removed_inodes.add(inode)
        elif normalized == FIRST_STAGE_FSTAB:
            if magic != b"070701":
                raise RuntimeError("CRC CPIO format (070702) is unsupported for fstab rewrite")
            patched_payload, stripped = strip_fstab_avb_flags(payload)
            avb_stripped += stripped
            output.extend(build_cpio_record(magic, fields, raw_name, patched_payload))
            retained_inodes.add(inode)
        else:
            output.extend(data[record_start:position])
            retained_inodes.add(inode)
    else:
        raise RuntimeError("newc CPIO archive has no trailer")

    if removed_inodes & retained_inodes:
        raise RuntimeError("a removed recovery-only entry shares a CPIO inode with retained data")

    return bytes(output), removed, avb_stripped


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
        platform_entries = parse_cpio_entries(platform_cpio)
        platform_paths = set(platform_entries)
        missing_platform = REQUIRED_PLATFORM_PATHS - platform_paths
        if missing_platform:
            raise RuntimeError(
                "stock platform ramdisk lacks required paths: "
                + ", ".join(sorted(missing_platform))
            )

        recovery_entries = parse_cpio_entries(unpack_lz4(arguments.recovery_fragment))
        recovery_paths = set(recovery_entries)
        missing_recovery = REQUIRED_RECOVERY_PATHS - recovery_paths
        if missing_recovery:
            raise RuntimeError(
                "recovery fragment lacks required entries: "
                + ", ".join(sorted(missing_recovery))
            )
        bad_recovery_manifests = sorted(
            path
            for path in recovery_paths
            if path.startswith("system/etc/vintf/manifest/") and path.endswith(".xml")
        )
        for manifest_path in bad_recovery_manifests:
            manifest_text = recovery_entries[manifest_path].decode("utf-8", errors="replace")
            if 'type="device"' in manifest_text or "type='device'" in manifest_text:
                raise RuntimeError(
                    f"recovery fragment places device VINTF manifest in framework dir: {manifest_path}"
                )

        trimmed_cpio, removed, avb_stripped = trim_cpio(platform_cpio)
        trimmed_entries = parse_cpio_entries(trimmed_cpio)
        trimmed_paths = set(trimmed_entries)

        if REQUIRED_PLATFORM_PATHS - trimmed_paths:
            raise RuntimeError("trimming removed a required platform ramdisk path")
        if ({"res", *REMOVE_PATHS} & trimmed_paths) or any(
            path.startswith("res/") or path.startswith("system/etc/vintf/manifest/")
            for path in trimmed_paths
        ):
            raise RuntimeError("recovery-only paths remain in the trimmed ramdisk")
        if fstab_has_avb_flags(trimmed_entries[FIRST_STAGE_FSTAB]):
            raise RuntimeError(f"AVB flags remain in {FIRST_STAGE_FSTAB}")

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
            f"removed {removed} recovery-only entries; "
            f"stripped {avb_stripped} AVB fstab flags"
        )
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Stock vendor ramdisk trim failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
