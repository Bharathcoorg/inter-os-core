#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

# ==============================================================================
# Inter OS — Sovereign Smartphone Hardware Flashing Tool (AArch64 Fastboot Automator)
# ==============================================================================
# Flashes or tether-boots Inter OS onto physical smartphone hardware (generic
# Android fastboot targets across mainstream mobile SoC classes) using the standard
# Android Fastboot protocol (AOSP Boot Image v2).
#
# MODES
#   boot  Tethered RAM boot. Nothing is written to persistent storage.
#   flash Persistent write to the boot partition. Gated: see the gates below.
#   info  Validate the container and report. Never contacts a device.
#
# WHY flash mode is gated and boot mode is not: `fastboot boot` loads the image
# into RAM and the phone is back to its previous state on the next power cycle,
# while `fastboot flash` overwrites the boot partition of a real phone. The
# PowerShell flasher in this repository already gates that write behind
# -AllowPersistentFlash, an exactly-one-device check, an optional expected
# product, an unlocked-bootloader check, a [DANGER] summary and a typed
# confirmation. This script performed the same write with none of those gates,
# which made it the one path around the safety layer on a Linux host.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# WHY distinct exit codes: a refusal is the gate working, not a broken tool, so
# a caller has to be able to tell "the operator declined, or the target was
# wrong" apart from "the image is not flashable" and from "the command line was
# wrong". The refusal code is deliberately not 0, because a caller that reads 0
# as success would otherwise believe a phone was flashed when it was not.
EXIT_FAILED=1
EXIT_USAGE=2
EXIT_REFUSED=3

usage() {
    cat <<'USAGE'
Usage: flash_phone.sh [IMAGE] [MODE] [OPTIONS]

Modes:
  boot                 Tethered RAM boot. Writes nothing to persistent storage.
  flash                Persistent write to the boot partition. Gated (see below).
  info                 Validate the container and report. Never contacts a device.

Options:
  --allow-persistent-flash
                       Opt in to the persistent write performed by MODE=flash.
                       Without this flag MODE=flash refuses before any device
                       command is run.
  --expected-product NAME
                       Refuse to act unless the connected device reports exactly
                       this product string (whole string, case-sensitive).
  -h, --help           Print this help and exit.

Gates applied before any device operation, in order:
  1. MODE=flash requires --allow-persistent-flash. Without it the script
     refuses before it builds an image, contacts a device, or writes anything.
  2. Exactly one device must be reported by `fastboot devices`. Zero devices
     and more than one device are both refused.
  3. MODE=flash with --expected-product requires the reported product to match
     that string exactly.
  4. MODE=flash requires the device to report an unlocked bootloader
     (`fastboot getvar unlocked`).
  5. MODE=flash prints a [DANGER] summary and requires the operator to type
     FLASH exactly (case-sensitive) before the write proceeds.

Exit codes:
  0  Success.
  1  The image was rejected, or fastboot itself failed.
  2  Usage error (unknown option, missing option value, unknown mode, extra
     arguments).
  3  Refused by a safety gate: no --allow-persistent-flash, the device count is
     not exactly one, the product did not match --expected-product, the
     bootloader is locked, or the confirmation was not exactly FLASH.
USAGE
}

# --- Argument parsing --------------------------------------------------------
#
# WHY the flags are parsed before anything else runs: the persistent-flash gate
# has to be able to refuse before the script builds an image, contacts a device
# or prints anything that could be mistaken for a flash that was about to
# happen.
ALLOW_PERSISTENT_FLASH=0
EXPECTED_PRODUCT=""
POSITIONAL_COUNT=0
POS_IMAGE=""
POS_MODE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --allow-persistent-flash)
            ALLOW_PERSISTENT_FLASH=1
            shift
            ;;
        --expected-product)
            if [ $# -lt 2 ]; then
                echo "[ERROR] --expected-product requires a product name."
                usage >&2
                exit $EXIT_USAGE
            fi
            EXPECTED_PRODUCT="$2"
            if [ -z "$EXPECTED_PRODUCT" ]; then
                echo "[ERROR] --expected-product requires a non-empty product name."
                usage >&2
                exit $EXIT_USAGE
            fi
            shift 2
            ;;
        --expected-product=*)
            EXPECTED_PRODUCT="${1#*=}"
            if [ -z "$EXPECTED_PRODUCT" ]; then
                echo "[ERROR] --expected-product requires a non-empty product name."
                usage >&2
                exit $EXIT_USAGE
            fi
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            while [ $# -gt 0 ]; do
                POSITIONAL_COUNT=$((POSITIONAL_COUNT + 1))
                case "$POSITIONAL_COUNT" in
                    1) POS_IMAGE="$1" ;;
                    2) POS_MODE="$1" ;;
                    *) echo "[ERROR] Too many positional arguments."; usage >&2; exit $EXIT_USAGE ;;
                esac
                shift
            done
            ;;
        -*)
            echo "[ERROR] Unknown option: $1"
            usage >&2
            exit $EXIT_USAGE
            ;;
        *)
            POSITIONAL_COUNT=$((POSITIONAL_COUNT + 1))
            case "$POSITIONAL_COUNT" in
                1) POS_IMAGE="$1" ;;
                2) POS_MODE="$1" ;;
                *) echo "[ERROR] Too many positional arguments."; usage >&2; exit $EXIT_USAGE ;;
            esac
            shift
            ;;
    esac
done

TARGET_IMG="${POS_IMAGE:-"$ROOT_DIR/target/boot-aarch64.img"}"
MODE="${POS_MODE:-boot}"

# WHY the mode is validated: exit code 2 means a usage error, and an
# unrecognised mode used to fall through every branch and exit 0, so a typo
# looked like a successful run that had done nothing at all.
case "$MODE" in
    boot|Boot|flash|Flash|info|Info) ;;
    *)
        echo "[ERROR] Unknown mode: '$MODE'. Expected boot, flash or info."
        usage >&2
        exit $EXIT_USAGE
        ;;
esac

echo "============================================================"
echo "  Inter OS — Sovereign Smartphone Hardware Flasher v4.6"
echo "============================================================"

# WHY the opt-in is checked here and not next to the write: refusing early
# means no image is built, no device is contacted, and no output can be
# mistaken for a flash that was about to happen.
if { [ "$MODE" = "flash" ] || [ "$MODE" = "Flash" ]; } && [ "$ALLOW_PERSISTENT_FLASH" -ne 1 ]; then
    echo "[REFUSED] Persistent flashing is disabled by default."
    echo "[REFUSED] Re-run with --allow-persistent-flash only after verifying the device and image."
    exit $EXIT_REFUSED
fi

# 1. Locate Fastboot binary
FASTBOOT=""
CANDIDATES=(
    "fastboot"
    "$HOME/Android/Sdk/platform-tools/fastboot"
    "$HOME/platform-tools/fastboot"
    "/usr/lib/android-sdk/platform-tools/fastboot"
    "/usr/bin/fastboot"
    "/opt/android-sdk/platform-tools/fastboot"
)

for c in "${CANDIDATES[@]}"; do
    if command -v "$c" &> /dev/null; then
        FASTBOOT="$(command -v "$c")"
        break
    elif [ -x "$c" ]; then
        FASTBOOT="$c"
        break
    fi
done

if [ -z "$FASTBOOT" ]; then
    echo "[WARNING] 'fastboot' was not found in PATH or standard Android SDK directories."
    echo "Please install android-tools or Android Platform Tools."
    FASTBOOT="fastboot"
else
    echo "[OK] Fastboot found at: $FASTBOOT"
fi

# WHY the value is taken out of the `name: value` answer instead of being
# pattern-matched against the whole reply: a locked bootloader answers
# "unlocked: no", and a substring search for the word "unlocked" finds that
# very word in the locked answer and then calls the device unlocked.
#
# WHY the awk never exits early: `fastboot getvar` output is piped in, and an
# early exit would leave the writer with SIGPIPE, which `set -o pipefail`
# would turn into a failed pipeline and an aborted script.
fastboot_getvar() { # $1=variable name -> the value the device reported, if any
    local var="$1" raw
    raw=$("$FASTBOOT" getvar "$var" 2>&1 || true)
    printf '%s\n' "$raw" | awk -v want="$var" '
        {
            gsub(/\r/, "")
            idx = index($0, ":")
            if (idx == 0) next
            name = substr($0, 1, idx - 1)
            gsub(/^[ \t]+|[ \t]+$/, "", name)
            if (tolower(name) != tolower(want)) next
            value = substr($0, idx + 1)
            gsub(/^[ \t]+|[ \t]+$/, "", value)
            if (!printed) {
                print value
                printed = 1
            }
        }'
}

# 2. Check Image File
if [ ! -f "$TARGET_IMG" ]; then
    echo "[BUILDING] Image not found at '$TARGET_IMG'. Compiling now..."
    if [ -f "$SCRIPT_DIR/../qemu/build.sh" ]; then
        "$SCRIPT_DIR/../qemu/build.sh"
    elif command -v pwsh &> /dev/null; then
        pwsh -NoProfile -ExecutionPolicy Bypass -File "$SCRIPT_DIR/../qemu/build.ps1"
    elif command -v powershell &> /dev/null; then
        powershell -NoProfile -ExecutionPolicy Bypass -File "$SCRIPT_DIR/../qemu/build.ps1"
    else
        cargo +nightly run --manifest-path "$SCRIPT_DIR/mkbootimg/Cargo.toml" -- --kernel "$SCRIPT_DIR/../target/aarch64-unknown-none/debug/kernel-aarch64" --output "$TARGET_IMG"
    fi
fi

FILE_SIZE=$(wc -c < "$TARGET_IMG" | tr -d ' ')
if command -v sha256sum &> /dev/null; then
    SHA256_HASH=$(sha256sum "$TARGET_IMG" | awk '{print $1}')
elif command -v shasum &> /dev/null; then
    SHA256_HASH=$(shasum -a 256 "$TARGET_IMG" | awk '{print $1}')
else
    SHA256_HASH="unavailable"
fi

echo "[IMAGE] Target Image: $TARGET_IMG"
echo "[IMAGE] Image Size:   $FILE_SIZE bytes"
echo "[IMAGE] SHA-256 Hash: $SHA256_HASH"

# Verify header magic
MAGIC=$(head -c 8 "$TARGET_IMG")
if [ "$MAGIC" != "ANDROID!" ]; then
    echo "[ERROR] Invalid boot image! Expected 'ANDROID!', got '$MAGIC'."
    exit $EXIT_FAILED
fi
echo "[OK] Android Boot Image v2 container header verified (Magic: 'ANDROID!')."

# --- Payload integrity -------------------------------------------------------
#
# WHY: magic alone certified containers carrying no usable payload. The image
# generator used to synthesise a "device tree" as the FDT magic d00dfeed followed
# by ASCII, and a "ramdisk" as the cpio magic 070701 followed by ASCII, while
# reporting non-zero dtb_size/ramdisk_size. Both start with the correct magic, so
# a magic-only check passes them. The structure is what distinguishes them: a cpio
# newc header is 110 ASCII-hex bytes closed by a TRAILER!!! record, and an FDT
# header carries a totalsize plus struct/strings extents that must fit the
# payload, with the struct block opening on an FDT_BEGIN token.
PAGE_SIZE=$(od -An -tu4 -j36 -N4 "$TARGET_IMG" | tr -d ' ')
KERNEL_SIZE=$(od -An -tu4 -j8 -N4 "$TARGET_IMG" | tr -d ' ')
RAMDISK_SIZE=$(od -An -tu4 -j16 -N4 "$TARGET_IMG" | tr -d ' ')
SECOND_SIZE=$(od -An -tu4 -j24 -N4 "$TARGET_IMG" | tr -d ' ')
DTB_SIZE=$(od -An -tu4 -j1632 -N4 "$TARGET_IMG" | tr -d ' ')

FILE_SIZE=$(wc -c < "$TARGET_IMG" | tr -d ' ')

be32() { # $1=absolute offset -> big-endian u32, or 0 when the read is out of range
    # WHY the bound check: the header fields are read before they are validated.
    # A fabricated dtb supplies ASCII where off_dt_struct belongs, which decodes
    # to ~1.6e9, so dereferencing it made od seek past EOF and the script died
    # with an od error instead of reporting a clean rejection.
    if [ $(( $1 + 4 )) -gt "$FILE_SIZE" ]; then echo 0; return; fi
    od -An -tx1 -j"$1" -N4 "$TARGET_IMG" | tr -d ' \n' | \
        awk '{ printf "%d", strtonum("0x" $1) }'
}
be32safe() { # $1=offset $2=limit -> value only when within the limit
    if [ $(( $1 + 4 )) -gt "$2" ]; then echo 0; return; fi
    be32 "$1"
}
aligned() { # $1=offset $2=size ; payload start of the next page-aligned section
    if [ "$2" -eq 0 ]; then echo "$1"; else
        echo $(( $1 + $2 + ( ($3 - ($2 % $3)) % $3 ) ))
    fi
}

RAMDISK_OFF=$PAGE_SIZE
RAMDISK_OFF=$(aligned "$RAMDISK_OFF" "$KERNEL_SIZE" "$PAGE_SIZE")
DTB_OFF=$(aligned "$RAMDISK_OFF" "$RAMDISK_SIZE" "$PAGE_SIZE")

PROBLEMS=""
if [ "$RAMDISK_SIZE" -lt 120 ]; then
    PROBLEMS="${PROBLEMS}
          - ramdisk is only ${RAMDISK_SIZE} bytes; a cpio newc archive needs a 110-byte header plus TRAILER!!!"
elif ! dd if="$TARGET_IMG" bs=1 skip=$((RAMDISK_OFF + 110)) count=$((RAMDISK_SIZE - 110)) 2>/dev/null | grep -q "TRAILER!!!"; then
    PROBLEMS="${PROBLEMS}
          - ramdisk has no cpio TRAILER!!! record; it is not a real cpio archive"
fi

if [ "$DTB_SIZE" -lt 40 ]; then
    PROBLEMS="${PROBLEMS}
          - dtb is only ${DTB_SIZE} bytes; a flattened device tree needs a 40-byte header"
else
    TOTAL=$(be32safe $((DTB_OFF + 4)) "$FILE_SIZE")
    OFF_STRUCT=$(be32safe $((DTB_OFF + 8)) "$FILE_SIZE")
    OFF_STRINGS=$(be32safe $((DTB_OFF + 12)) "$FILE_SIZE")
    SIZE_STRINGS=$(be32safe $((DTB_OFF + 32)) "$FILE_SIZE")
    SIZE_STRUCT=$(be32safe $((DTB_OFF + 36)) "$FILE_SIZE")
    if [ "$TOTAL" -lt 40 ] || [ "$TOTAL" -gt "$DTB_SIZE" ]; then
        PROBLEMS="${PROBLEMS}
          - dtb header totalsize ${TOTAL} is not within [40, ${DTB_SIZE}]"
    elif [ $((OFF_STRUCT + SIZE_STRUCT)) -gt "$DTB_SIZE" ] || \
         [ $((OFF_STRINGS + SIZE_STRINGS)) -gt "$DTB_SIZE" ]; then
        PROBLEMS="${PROBLEMS}
          - dtb struct/strings extents extend past the payload"
    elif [ "$OFF_STRUCT" -lt 40 ] || [ "$OFF_STRUCT" -ge "$TOTAL" ]; then
        PROBLEMS="${PROBLEMS}
          - dtb off_dt_struct ${OFF_STRUCT} is not inside the payload"
    else
        TOKEN=$(be32 $((DTB_OFF + OFF_STRUCT)))
        if [ "$TOKEN" -ne 1 ]; then
            PROBLEMS="${PROBLEMS}
          - dtb struct block does not open with an FDT_BEGIN token (found ${TOKEN})"
        fi
    fi
fi

if [ -n "$PROBLEMS" ]; then
    echo ""
    echo "[REJECTED] This image is a valid container but its payloads are not real:${PROBLEMS}"
    echo "[REJECTED] Refusing to report this image as verified or to flash it."
    exit $EXIT_FAILED
fi

echo "[OK] Payload integrity verified: ramdisk carries a cpio archive, dtb carries an FDT."
echo "[NOT READY] This platform has never been booted on physical hardware; a successful"
echo "[NOT READY] flash is not expected to reach a usable interface."

# If Mode is Info, we are done
if [ "$MODE" = "info" ] || [ "$MODE" = "Info" ]; then
    echo "[INFO] Container structure and payload integrity verified."
    exit 0
fi

# 3. Check Connected Physical Devices
echo ""
echo "--- [Querying Connected Physical Smartphone Devices] ---"
DEVICES=$("$FASTBOOT" devices 2>/dev/null || true)

# WHY the device rows are parsed instead of counting non-empty lines: `fastboot
# devices` prints a "List of devices attached" banner above the device rows, so
# counting every line reports one connected device as two and the
# exactly-one-device gate would refuse a correct target.
DEVICE_ROWS=$(printf '%s\n' "$DEVICES" | awk '
    {
        gsub(/\r/, "")
        if (NF >= 2 && $2 ~ /^(fastboot|bootloader|recovery|sideload|unauthorized|download)$/) {
            print $1 "\t" $2
        }
    }
')
DEVICE_COUNT=$(printf '%s\n' "$DEVICE_ROWS" | awk 'NF { n++ } END { print n + 0 }')

if [ "$DEVICE_COUNT" -gt 0 ]; then
    echo "[DEVICE] Connected Fastboot Devices:"
    echo "$DEVICES"
fi

# 4. Perform Operation
echo ""
if [ "$MODE" = "boot" ] || [ "$MODE" = "Boot" ]; then
    # WHY zero devices still exits 0 here while the flash path refuses: a
    # tethered RAM boot writes nothing to the phone, so "nobody is connected
    # yet" is a waiting state, not a refused destructive operation. The exit
    # code of this mode is unchanged from before the gates were added.
    if [ "$DEVICE_COUNT" -eq 0 ]; then
        echo "[WAITING] No devices found in Fastboot mode."
        echo "Please connect your phone via USB and enter Fastboot mode (adb reboot bootloader)."
        echo ""
        echo "Direct Boot Commands (run once connected):"
        echo "  fastboot boot \"$TARGET_IMG\""
        echo ""
        echo "[INFO] Container structure and payload integrity verified."
        exit 0
    fi
    # Gate 2: exactly one device. The PowerShell flasher refuses the same way,
    # because an operation aimed at an ambiguous device set can land on the
    # wrong phone.
    if [ "$DEVICE_COUNT" -ne 1 ]; then
        echo "[REFUSED] Expected exactly one Fastboot device; found $DEVICE_COUNT. Refusing to continue."
        exit $EXIT_REFUSED
    fi
    echo "[OPERATION] Initiating Tethered Live RAM Boot (fastboot boot)..."
    "$FASTBOOT" boot "$TARGET_IMG"
    echo "[SUCCESS] Inter OS kernel loaded and booted on physical smartphone!"
elif [ "$MODE" = "flash" ] || [ "$MODE" = "Flash" ]; then
    # Gate 2: exactly one device before anything is written.
    if [ "$DEVICE_COUNT" -ne 1 ]; then
        echo "[REFUSED] Expected exactly one Fastboot device before any flash; found $DEVICE_COUNT."
        if [ "$DEVICE_COUNT" -eq 0 ]; then
            echo "[WAITING] No devices found in Fastboot mode."
            echo "Please connect your phone via USB and enter Fastboot mode (adb reboot bootloader)."
            echo ""
            echo "Re-run with --allow-persistent-flash once exactly one device is connected."
        else
            echo "[REFUSED] Connect exactly one device in Fastboot mode and re-run."
        fi
        exit $EXIT_REFUSED
    fi

    DEVICE_SERIAL=$(printf '%s\n' "$DEVICE_ROWS" | awk 'NF { split($0, f, "\t"); print f[1]; exit }')
    DEVICE_PRODUCT=$(fastboot_getvar product)
    DEVICE_UNLOCKED=$(fastboot_getvar unlocked)

    # Gate 3: the optional expected product, matched as a whole string.
    if [ -n "$EXPECTED_PRODUCT" ]; then
        if [ "$DEVICE_PRODUCT" != "$EXPECTED_PRODUCT" ]; then
            echo "[REFUSED] Connected device product '$DEVICE_PRODUCT' does not match --expected-product '$EXPECTED_PRODUCT'."
            echo "[REFUSED] Refusing to continue."
            exit $EXIT_REFUSED
        fi
        echo "[OK] Device product matches expected target '$EXPECTED_PRODUCT'."
    fi

    # Gate 4: the bootloader must be unlocked, or the write fails halfway and
    # leaves a phone with no bootable partition.
    case "$(printf '%s' "$DEVICE_UNLOCKED" | tr '[:upper:]' '[:lower:]')" in
        yes|true)
            echo "[OK] Bootloader reports an unlocked state."
            ;;
        *)
            echo "[REFUSED] Bootloader does not report an unlocked state (reported: '${DEVICE_UNLOCKED:-none}')."
            echo "[REFUSED] Refusing persistent flash."
            exit $EXIT_REFUSED
            ;;
    esac

    # Gate 5: the operator sees what is about to be written, and has to say so.
    echo ""
    echo "[DANGER] This operation writes to persistent device storage."
    echo "[DANGER] Device serial: $DEVICE_SERIAL"
    echo "[DANGER] Device product: ${DEVICE_PRODUCT:-unknown}"
    echo "[DANGER] Target partition: boot"
    echo "[DANGER] Image SHA-256: $SHA256_HASH"
    printf "Type FLASH to continue, or anything else to abort: "
    CONFIRMATION=""
    # WHY the read failure is swallowed: an EOF or a closed stdin is not a
    # confirmation, so it must fall through to the abort branch below rather
    # than killing the script with `set -e`.
    IFS= read -r CONFIRMATION || true
    echo ""
    # WHY the carriage return is stripped: a terminal on Windows (Git Bash,
    # MSYS, WSL) delivers CRLF to a script's `read`, so the comparison would
    # see "FLASH\r" and refuse a confirmation the operator actually typed.
    # The line terminator is not part of what was typed; the content is.
    CONFIRMATION="${CONFIRMATION%$'\r'}"
    if [ "$CONFIRMATION" != "FLASH" ]; then
        echo "[ABORTED] Persistent flash cancelled; no device storage was modified."
        exit $EXIT_REFUSED
    fi

    echo "[OPERATION] Flashing Inter OS to physical boot partition..."
    "$FASTBOOT" flash boot "$TARGET_IMG"
    echo "[SUCCESS] Boot partition flashed successfully!"
    echo "Rebooting smartphone into Inter OS..."
    "$FASTBOOT" reboot
    echo "[DONE] Smartphone rebooted. Welcome to Sovereign Inter OS."
fi
