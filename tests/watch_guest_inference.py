#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Watches the guest's console for the inference service's own words.

WHY this script exists: the guest's console is the device's own record of
what it did, and a run that takes hours has to be watched without a person
holding a terminal. The script reads the console log the Device Studio serves
and prints the lines that belong to the inference service, so the wait can be
left running.

WHAT IT PRINTS: only the guest's lines, and only the ones that name the
service or the model's own progress. It writes no conclusion of its own.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

STUDIO_URL = os.environ.get("GUEST_STUDIO_URL", "http://127.0.0.1:4300").rstrip("/")
# WHY the wait is bounded: a watcher that never returns is a watcher nobody
# can trust, and the device has to say something eventually. The bound is
# generous enough for a run under emulation.
TIMEOUT = float(os.environ.get("GUEST_WATCH_TIMEOUT", "21600"))
INTERESTING = ("[aid]", "[AGENT_MGR]", "transformer", "generative")


def main():
    try:
        with urllib.request.urlopen(f"{STUDIO_URL}/api/serial", timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as error:
        print(f"[WATCH] the Device Studio is not answering on {STUDIO_URL} ({error}).")
        return 2
    cursor = int(payload.get("cursor", 0))
    deadline = time.time() + TIMEOUT
    print(f"[WATCH] following the guest's console from line {cursor}.")
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{STUDIO_URL}/api/serial?after={cursor}", timeout=30) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.URLError as error:
            print(f"[WATCH] the Device Studio stopped answering ({error}).")
            return 2
        for line in payload.get("lines", []):
            line = str(line)
            if any(marker in line for marker in INTERESTING):
                print(f"[WATCH] {line}", flush=True)
                if "native transformer execution generated new tokens" in line:
                    print("[WATCH] the guest reported generated tokens.")
                    return 0
        cursor = int(payload.get("next_index", cursor))
        time.sleep(2.0)
    print("[WATCH] the wait ended without the guest reporting generated tokens.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
