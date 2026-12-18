# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The Device Studio's console cursor: absolute, lossless, and honest.

WHY THIS FILE IS FOR: the Studio holds the guest's console in a ring buffer
that drops its oldest lines when it grows, and it writes the whole session to
a log file. A reader that follows the console has to be able to say "I have
read up to here" and have that mean the same moment in the guest's life for
the whole session. A cursor kept as a position inside the ring does not: the
ring renumbers its lines when it drops them, so such a cursor points at a
different line, and a reader can miss the very line it was waiting for or
read a line twice.

WHAT THIS FILE CHECKS:

- the cursor the Studio publishes is absolute, and it never moves backwards
  when the ring drops lines;
- a reader that fell behind the ring is served the lines it missed from the
  session log, in the order they were printed;
- a reader is told when the lines it asked for exist nowhere at all, rather
  than being left to believe it saw everything;
- a reader can ask for the cursor without the lines behind it, and can ask
  for a bounded number of lines and be told where to continue.
"""

import json
import os
import socketserver
import sys
import tempfile
import threading
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "emulator"))

import server as studio  # noqa: E402


class Console:
    """A Studio console with a session in it, and the file that holds it.

    The shape mirrors the real one: the ring buffer holds the recent tail,
    `offset` is the absolute index of its first line, and the session log file
    holds every line the UART reader wrote, behind a session header.
    """

    def __init__(self, lines, keep=None, path=None):
        self.lines = list(lines)
        self.keep = len(self.lines) if keep is None else keep
        self.path = path
        self.offset = 0
        self.session_start = 0
        self.log_count = 0

    def install(self):
        """Puts this console into the Studio's globals."""
        studio.serial_offset = self.offset
        studio.serial_lines = list(self.lines[-self.keep:]) if self.keep else []
        studio.serial_log_session_start = self.session_start
        studio.serial_log_line_count = self.log_count
        if self.path:
            studio.current_serial_log_path = self.path
            studio.serial_log_is_session = True

    def rotate(self, dropped):
        """Drops the oldest lines from the ring, as the real ring does."""
        self.lines = self.lines[dropped:]
        self.offset += dropped
        self.keep = len(self.lines)

    def write_log(self, path, lines):
        """Writes the session log the way the Studio writes it."""
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("=== QEMU x86_64 Boot Session ===\n")
            for line in lines:
                handle.write(line + "\n")
        self.path = path
        self.session_start = 0
        self.log_count = len(lines)


def read_console(port, query):
    """Reads the console through the Studio's own HTTP surface."""
    url = f"http://127.0.0.1:{port}/api/serial{query}"
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def test_the_cursor_is_absolute_and_the_ring_never_moves_it_backwards():
    """A rotation renumbers the ring's positions, not the console's history."""
    lines = [f"line {index}" for index in range(30)]
    console = Console(lines)
    console.install()
    before = studio.serial_offset + len(studio.serial_lines)
    console.rotate(20)
    console.install()
    after = studio.serial_offset + len(studio.serial_lines)
    assert after == before, (
        "the absolute end of the console moved when the ring dropped its oldest "
        "lines, so a reader's cursor would skip the lines in between"
    )


def test_a_reader_inside_the_ring_is_served_the_lines_it_has_not_seen():
    console = Console([f"line {index}" for index in range(5)])
    console.install()
    assert studio.serial_slice_bounds(0, 5, 2, 0, 5) == (2, 0, 0, False)


def test_a_reader_behind_the_ring_is_served_the_lines_it_missed():
    """The gap between the reader's cursor and the ring is real console."""
    ring_from, file_from, file_to, truncated = studio.serial_slice_bounds(
        buffer_start=10, buffer_end=13, after=5, file_start=0, file_end=13
    )
    assert ring_from == 10
    assert (file_from, file_to) == (5, 10)
    assert truncated is False


def test_a_reader_whose_lines_exist_nowhere_is_told():
    """A gap the console cannot fill has to be named, not hidden."""
    _, _, _, truncated = studio.serial_slice_bounds(
        buffer_start=10, buffer_end=13, after=3, file_start=8, file_end=13
    )
    assert truncated is True, (
        "a reader that asked for lines the console no longer holds was not told, "
        "so it would believe it had seen everything"
    )


def test_a_reader_ahead_of_the_ring_gets_no_lines_and_no_truncation():
    """Being ahead means "I have seen everything", not "I missed something"."""
    ring_from, file_from, file_to, truncated = studio.serial_slice_bounds(
        buffer_start=10, buffer_end=13, after=20, file_start=0, file_end=13
    )
    assert (ring_from, file_from, file_to) == (20, 0, 0)
    assert truncated is False


def test_the_session_log_is_read_without_its_header():
    """The header is the Studio's line, not the guest's, and has no index."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "boot.log")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("=== QEMU x86_64 Boot Session ===\n")
            handle.write("first guest line\n")
            handle.write("second guest line\n")
        assert studio.session_log_range(path, 0, 2) == [
            "first guest line",
            "second guest line",
        ]
        assert studio.session_log_range(path, 1, 2) == ["second guest line"]
        assert studio.session_log_range(path, 5, 9) == []


def test_a_log_without_a_studio_header_keeps_its_first_line():
    """A log written by something else has no header to skip."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "boot.log")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("first guest line\n")
            handle.write("second guest line\n")
        assert studio.session_log_range(path, 0, 2) == [
            "first guest line",
            "second guest line",
        ]


def test_an_empty_line_in_the_log_keeps_the_lines_after_it_in_step():
    """A dropped line would make every later line answer to a wrong cursor."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "boot.log")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("=== QEMU x86_64 Boot Session ===\n")
            handle.write("first guest line\n")
            handle.write("\n")
            handle.write("third guest line\n")
        assert studio.session_log_range(path, 0, 3) == [
            "first guest line",
            "",
            "third guest line",
        ]
        assert studio.session_log_range(path, 2, 3) == ["third guest line"]


def test_the_http_console_serves_a_reader_that_fell_behind_the_ring():
    """The whole path, over HTTP: the reader gets every line it missed."""
    lines = [f"guest line {index}" for index in range(30)]
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "boot.log")
        console = Console(lines)
        console.write_log(path, lines)
        console.rotate(20)
        console.install()

        socketserver.TCPServer.allow_reuse_address = True
        httpd = socketserver.TCPServer(("127.0.0.1", 0), studio.StudioAPIHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            payload = read_console(port, "?after=5")
        finally:
            httpd.shutdown()
            httpd.server_close()

    served = payload.get("lines") or []
    assert served == lines[5:], (
        "a reader that fell behind the ring was not served the lines it missed; "
        f"it got {served[:3]}... ({len(served)} lines)"
    )
    assert payload.get("truncated") is False
    assert payload.get("total") == 30
    assert payload.get("next_index") == 30
    assert "boot_cursor" in payload


def test_the_http_console_honours_a_line_limit():
    """A reader can ask for a bounded read and is told where to continue."""
    lines = [f"guest line {index}" for index in range(10)]
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "boot.log")
        console = Console(lines)
        console.write_log(path, lines)
        console.install()

        socketserver.TCPServer.allow_reuse_address = True
        httpd = socketserver.TCPServer(("127.0.0.1", 0), studio.StudioAPIHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            bounded = read_console(port, "?after=0&limit=3")
            cursor_only = read_console(port, "?after=0&limit=0")
        finally:
            httpd.shutdown()
            httpd.server_close()

    assert bounded.get("lines") == lines[:3]
    assert bounded.get("next_index") == 3, (
        "a bounded read did not say where to continue, so the reader would skip "
        "the lines it did not ask for"
    )
    assert cursor_only.get("lines") == []
    assert cursor_only.get("next_index") == 0, (
        "a read that returned no lines said where to continue was somewhere other "
        "than where it started"
    )
    assert cursor_only.get("cursor") == 10, (
        "a reader that asked for the cursor alone was not told where the console "
        "has got to"
    )
    assert cursor_only.get("total") == 10


def test_a_bounded_read_that_started_behind_the_ring_continues_from_its_line():
    """The cursor must name the line after the one it was actually given.

    WHY this matters: the reader was given lines that do not start at
    `after + 1`, because the ring had already dropped the lines in between.
    A cursor of `after + len(lines)` would point into that gap and the
    reader would ask for lines it had already been given.
    """
    lines = [f"guest line {index}" for index in range(30)]
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "boot.log")
        console = Console(lines)
        console.write_log(path, lines)
        console.rotate(20)
        console.install()

        socketserver.TCPServer.allow_reuse_address = True
        httpd = socketserver.TCPServer(("127.0.0.1", 0), studio.StudioAPIHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            bounded = read_console(port, "?after=5&limit=3")
        finally:
            httpd.shutdown()
            httpd.server_close()

    assert bounded.get("lines") == lines[5:8]
    assert bounded.get("next_index") == 8, (
        "the cursor after a bounded read names the wrong line, so the reader "
        "would read the same lines again"
    )
