# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Process-tree lifecycle for the QEMU acceptance lane: launch, wait, kill, sweep.

WHY this module exists: a cut-off QEMU suite orphans its QEMU grandchild, and
the orphan inherits the runner's stdout/stderr capture pipes and keeps them
open, so `communicate()` never sees EOF and the whole battery stalls (the
defect documented at tests/run_all_contracts.py:40-49, commit 803e50d4). This
module is the lane's four-layer answer, and the layers are ordered so that a
failure in any one of them degrades into a loud, named report rather than a
silent stall:

  L1  stdio-to-files.  Every suite is launched with stdout/stderr redirected
      to FILES in the test's capture dir, never to pipes. An orphaned QEMU then
      holds a FILE handle, which blocks nothing: the lane never waits on EOF of
      a stream, so a timeout returns on kill regardless of who holds the files.
      The files are the suite's captured evidence (stdout.log / stderr.log).

  L2  OS-enforced tree kill.  Windows: every suite is created suspended,
      assigned to a job object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, and
      resumed; grandchildren inherit job membership, so when the suite dies for
      ANY reason (pass, fail, timeout, signal, crash) closing the job handle
      makes the OS kill every descendant. POSIX: the suite is launched with
      start_new_session=True and killed with os.killpg(SIGTERM -> grace ->
      SIGKILL), which reaches every descendant that has not re-setsid.
      If the job object cannot be created or assigned, launch FAILS CLOSED
      (LaunchError): a lane that cannot guarantee tree kill says so instead of
      running and orphaning VMs.

  L3  post-run verification sweep.  After EVERY outcome (pass, fail, timeout,
      interruption) the lane snapshots the suite's descendant tree / process
      group, verifies nothing survives, kills and NAMES any survivor in the
      verdict. Creation times are recorded with every PID so a reused PID is
      never killed as if it were ours.

  L4  suite-side hygiene (the suites' own finally-blocks) is existing and is
      deliberately NOT trusted: this module assumes every suite leaks.

Pure stdlib + ctypes only. psutil is not allowed and not used.
"""

import os
import signal
import subprocess
import time
from collections import namedtuple

IS_WINDOWS = os.name == "nt"

# WHY a named record with an explicit status: "survivor" must mean one thing
# everywhere. A process found ALIVE after its suite ended and killed by the
# lane is status "killed" (the verdict names it: that is the L3 sweep doing
# its job). A process that outlived the lane's explicit kill is "stubborn".
# A timeout-path report only carries "stubborn" entries -- members the OS
# already killed with the job/group are the kill working, not surviving.
Survivor = namedtuple("Survivor", ["pid", "creation_time", "name", "status"])

# WHY a module-level registry: the runner's finally-block and its signal path
# must be able to kill whatever is alive when the lane stops for ANY reason --
# normal end, exception, Ctrl+C, SIGTERM. A registry of live launches is the
# single place that knows what "alive" means at that moment.
_LIVE = []


class LaunchError(RuntimeError):
    """The lane could not guarantee its process-tree guarantees for a launch.

    WHY this is fatal rather than a warning: the whole point of the lane is
    that a cut-off suite never leaves a VM running. If the OS refuses to give
    us tree kill (no job object on Windows, no session on POSIX), running the
    suite anyway would reproduce the exact orphan defect the lane exists to
    fix. Fail closed, name the reason, exit nonzero.
    """


# --------------------------------------------------------------------------
# Windows layer: job objects, process snapshots, creation times.
# WHY ctypes against kernel32/ntdll and nothing else: psutil is not allowed
# (no new pip deps in the constrained tooling), and these four calls are the
# entire OS-enforced tree-kill contract.
# --------------------------------------------------------------------------

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

    # Job-object constants (winnt.h / jobobject classes).
    _JobObjectExtendedLimitInformation = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

    # Process access rights used below.
    _PROCESS_ALL_ACCESS = 0x001F0FFF
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _PROCESS_TERMINATE = 0x0001
    _STILL_ACTIVE = 259
    _ERROR_INVALID_PARAMETER = 87

    # Toolhelp snapshot constants.
    _TH32CS_SNAPPROCESS = 0x00000002

    # WHY CREATE_SUSPENDED: assigning a RUNNING process to a job races with
    # whatever it spawns in its first instants. A suspended process cannot have
    # spawned anything yet, so job membership is airtight before the first
    # instruction of suite code runs. The suite is resumed only after the
    # assignment succeeded; if anything fails, the suspended process is
    # terminated before the error surfaces, so no suspended-process zombie is
    # ever left behind.
    _CREATE_SUSPENDED = 0x00000004
    # WHY CREATE_NEW_PROCESS_GROUP for the suite: on Windows a console ctrl
    # event (CTRL_C/CTRL_BREAK) is delivered to every process in the TARGET
    # PROCESS GROUP, not to one process. If the suite inherited the lane's
    # group, a Ctrl+C at the terminal would kill the suite with
    # STATUS_CONTROL_C_EXIT (0xC000013A) at the same instant the lane's
    # handler ran, and the race would resolve as a spurious FAIL instead of
    # the lane's INTERRUPTED verdict. Giving the suite its own group decouples
    # the console-signal surface from the suite: the lane receives the
    # interrupt alone and kills the suite's tree through the job object, which
    # is the lane's tree-kill mechanism on this platform anyway. (Job
    # membership is orthogonal to process-group membership, so tree kill is
    # unaffected.)
    _CREATE_NEW_PROCESS_GROUP = 0x00000200

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", ctypes.c_ulong),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_ulong),
            ("Affinity", ctypes.c_size_t),  # ULONG_PTR
            ("PriorityClass", ctypes.c_long),
            ("SchedulingClass", ctypes.c_long),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_ulong),
            ("dwHighDateTime", ctypes.c_ulong),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_ulong),
            ("cntUsage", ctypes.c_ulong),
            ("th32ProcessID", ctypes.c_ulong),
            ("th32DefaultHeapID", ctypes.c_size_t),  # ULONG_PTR
            ("th32ModuleID", ctypes.c_ulong),
            ("cntThreads", ctypes.c_ulong),
            ("th32ParentProcessID", ctypes.c_ulong),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_ulong),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, ctypes.c_ulong]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulong)]
    _kernel32.GetProcessTimes.restype = wintypes.BOOL
    _kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FILETIME), ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME), ctypes.POINTER(_FILETIME)]
    _kernel32.TerminateProcess.restype = wintypes.BOOL
    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, ctypes.c_uint]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.Process32FirstW.restype = wintypes.BOOL
    _kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wintypes.BOOL
    _kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _ntdll.NtResumeProcess.restype = ctypes.c_long
    _ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]

    def _open_process(access, pid):
        return _kernel32.OpenProcess(access, False, pid)

    def _creation_time(pid):
        """The process's creation time as a 64-bit FILETIME, or None.

        WHY creation times are recorded with every PID we track: PIDs are
        recycled. A sweep that kills "PID 4321" six seconds after recording it
        can kill an unrelated innocent process when 4321 was reused. The
        creation time is the identity; the PID is only the address.
        """
        handle = _open_process(_PROCESS_QUERY_LIMITED_INFORMATION, pid)
        if not handle:
            return None
        try:
            creation = _FILETIME()
            exit_ = _FILETIME()
            kernel = _FILETIME()
            user = _FILETIME()
            if not _kernel32.GetProcessTimes(handle, ctypes.byref(creation),
                                             ctypes.byref(exit_),
                                             ctypes.byref(kernel),
                                             ctypes.byref(user)):
                return None
            return (creation.dwHighDateTime << 32) | creation.dwLowDateTime
        finally:
            _kernel32.CloseHandle(handle)

    def _pid_alive(pid):
        """Whether `pid` currently exists (conservative on access errors)."""
        handle = _open_process(_PROCESS_QUERY_LIMITED_INFORMATION, pid)
        if not handle:
            # WHY conservative: ERROR_INVALID_PARAMETER means the PID is gone;
            # anything else (access denied) means it exists but we cannot see
            # it, and for a cleanup sweep "cannot see" must never read as
            # "dead" -- a survivor we fail to name is worse than a survivor we
            # name.
            err = ctypes.get_last_error()
            return err != _ERROR_INVALID_PARAMETER
        try:
            code = ctypes.c_ulong(0)
            if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == _STILL_ACTIVE
        finally:
            _kernel32.CloseHandle(handle)

    def _terminate_pid(pid, expected_creation):
        """Terminate `pid` iff it is still the process we recorded.

        Returns True when the PID is gone afterwards (or was already gone),
        False when a survivor remains or the creation-time identity no longer
        matches (a reused PID is never killed as if it were ours).
        """
        if not _pid_alive(pid):
            return True
        if expected_creation is not None:
            actual = _creation_time(pid)
            if actual is None or actual != expected_creation:
                # PID reuse: the process at this address is not the one we
                # launched. Never kill it; report it instead.
                return False
        handle = _open_process(_PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION, pid)
        if not handle:
            return False
        try:
            _kernel32.TerminateProcess(handle, 1)
        finally:
            _kernel32.CloseHandle(handle)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                return True
            time.sleep(0.05)
        return not _pid_alive(pid)

    def _snapshot_processes():
        """pid -> (ppid, name) for every process, via a toolhelp snapshot."""
        snapshot = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if not snapshot or snapshot == ctypes.c_void_p(-1).value:
            raise LaunchError("CreateToolhelp32Snapshot failed; cannot snapshot the process tree")
        procs = {}
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            if _kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                while True:
                    procs[entry.th32ProcessID] = (
                        entry.th32ParentProcessID,
                        entry.szExeFile,
                    )
                    if not _kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                        break
        finally:
            _kernel32.CloseHandle(snapshot)
        return procs

    def _descendants(root_pids, procs=None):
        """[(pid, creation_time, name)] of every descendant of `root_pids`.

        WHY the snapshot is taken while the tree is still alive: after a kill,
        the children are gone and there is nothing left to record or name. The
        scan happens BEFORE the kill in every path (timeout, interruption, and
        post-completion hygiene), so the verdict can always name what survived.
        """
        if procs is None:
            procs = _snapshot_processes()
        children = {}
        for pid, (ppid, _name) in procs.items():
            children.setdefault(ppid, []).append(pid)
        found = []
        seen = set()
        frontier = list(root_pids)
        while frontier:
            pid = frontier.pop()
            for child in children.get(pid, []):
                if child in seen:
                    continue
                seen.add(child)
                found.append((child, _creation_time(child), procs[child][1]))
                frontier.append(child)
        return found

    def _create_kill_on_close_job():
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            raise LaunchError(
                "CreateJobObjectW failed (err=%d); the lane cannot guarantee "
                "OS-enforced tree kill on this host" % ctypes.get_last_error())
        ext = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ext.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _kernel32.SetInformationJobObject(
                job, _JobObjectExtendedLimitInformation,
                ctypes.byref(ext), ctypes.sizeof(ext)):
            _kernel32.CloseHandle(job)
            raise LaunchError(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (err=%d); "
                "the lane cannot guarantee OS-enforced tree kill on this host"
                % ctypes.get_last_error())
        return job

    def _assign_and_resume(job, proc, pid):
        """Assign the suspended suite process to `job`, then resume it.

        WHY the process handle is taken from Popen first: it is guaranteed to
        carry the access rights needed for assignment (we created the process).
        OpenProcess is the fallback for CPython variants that do not expose the
        raw handle. If neither works, the suspended process is terminated and a
        LaunchError surfaces -- the lane refuses to run without L2.
        """
        handle = getattr(proc, "_handle", None)
        opened = None
        if not isinstance(handle, int) or not handle:
            opened = _open_process(_PROCESS_ALL_ACCESS, pid)
            handle = opened
        if not handle:
            # WHY terminate-before-raise: the process is suspended and cannot
            # be resumed without a handle, so it must be killed here rather
            # than left as a suspended zombie.
            terminate_handle = _open_process(_PROCESS_TERMINATE, pid)
            if terminate_handle:
                try:
                    _kernel32.TerminateProcess(terminate_handle, 1)
                finally:
                    _kernel32.CloseHandle(terminate_handle)
            raise LaunchError(
                "could not open a handle to the freshly created suite process "
                "(pid=%d); refusing to launch without job-object tree kill" % pid)
        try:
            if not _kernel32.AssignProcessToJobObject(job, wintypes.HANDLE(handle)):
                err = ctypes.get_last_error()
                raise LaunchError(
                    "AssignProcessToJobObject failed for pid=%d (err=%d); the "
                    "host refuses job membership (a parent job with UI "
                    "restrictions?), so the lane cannot guarantee tree kill"
                    % (pid, err))
            status = _ntdll.NtResumeProcess(wintypes.HANDLE(handle))
            if status != 0:
                raise LaunchError(
                    "NtResumeProcess failed for pid=%d (NTSTATUS 0x%08X); the "
                    "suite would never start" % (pid, status & 0xFFFFFFFF))
        finally:
            if opened:
                _kernel32.CloseHandle(opened)

    def _close_job(job):
        if job:
            _kernel32.CloseHandle(job)


# --------------------------------------------------------------------------
# POSIX layer: process groups, /proc scans.
# --------------------------------------------------------------------------

else:
    def _creation_time(pid):  # noqa: D401 - POSIX identity is pgid+starttime
        """POSIX has no FILETIME; the process group id is the tree identity.

        WHY None is honest here: on POSIX the tree kill is by process group
        (start_new_session=True makes the suite its own group leader), and the
        sweep verifies by pgid scan over /proc plus liveness polls. A per-PID
        creation time is not needed because killpg reaches the whole group and
        the group cannot be "reused" out from under a live session.
        """
        return None

    def _pid_alive(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            # WHY conservative: the PID exists but belongs to someone else;
            # for a cleanup sweep that must read as alive-and-unreachable so
            # it is named rather than silently assumed dead.
            return True
        except OSError:
            return False
        return True

    def _terminate_pid(pid, _expected_creation):
        if not _pid_alive(pid):
            return True
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                return True
            time.sleep(0.05)
        return not _pid_alive(pid)

    def _proc_table():
        """pid -> (ppid, pgid, starttime, name), from /proc. Empty off Linux."""
        table = {}
        procdir = "/proc"
        if not os.path.isdir(procdir):
            return table
        for entry in os.listdir(procdir):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                with open(os.path.join(procdir, entry, "stat"), "r") as handle:
                    stat = handle.read()
            except OSError:
                continue
            # WHY rfind(")"): the comm field can contain spaces and parens;
            # everything after the LAST ')' is the fixed-field tail.
            rparen = stat.rfind(")")
            if rparen < 0:
                continue
            name = stat[stat.find("(") + 1:rparen]
            fields = stat[rparen + 2:].split()
            if len(fields) < 20:
                continue
            table[pid] = (int(fields[1]), int(fields[2]), int(fields[19]), name)
        return table

    def _descendants(root_pids, table=None):
        if table is None:
            table = _proc_table()
        if not table:
            return []
        children = {}
        for pid, (ppid, _pgid, _st, _name) in table.items():
            children.setdefault(ppid, []).append(pid)
        found = []
        seen = set()
        frontier = list(root_pids)
        while frontier:
            pid = frontier.pop()
            for child in children.get(pid, []):
                if child in seen:
                    continue
                seen.add(child)
                found.append((child, None, table[child][3]))
                frontier.append(child)
        return found

    def _group_members(pgid):
        """[(pid, name)] of every process whose group is `pgid` (Linux /proc)."""
        table = _proc_table()
        members = []
        for pid, (_ppid, proc_pgid, _st, name) in table.items():
            if proc_pgid == pgid:
                members.append((pid, name))
        return members


# --------------------------------------------------------------------------
# The launch record.
# --------------------------------------------------------------------------

class SuiteLaunch:
    """One suite process and everything the lane recorded about its tree.

    WHY the record carries the capture paths: L1 means the suite's stdout and
    stderr ARE files in the capture dir from the first instruction. An orphan
    holding those files open blocks nothing, and the lane never waits on a
    stream EOF -- it waits on the process, then sweeps the tree.
    """

    def __init__(self, test_id, cmd, cwd, env, capture_dir):
        self.test_id = test_id
        self.cmd = cmd
        self.cwd = cwd
        self.env = env
        self.capture_dir = capture_dir
        self.stdout_path = os.path.join(capture_dir, "stdout.log")
        self.stderr_path = os.path.join(capture_dir, "stderr.log")
        self.pid = None
        self.proc = None
        self.pgid = None            # POSIX: the suite's own process group
        self.job = None             # Windows: job handle (kept until tree death)
        self.job_object = False     # Windows: whether L2 is in force
        self.stdio_mode = "file"    # L1 is a hard invariant, recorded for audit
        self.start_monotonic = None
        self.recorded_descendants = []  # [(pid, creation_time, name)] at kill time
        self.finished = False

    @property
    def alive(self):
        return (not self.finished) and self.proc is not None \
            and self.proc.poll() is None

    def describe_survivors(self, survivors):
        """Human-readable naming of tree survivors for the verdict.

        WHY the status is part of the name: "pid=4321 name=qemu-system-x86_64.exe
        (killed)" and "... (stubborn)" are different facts -- the first is the
        sweep finding and removing an orphan, the second is a process this host
        would not release -- and the verdict must not flatten them together.
        """
        return ["pid=%s name=%s (%s)" % (s.pid, s.name, s.status)
                for s in survivors]


def launch_suite(test_id, cmd, cwd, env, capture_dir):
    """Launch one suite with L1 (stdio-to-files) and L2 (OS tree kill) in force.

    WHY suspended-then-assigned on Windows and start_new_session on POSIX: the
    two platforms have different tree-kill primitives, and both must be in
    force BEFORE the first line of suite code runs, because the suite's first
    act is often to spawn QEMU. A grandchild that exists before the job/group
    is in place is a grandchild the OS will not kill with the tree.
    """
    os.makedirs(capture_dir, exist_ok=True)
    # WHY files and not pipes: see L1 in the module docstring. The suite's own
    # output is the evidence; an orphan holding it open must stall nothing.
    stdout_handle = open(os.path.join(capture_dir, "stdout.log"), "wb")
    stderr_handle = open(os.path.join(capture_dir, "stderr.log"), "wb")
    launch = SuiteLaunch(test_id, cmd, cwd, env, capture_dir)
    launch.start_monotonic = time.monotonic()
    try:
        if IS_WINDOWS:
            launch.proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                creationflags=_CREATE_SUSPENDED | _CREATE_NEW_PROCESS_GROUP,
            )
            launch.pid = launch.proc.pid
            job = None
            try:
                job = _create_kill_on_close_job()
                launch.job = job
                _assign_and_resume(job, launch.proc, launch.pid)
                launch.job_object = True
            except BaseException:
                # WHY terminate-before-raise: a suspended process that is never
                # resumed is a zombie the lane must not leave behind on the way
                # out of a failed launch.
                try:
                    launch.proc.terminate()
                    launch.proc.wait(timeout=10)
                except Exception:
                    pass
                if job:
                    _close_job(job)
                raise
        else:
            launch.proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                start_new_session=True,
            )
            launch.pid = launch.proc.pid
            try:
                launch.pgid = os.getpgid(launch.pid)
            except OSError as exc:
                # WHY fail closed here too: without a process group there is no
                # killpg, i.e. no L2 on POSIX either.
                launch.proc.kill()
                launch.proc.wait()
                raise LaunchError(
                    "could not determine the suite's process group (pid=%d): %s; "
                    "refusing to launch without OS-enforced tree kill"
                    % (launch.pid, exc))
    finally:
        # WHY the handles are closed in the parent right away: the children
        # hold their own duplicated copies of the descriptors; the parent's
        # copies only delay release and would keep the capture files "open in
        # the lane" for the whole run, which is exactly the handle-holding the
        # lane is designed not to depend on.
        stdout_handle.close()
        stderr_handle.close()
    _LIVE.append(launch)
    return launch


def wait_outcome(launch, budget_s, total_deadline=None, interrupt_flag=None):
    """Wait for the suite up to `budget_s`; also watch the total-run deadline.

    Returns (outcome, elapsed_s) with outcome in {"exited", "timeout",
    "interrupted", "total-expired"}. WHY a poll loop instead of proc.wait():
    the lane must notice three other clocks while a suite runs -- the
    per-test budget, the total-run budget, and the interruption flag set by the
    signal handler -- and a blocking wait notices none of them.
    """
    start = time.monotonic()
    deadline = start + budget_s
    while True:
        # WHY the interrupt flag is checked BEFORE the exit poll: if the lane
        # was signalled at the same instant the suite happened to exit (a
        # console broadcast on Windows, a fast suite on POSIX), the honest
        # verdict is INTERRUPTED -- the journey's attribution was voided by
        # the stop, whatever the suite's own exit code says.
        if interrupt_flag is not None and interrupt_flag.get("flag"):
            return "interrupted", time.monotonic() - start
        if launch.proc.poll() is not None:
            return "exited", time.monotonic() - start
        if total_deadline is not None and time.monotonic() >= total_deadline:
            return "total-expired", time.monotonic() - start
        if time.monotonic() >= deadline:
            return "timeout", time.monotonic() - start
        time.sleep(0.1)


def _windows_kill_tree(launch, grace_s):
    """Windows timeout/interruption kill: terminate, then job-close, then sweep.

    WHY job-close is the primary kill and terminate is only the first move:
    KILL_ON_JOB_CLOSE makes the OS responsible for every descendant, including
    grandchildren the suite spawned seconds before the cut-off. terminate() on
    the suite alone would leave those grandchildren running -- that is the
    orphan defect. The recorded-descendant poll afterwards is L3: anything the
    OS somehow left alive is killed and named as "stubborn".
    """
    stubborn = []
    # L3 first: record the tree WHILE it is alive, so the verdict can name it.
    try:
        launch.recorded_descendants = _descendants([launch.pid])
    except LaunchError:
        launch.recorded_descendants = []
    try:
        launch.proc.terminate()
    except OSError:
        pass
    grace_deadline = time.monotonic() + grace_s
    while time.monotonic() < grace_deadline and launch.proc.poll() is None:
        time.sleep(0.05)
    if launch.proc.poll() is None:
        try:
            launch.proc.kill()
        except OSError:
            pass
        try:
            launch.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    # The OS kill: closing the last job handle kills every remaining member.
    _close_job(launch.job)
    launch.job = None
    # L3 verification: poll the recorded PIDs (creation-time guarded). Members
    # the OS killed are the kill working; only what outlives it is reported.
    for pid, creation, name in launch.recorded_descendants:
        if _pid_alive(pid) and not _terminate_pid(pid, creation):
            stubborn.append(Survivor(pid, creation, name, "stubborn"))
    return stubborn


def _posix_kill_tree(launch, grace_s):
    """POSIX timeout/interruption kill: killpg(SIGTERM) -> grace -> SIGKILL.

    WHY the group and not the PID: the suite's QEMU grandchild is in the same
    process group (start_new_session=True made the suite the group leader and
    grandchildren inherit the group), so killpg reaches it without needing a
    descendant walk first. The recorded-descendant scan is kept anyway because
    on Linux it lets the verdict NAME what survived, and because a grandchild
    that re-setsid'd would still be pollable by PID.
    """
    stubborn = []
    try:
        launch.recorded_descendants = _descendants([launch.pid])
    except Exception:
        launch.recorded_descendants = []
    try:
        os.killpg(launch.pgid, signal.SIGTERM)
    except OSError:
        pass
    grace_deadline = time.monotonic() + grace_s
    while time.monotonic() < grace_deadline and launch.proc.poll() is None:
        time.sleep(0.05)
    if launch.proc.poll() is None:
        try:
            os.killpg(launch.pgid, signal.SIGKILL)
        except OSError:
            pass
        try:
            launch.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    else:
        # The group leader exited; the group may still hold members (an orphan
        # QEMU). SIGKILL the group as well -- killpg on a group whose leader is
        # gone still reaches the members.
        try:
            os.killpg(launch.pgid, signal.SIGKILL)
        except OSError:
            pass
    # L3 verification: recorded PIDs, then the whole group over /proc.
    for pid, creation, name in launch.recorded_descendants:
        if _pid_alive(pid) and not _terminate_pid(pid, creation):
            stubborn.append(Survivor(pid, creation, name, "stubborn"))
    try:
        for pid, name in _group_members(launch.pgid):
            if _pid_alive(pid) and not _terminate_pid(pid, None):
                stubborn.append(Survivor(pid, None, name, "stubborn"))
    except Exception:
        # WHY a sweep failure is not fatal here: the kill already happened;
        # the sweep is verification. An unreadable /proc degrades the naming,
        # not the kill. The caller reports the kill outcome either way.
        pass
    return stubborn


def terminate_tree(launch, grace_s):
    """Kill a live suite's whole tree for timeout/interruption.

    Returns the list of Survivor records for processes that outlived the kill
    ("stubborn"). WHY return instead of raise: a survivor is a fact about this
    host that the verdict must carry, not an exception the lane should swallow
    -- the verdict is already TIMEOUT/INTERRUPTED and stays so.
    """
    if launch.finished:
        return []
    if IS_WINDOWS:
        stubborn = _windows_kill_tree(launch, grace_s)
    else:
        stubborn = _posix_kill_tree(launch, grace_s)
    launch.finished = True
    _unregister(launch)
    return stubborn


def finish(launch):
    """Post-completion L3 hygiene for a suite that exited on its own.

    WHY this runs even on PASS: the documented defect is an orphaned QEMU
    grandchild after a cut-off suite, and the same orphan shape appears when a
    suite exits 0 while its QEMU is still winding down or was never reaped.
    The sweep records the tree, kills anything still alive (status "killed" --
    the verdict NAMES them, because an orphan found after a "passed" suite is
    a fact the report must carry), and closes the job (Windows) or scans the
    group (POSIX) so the OS owns any remainder. Processes that outlive the
    explicit kill are returned with status "stubborn".
    """
    if launch.finished:
        return []
    found = []
    if IS_WINDOWS:
        try:
            descendants = _descendants([launch.pid])
        except LaunchError:
            descendants = []
        # WHY record-then-close rather than close-then-poll: naming requires
        # the snapshot taken while the orphans are still visible; the job close
        # afterwards is the OS guarantee that nothing in the job survives.
        launch.recorded_descendants = descendants
        for pid, creation, name in descendants:
            if _pid_alive(pid):
                dead = _terminate_pid(pid, creation)
                found.append(Survivor(
                    pid, creation, name,
                    "killed" if dead else "stubborn"))
        _close_job(launch.job)
        launch.job = None
        # Final poll: anything the job close somehow missed and the terminate
        # above did not take is named stubborn.
        for survivor in list(found):
            if survivor.status == "stubborn":
                continue
            if _pid_alive(survivor.pid):
                dead = _terminate_pid(survivor.pid, survivor.creation_time)
                if not dead:
                    found.append(Survivor(
                        survivor.pid, survivor.creation_time,
                        survivor.name, "stubborn"))
    else:
        # POSIX: a reparented orphan keeps its pgid, so the group scan is the
        # sweep that sees it (the ppid has already changed to init).
        try:
            for pid, name in _group_members(launch.pgid):
                if _pid_alive(pid):
                    dead = _terminate_pid(pid, None)
                    found.append(Survivor(pid, None, name,
                                          "killed" if dead else "stubborn"))
        except Exception:
            pass
        try:
            for pid, name in _group_members(launch.pgid):
                if _pid_alive(pid):
                    found.append(Survivor(pid, None, name, "stubborn"))
        except Exception:
            pass
    launch.finished = True
    _unregister(launch)
    # De-duplicate by (pid, status) while preserving order: a PID can appear
    # twice when it was killed once and then found alive again before dying.
    seen = set()
    unique = []
    for item in found:
        key = (item.pid, item.status)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def shutdown_all(grace_s):
    """The finally-block safety net: kill and close everything still live.

    WHY this exists on top of per-test cleanup: the lane can be stopped by an
    unexpected exception between launch and cleanup, or by a signal whose
    handler only set a flag. Whatever is in _LIVE at that moment must die with
    its tree and its job/group handles must close, or the OS keeps the VM alive
    past the lane's death.
    """
    all_survivors = []
    for launch in list(reversed(_LIVE)):
        try:
            all_survivors.extend(terminate_tree(launch, grace_s))
        except Exception:
            # WHY swallow here: shutdown_all is the last line of defence; one
            # stuck launch must not prevent the others from being killed.
            pass
    _LIVE.clear()
    return all_survivors


def _unregister(launch):
    try:
        _LIVE.remove(launch)
    except ValueError:
        pass


def install_signal_handlers(set_flag):
    """Route SIGINT/SIGTERM (and SIGBREAK on Windows) into a flag, not logic.

    WHY flag-only: a signal handler runs on the interpreter thread at an
    arbitrary point; doing tree kills inside it risks re-entering the very
    cleanup the handler is meant to trigger. The handler sets the flag, the
    wait loop notices within 100 ms, kills the tree through the normal path,
    writes the INTERRUPTED verdict, and the finally-block calls shutdown_all
    as the guarantee. WHY SIGBREAK too: on Windows, Ctrl+Break arrives as
    SIGBREAK and is the only console interrupt a lane running in its own
    process group can receive.
    """
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            # WHY the handler is passed through unchanged: Python invokes
            # signal handlers as handler(signum, frame), so the caller's
            # handler must already carry that exact signature. Wrapping it
            # here with a different arity would raise TypeError at the first
            # delivered signal -- the one moment this code cannot afford to.
            signal.signal(sig, set_flag)
        except (OSError, ValueError, RuntimeError):
            # WHY tolerated: some platforms refuse some handlers (and a
            # non-main thread refuses all); the finally-block shutdown_all is
            # the guarantee that does not depend on signal delivery.
            pass