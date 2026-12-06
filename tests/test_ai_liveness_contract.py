# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The inference engine reports that it is alive while it is working.

WHAT THIS FILE IS FOR:
A model pass on the emulated device takes minutes. The kernel's supervisor
declares a service failed once its heartbeat goes stale, and a service that was
answering a request the whole time was not dead. These pins keep the engine
reporting from inside the work it is doing:

1. The report is issued from the innermost compute loop and from the weight
   reader, not only from the daemon's idle loop.
2. The report names the service the running daemon owns, so the search and
   agent daemons do not report as the inference service.
3. The report is device-gated, so the host test suite never issues a syscall.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_the_engine_reports_liveness_from_inside_its_work():
    service_lib = read_source("userspace/system-service/src/lib.rs")
    inference_rs = read_source("userspace/system-service/src/inference.rs")
    weights_rs = read_source("userspace/system-service/src/weights.rs")

    assert "fn report_inference_liveness(" in service_lib
    assert "crate::report_inference_liveness();" in inference_rs
    assert "crate::report_inference_liveness();" in weights_rs

    # WHY the report is device-gated: the heartbeat is a raw syscall, and the
    # host test suite links the same engine code against the host's std.
    helper = service_lib[service_lib.find("fn report_inference_liveness("):]
    helper = helper[: helper.find("\n}\n")]
    assert '#[cfg(target_os = "none")]' in helper
    assert "std::service_heartbeat(service_id)" in helper


def test_each_daemon_reports_as_the_service_it_owns():
    service_lib = read_source("userspace/system-service/src/lib.rs")

    # WHY the id is set per daemon: the kernel refuses a heartbeat that arrives
    # from a task other than the one that owns the named service, so a daemon
    # that reported a hardcoded id would be refused by the kernel it reports to.
    assert "set_liveness_service_id(std::ai::SERVICE_INFERENCE);" in service_lib
    assert "set_liveness_service_id(std::ai::SERVICE_SEARCH);" in service_lib
    assert "set_liveness_service_id(std::ai::SERVICE_AGENT);" in service_lib

    # WHY the report follows wall-clock time: the innermost loop runs hundreds
    # of thousands of times per pass, and a heartbeat per work unit would spend
    # the pass in syscalls.
    assert "const LIVENESS_REPORT_INTERVAL_MS: u64 = 100;" in service_lib
    assert "const LIVENESS_CHECK_UNITS: u64 = 16;" in service_lib


def test_the_kernel_supervisor_still_declares_a_service_that_stopped_reporting_failed():
    services_rs = read_source("kernel/src/services.rs")

    # WHY the userspace report is not the whole answer: a service that stops
    # reporting must still be declared failed, or a wedged service would look
    # alive forever.
    assert "HEARTBEAT_TIMEOUT_TICKS" in services_rs
    assert "ServiceState::Failed" in services_rs
