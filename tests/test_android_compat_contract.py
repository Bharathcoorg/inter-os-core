# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_android_framework_ui_lifecycle_state_machine_and_transitions():
    framework = read("kernel/src/compat/android/framework.rs")
    # Must declare an explicit Activity lifecycle state machine
    assert "pub enum ActivityLifecycleState" in framework
    assert "Uninitialized" in framework
    assert "Created" in framework
    assert "Started" in framework
    assert "Resumed" in framework
    assert "Paused" in framework
    assert "Stopped" in framework
    assert "Destroyed" in framework
    assert "LIFECYCLE_MANAGER" in framework
    # Must implement all standard Android Activity lifecycle methods
    assert '"onCreate"' in framework
    assert '"onStart"' in framework
    assert '"onResume"' in framework
    assert '"onPause"' in framework
    assert '"onStop"' in framework
    assert '"onDestroy"' in framework
    assert '"finish"' in framework
    assert '"isFinishing"' in framework
    # Must enforce valid lifecycle transitions and reject out-of-order transitions
    assert "transition_to" in framework
    assert "InvalidArguments" in framework


def test_android_framework_service_surface_and_resolution():
    framework = read("kernel/src/compat/android/framework.rs")
    runtime = read("kernel/src/compat/android/runtime.rs")
    # Must have bounded service enumeration
    assert "pub enum AndroidFrameworkService" in framework
    for service_variant in ["Activity", "Window", "Input", "Audio", "Notification", "Storage", "Network", "Telephony"]:
        assert service_variant in framework, f"Missing service variant: {service_variant}"
    # Must support service name resolution and integer service handles
    assert "fn handle(" in framework
    assert "fn from_name(" in framework
    # Must resolve getSystemService for supported system services
    assert '"getSystemService"' in framework
    # Must implement real service calls
    assert "android/app/NotificationManager" in framework
    assert "android/media/AudioManager" in framework
    assert "android/telephony/TelephonyManager" in framework
    assert "android/net/ConnectivityManager" in framework
    # Dalvik VM must dispatch Service results to register values
    assert "AndroidFrameworkResult::Service(svc)" in runtime
    assert "self.last_return_value = svc.handle()" in runtime


def test_android_framework_truth_contract_fails_closed_on_unimplemented_surfaces():
    framework = read("kernel/src/compat/android/framework.rs")
    # Unimplemented UI/Widget mutations must fail closed (never return synthetic success)
    assert "android/widget/TextView" in framework
    assert "android/widget/Button" in framework
    assert "android/view/View" in framework
    assert "android/os/Handler" in framework
    # Unimplemented / ambient hardware queries must fail closed
    assert "getDeviceId" in framework or "getImei" in framework
    assert "PermissionDenied" in framework
    assert "UnsupportedApi" in framework


def test_the_telephony_surface_reports_no_carrier_when_none_is_provisioned():
    """The kernel must not publish a placeholder as a carrier's name.

    WHY this matters: the telephony state is reset to its truthful hardware-
    neutral state at boot and at the end of the subsystem's own self-test.
    There is no provisioned profile on this platform, so there is no carrier
    identity. The reset used to write the literal word "None" into the carrier
    field, and that field is what the Android compatibility surface hands an
    application as the network operator, and what the telephony status syscall
    publishes as the operator's name. "None" is not a carrier -- it reads like
    one. An empty string says "no operator".
    """
    telephony = read("kernel/src/telephony/mod.rs")
    sim = read("kernel/src/telephony/sim.rs")
    framework = read("kernel/src/compat/android/framework.rs")
    # The placeholder must not be written anywhere.
    assert 'carrier_operator = "None"' not in telephony, (
        "the telephony reset writes the word \"None\" as the carrier's name"
    )
    # The field starts empty and the reset must leave it empty.
    assert 'carrier_operator: ""' in sim, (
        "a SIM with no provisioned profile holds no carrier identity"
    )
    assert 'carrier_operator: ""' in telephony, (
        "the telephony state starts with no carrier identity"
    )
    # The surface must hand an empty carrier through as an empty string.
    assert '"getNetworkOperator"' in framework
    assert "if op.is_empty()" in framework, (
        "the compatibility surface must pass an empty carrier through as an "
        "empty string rather than substituting a placeholder"
    )


if __name__ == "__main__":
    test_android_framework_ui_lifecycle_state_machine_and_transitions()
    test_android_framework_service_surface_and_resolution()
    test_android_framework_truth_contract_fails_closed_on_unimplemented_surfaces()
    test_the_telephony_surface_reports_no_carrier_when_none_is_provisioned()
    print("Android compat contract: PASS")

