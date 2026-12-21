"""Unit tests for AuthPrivacyGuard and Capturer auto-pause behavior."""

from __future__ import annotations

from PIL import Image

from freefall.capture.auth_guard import AuthPrivacyGuard, match_auth_reason
from freefall.capture.capturer import Capturer
from freefall.clock import SessionClock
from freefall.types import DisplayGeometry


class _FakeBackend:
    name = "fake"

    def __init__(self) -> None:
        self.grabs = 0

    def grab(self, display: DisplayGeometry, max_edge: int) -> Image.Image:
        self.grabs += 1
        return Image.new("RGB", (64, 64), (10, 20, 30))


def test_match_auth_reason_detects_auth_windows_and_processes():
    assert match_auth_reason("Sign in - Google Accounts - Chrome", "chrome.exe") is not None
    assert match_auth_reason("Enter password", "app.exe") is not None
    assert match_auth_reason("Two-Factor Verification Code", "chrome.exe") is not None
    assert match_auth_reason("Any Title", "CredentialUIBroker.exe") is not None
    assert match_auth_reason("Vault", "Bitwarden.exe") is not None
    assert match_auth_reason("Untitled - Notepad", "notepad.exe") is None
    assert match_auth_reason("README.md - Visual Studio Code", "Code.exe") is None


def test_auth_guard_pauses_and_respects_resume_delay():
    now = [100.0]
    state = [("Sign in to GitHub", "chrome.exe")]
    events: list[str] = []

    guard = AuthPrivacyGuard(
        resume_delay_s=1.5,
        foreground_fn=lambda: state[0],
        clock_fn=lambda: now[0],
        on_pause=lambda r: events.append(f"pause:{r}"),
        on_resume=lambda: events.append("resume"),
    )

    paused, reason = guard.check()
    assert paused is True
    assert reason is not None
    assert len(events) == 1 and events[0].startswith("pause:")

    # Still paused during grace period after switching away
    state[0] = ("Untitled - Notepad", "notepad.exe")
    now[0] = 100.8
    assert guard.check()[0] is True

    # Resumes after resume_delay_s elapses
    now[0] = 101.6
    assert guard.check() == (False, None)
    assert events[-1] == "resume"


def test_capturer_skips_grab_when_auth_guard_paused():
    now = [10.0]
    active = [("Windows Security", "CredentialUIBroker.exe")]
    guard = AuthPrivacyGuard(
        resume_delay_s=1.0,
        foreground_fn=lambda: active[0],
        clock_fn=lambda: now[0],
    )
    backend = _FakeBackend()
    display = DisplayGeometry(display_id=0, x=0, y=0, width_pt=64, height_pt=64)
    cap = Capturer(backend, display, SessionClock(), auth_guard=guard)

    assert cap.capture_once() is None
    assert backend.grabs == 0
    assert cap.stats["auth_paused"] == 1
    assert cap.last_pause_reason is not None

    active[0] = ("Notepad", "notepad.exe")
    now[0] = 12.0
    frame = cap.capture_once()
    assert frame is not None
    assert backend.grabs == 1
    assert cap.last_pause_reason is None
