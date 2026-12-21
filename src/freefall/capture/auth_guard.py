"""Automatic screen-capture pause during password and authentication screens.

When the user switches to a login dialog, password manager, 2FA/OTP prompt,
or system credential prompt, `AuthPrivacyGuard` tells `Capturer` to stop
grabbing and sending frames before any pixels leave the machine.

On Windows, foreground window title and process name are read with `ctypes`
(zero extra dependencies). A short `resume_delay_s` keeps capture paused
briefly after leaving an auth window so focus flicker between fields does
not leak a screenshot to a cloud model provider (e.g. Google Gemini).
"""

from __future__ import annotations

import os
import re
import sys
import time
from typing import Callable

# Process names (lowercased) that handle OS auth, lock screen, or credentials.
AUTH_PROCESSES = frozenset(
    {
        "credentialuibroker.exe",
        "consent.exe",
        "lockapp.exe",
        "logonui.exe",
        "1password.exe",
        "bitwarden.exe",
        "keepass.exe",
        "keepassxc.exe",
        "dashlane.exe",
        "lastpass.exe",
        "protonpass.exe",
        "enpass.exe",
        "yubico authenticator.exe",
        "authy desktop.exe",
        "winauth.exe",
    }
)

# Window title patterns that indicate passwords, logins, SSO, or 2FA/OTP.
AUTH_TITLE_RE = re.compile(
    r"\b("
    r"sign[\s-]*in|"
    r"log[\s-]*in|"
    r"login|"
    r"password|"
    r"passkey|"
    r"passphrase|"
    r"two[\s-]*factor|"
    r"multi[\s-]*factor|"
    r"2fa|mfa|otp|totp|"
    r"one[\s-]*time\s+(?:code|password|pin)|"
    r"verification\s+code|"
    r"security\s+code|"
    r"enter\s+(?:your\s+)?pin|"
    r"authenticator|"
    r"windows\s+security|"
    r"user\s+account\s+control|"
    r"authorize\s+app|"
    r"single\s+sign[\s-]*on|"
    r"oauth|"
    r"bitwarden|1password|keepass|lastpass|dashlane|proton\s*pass"
    r")\b",
    re.I,
)


def env_enabled() -> bool:
    """Enabled by default unless FREEFALL_AUTO_PAUSE_AUTH is set to 0/false/off/no."""
    raw = os.environ.get("FREEFALL_AUTO_PAUSE_AUTH", "1").strip().lower()
    return raw not in {"0", "false", "off", "no"}


def _win32_foreground_info() -> tuple[str, str]:
    """Return (window_title, process_exe_basename) for the active Windows window."""
    if sys.platform != "win32":
        return "", ""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        # Secure desktop (e.g. UAC / Ctrl+Alt+Del / lock screen) can return NULL.
        return "", "lockapp.exe"

    length = user32.GetWindowTextLengthW(hwnd)
    title = ""
    if length > 0:
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value

    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    proc_name = ""
    if pid.value:
        process_query_limited_information = 0x1000
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid.value)
        if handle:
            try:
                size = wintypes.DWORD(1024)
                pbuf = ctypes.create_unicode_buffer(size.value)
                if kernel32.QueryFullProcessImageNameW(handle, 0, pbuf, ctypes.byref(size)):
                    proc_name = os.path.basename(pbuf.value).lower()
            finally:
                kernel32.CloseHandle(handle)
    return title, proc_name


def default_foreground_info() -> tuple[str, str]:
    if sys.platform == "win32":
        return _win32_foreground_info()
    return "", ""


def match_auth_reason(title: str, process_name: str) -> str | None:
    """Return a short human-readable reason if the foreground window looks like auth."""
    proc = (process_name or "").strip().lower()
    if proc in AUTH_PROCESSES:
        return f"auth process active ({proc})"
    text = (title or "").strip()
    if text:
        m = AUTH_TITLE_RE.search(text)
        if m:
            return f"auth window active ({m.group(0).lower()})"
    return None


class AuthPrivacyGuard:
    """Pauses capture while an auth/password window is active (with resume grace delay)."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        resume_delay_s: float = 1.5,
        foreground_fn: Callable[[], tuple[str, str]] = default_foreground_info,
        clock_fn: Callable[[], float] = time.monotonic,
        on_pause: Callable[[str], None] | None = None,
        on_resume: Callable[[], None] | None = None,
    ):
        self.enabled = enabled
        self.resume_delay_s = max(0.0, float(resume_delay_s))
        self.foreground_fn = foreground_fn
        self.clock_fn = clock_fn
        self.on_pause = on_pause
        self.on_resume = on_resume
        self.paused = False
        self.reason: str | None = None
        self._last_auth_t: float | None = None

    def check(self) -> tuple[bool, str | None]:
        """Return (should_pause, reason). Transitions fire on_pause / on_resume once."""
        if not self.enabled:
            return False, None
        now = self.clock_fn()
        try:
            title, proc_name = self.foreground_fn()
            hit = match_auth_reason(title, proc_name)
        except Exception:
            hit = "foreground check unavailable"

        if hit is not None:
            self._last_auth_t = now
            self.reason = hit
            if not self.paused:
                self.paused = True
                if self.on_pause is not None:
                    self.on_pause(hit)
            return True, hit

        if self.paused and self._last_auth_t is not None and (now - self._last_auth_t) < self.resume_delay_s:
            return True, self.reason or "auth resume cooldown"

        if self.paused:
            self.paused = False
            self.reason = None
            if self.on_resume is not None:
                self.on_resume()
        return False, None
