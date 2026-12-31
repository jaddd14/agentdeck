"""Linux PAM authentication via ctypes (zero external dependencies) + user policy enforcement."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import pwd
import re
from dataclasses import dataclass

PAM_SUCCESS = 0
PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
BLOCKED_SHELLS = frozenset(
    {
        "/usr/sbin/nologin",
        "/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
        "/dev/null",
    }
)


@dataclass(frozen=True, slots=True)
class SystemUser:
    """Resolved Linux system user identity for privilege drop and permission checks."""

    username: str
    uid: int
    gid: int
    groups: tuple[int, ...]
    home: str
    shell: str


class _PamMessage(ctypes.Structure):
    _fields_ = [
        ("msg_style", ctypes.c_int),
        ("msg", ctypes.c_char_p),
    ]


class _PamResponse(ctypes.Structure):
    _fields_ = [
        ("resp", ctypes.c_char_p),
        ("resp_retcode", ctypes.c_int),
    ]


_CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(_PamMessage)),
    ctypes.POINTER(ctypes.POINTER(_PamResponse)),
    ctypes.c_void_p,
)


class _PamConv(ctypes.Structure):
    _fields_ = [
        ("conv", _CONV_FUNC),
        ("appdata_ptr", ctypes.c_void_p),
    ]


def _load_pam_libs() -> tuple[ctypes.CDLL, ctypes.CDLL]:
    pam_name = ctypes.util.find_library("pam") or "libpam.so.0"
    c_name = ctypes.util.find_library("c") or "libc.so.6"
    libpam = ctypes.CDLL(pam_name)
    libc = ctypes.CDLL(c_name)

    libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
    libc.calloc.restype = ctypes.c_void_p
    libc.free.argtypes = [ctypes.c_void_p]
    libc.free.restype = None

    libpam.pam_start.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(_PamConv),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    libpam.pam_start.restype = ctypes.c_int

    libpam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
    libpam.pam_authenticate.restype = ctypes.c_int

    libpam.pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]
    libpam.pam_acct_mgmt.restype = ctypes.c_int

    libpam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
    libpam.pam_end.restype = ctypes.c_int

    return libpam, libc


def pam_available() -> bool:
    """Return True if libpam can be loaded on this host."""
    try:
        _load_pam_libs()
        return True
    except OSError:
        return False


def resolve_system_user(username: str) -> SystemUser | None:
    """Look up a Linux user via NSS/passwd and return their SystemUser record."""
    if not USERNAME_RE.match(username):
        return None
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return None
    try:
        groups = tuple(sorted(set(os.getgrouplist(username, pw.pw_gid))))
    except OSError:
        groups = (pw.pw_gid,)
    return SystemUser(
        username=pw.pw_name,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        groups=groups,
        home=pw.pw_dir or "/",
        shell=pw.pw_shell or "/bin/sh",
    )


def check_user_policy(
    user: SystemUser,
    *,
    allow_root: bool,
    min_uid: int,
    allowed_users: tuple[str, ...],
) -> tuple[bool, str]:
    """Enforce AgentDeck user eligibility policy before/after PAM authentication."""
    if user.uid == 0 and not allow_root:
        return False, "Root login is disabled (allow_root = false)"
    if allowed_users and user.username not in allowed_users:
        return False, "User is not in allowed_users"
    if not allowed_users and user.uid != 0 and user.uid < min_uid:
        return False, f"System account below min_uid ({min_uid}) is not permitted"
    if user.shell in BLOCKED_SHELLS:
        return False, "Account does not have an interactive login shell"
    return True, ""


def _pam_verify_native(service: str, username: str, password: str) -> bool:
    """Authenticate username/password using Linux PAM (pam_authenticate + pam_acct_mgmt)."""
    try:
        libpam, libc = _load_pam_libs()
    except OSError:
        return False

    pw_bytes = password.encode("utf-8")

    def _conv(
        n_msg: int,
        msg_ptr: ctypes.POINTER(ctypes.POINTER(_PamMessage)),
        resp_ptr: ctypes.POINTER(ctypes.POINTER(_PamResponse)),
        _appdata: ctypes.c_void_p,
    ) -> int:
        if n_msg <= 0:
            return 19  # PAM_CONV_ERR
        array_mem = libc.calloc(n_msg, ctypes.sizeof(_PamResponse))
        if not array_mem:
            return 19
        responses = ctypes.cast(array_mem, ctypes.POINTER(_PamResponse))
        allocated_bufs: list[int] = []
        for i in range(n_msg):
            style = msg_ptr[i].contents.msg_style
            if style in (PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON):
                buf = libc.calloc(len(pw_bytes) + 1, 1)
                if not buf:
                    for prev_buf in allocated_bufs:
                        libc.free(prev_buf)
                    libc.free(array_mem)
                    return 19
                allocated_bufs.append(buf)
                ctypes.memmove(buf, pw_bytes, len(pw_bytes))
                responses[i].resp = ctypes.cast(buf, ctypes.c_char_p)
                responses[i].resp_retcode = 0
        resp_ptr[0] = responses
        return PAM_SUCCESS

    conv = _PamConv(_CONV_FUNC(_conv), None)
    handle = ctypes.c_void_p()
    rc = libpam.pam_start(
        service.encode("utf-8"),
        username.encode("utf-8"),
        ctypes.byref(conv),
        ctypes.byref(handle),
    )
    if rc != PAM_SUCCESS:
        return False

    try:
        rc = libpam.pam_authenticate(handle, 0)
        if rc != PAM_SUCCESS:
            return False
        rc = libpam.pam_acct_mgmt(handle, 0)
        return rc == PAM_SUCCESS
    finally:
        libpam.pam_end(handle, rc)


class PamAuthenticator:
    """Authenticates Linux system users via PAM with policy enforcement."""

    def __init__(
        self,
        *,
        service: str = "login",
        allow_root: bool = False,
        min_uid: int = 1000,
        allowed_users: tuple[str, ...] = (),
        verify_fn: object | None = None,
        resolve_fn: object | None = None,
    ) -> None:
        self.service = service
        self.allow_root = allow_root
        self.min_uid = min_uid
        self.allowed_users = allowed_users
        self._verify = verify_fn or _pam_verify_native
        self._resolve = resolve_fn or resolve_system_user

    def authenticate(self, username: str, password: str) -> tuple[SystemUser | None, str]:
        """Verify credentials and policy; returns (SystemUser, generic_reason) on failure."""
        if not username or not password:
            return None, "Invalid username or password"
        if not USERNAME_RE.match(username):
            return None, "Invalid username or password"

        user: SystemUser | None = self._resolve(username)  # type: ignore[operator]
        if user is None:
            return None, "Invalid username or password"

        allowed, _reason = check_user_policy(
            user,
            allow_root=self.allow_root,
            min_uid=self.min_uid,
            allowed_users=self.allowed_users,
        )
        if not allowed:
            return None, "Invalid username or password"

        ok = bool(self._verify(self.service, username, password))  # type: ignore[operator]
        if not ok:
            return None, "Invalid username or password"
        return user, ""
