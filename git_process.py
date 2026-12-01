"""Kernel process identity and same-user Unix peer checks for managed Git.

The existing wire field ``start_ticks`` is an opaque incarnation value: Linux
uses procfs start ticks, Darwin uses libproc's process start microseconds.
Neither a PID alone nor a command line establishes identity. This module does
not enable a filesystem adapter or declare a native command successful.
"""

from __future__ import annotations

import ctypes
from functools import lru_cache
import os
from pathlib import Path
import socket
import struct
import sys
import uuid


class _BsdInfo(ctypes.Structure):
    # Public Darwin sys/proc_info.h, PROC_PIDTBSDINFO. Keep the complete ABI
    # layout even though command names and unrelated fields are never exposed.
    _fields_ = [
        (name, ctypes.c_uint32) for name in (
            "flags", "status", "xstatus", "pid", "ppid", "uid", "gid",
            "ruid", "rgid", "svuid", "svgid", "reserved",
        )
    ] + [
        ("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32), ("pgid", ctypes.c_uint32),
        ("jobc", ctypes.c_uint32), ("tdev", ctypes.c_uint32),
        ("tpgid", ctypes.c_uint32), ("nice", ctypes.c_int32),
        ("start_seconds", ctypes.c_uint64), ("start_microseconds", ctypes.c_uint64),
    ]


@lru_cache(maxsize=1)
def _darwin_api():
    if sys.platform != "darwin":
        raise OSError("Darwin identity is unavailable")
    # Absolute system-library paths avoid cwd, PATH and third-party discovery.
    proc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    system = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    proc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                 ctypes.c_void_p, ctypes.c_int]
    proc.proc_pidinfo.restype = ctypes.c_int
    system.sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                                    ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p,
                                    ctypes.c_size_t]
    system.sysctlbyname.restype = ctypes.c_int
    system.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
                                 ctypes.POINTER(ctypes.c_uint32)]
    system.getpeereid.restype = ctypes.c_int
    return proc, system


def _darwin_identity(pid):
    proc, system = _darwin_api()
    info = _BsdInfo()
    if ctypes.sizeof(info) != 136:
        raise OSError("unsupported Darwin process ABI")
    # Both buffers are owned, initialized ctypes allocations. The declared C
    # signatures receive their exact lengths and cannot outlive this call.
    size = proc.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
    if size != ctypes.sizeof(info):
        raise ProcessLookupError(pid)
    if info.pid != pid or info.status not in (1, 2, 3, 4):
        raise ProcessLookupError(pid)
    start = info.start_seconds * 1_000_000 + info.start_microseconds
    if info.start_microseconds >= 1_000_000 or not 0 < start <= 2**53 - 1:
        raise ValueError("invalid process start time")
    boot = ctypes.create_string_buffer(37)
    length = ctypes.c_size_t(ctypes.sizeof(boot))
    if system.sysctlbyname(b"kern.bootsessionuuid", boot, ctypes.byref(length), None, 0):
        raise OSError(ctypes.get_errno(), "boot identity unavailable")
    if length.value != 37 or boot.raw[-1:] != b"\0":
        raise ValueError("invalid boot identity")
    boot_id = str(uuid.UUID(boot.raw[:-1].decode("ascii")))
    return {"pid": pid, "start_ticks": start, "boot_id": boot_id}, info.ppid


def process_identity(pid):
    if type(pid) is not int or not 0 < pid <= 2**31 - 1:
        raise ValueError("invalid process")
    if sys.platform == "darwin":
        return _darwin_identity(pid)
    if sys.platform != "linux":
        raise OSError("process identity is unavailable on this platform")
    # stat's comm field can contain spaces or parentheses. The final ')' ends it.
    value = (Path("/proc") / str(pid) / "stat").read_bytes()
    if len(value) > 8192:
        raise ValueError("invalid process")
    tail = value.rsplit(b")", 1)[1].split()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    uuid.UUID(boot)
    if tail[0] in {b"Z", b"X"}:
        raise ProcessLookupError(pid)
    return {"pid": pid, "start_ticks": int(tail[19]), "boot_id": boot}, int(tail[1])


def require_peer_support():
    if sys.platform == "darwin":
        _darwin_api()
    elif sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        raise OSError("terminal Git broker requires kernel peer credentials")


def require_same_user(conn):
    """Authenticate the connected Unix peer, never a caller-supplied UID."""
    require_peer_support()
    if sys.platform == "darwin":
        _, system = _darwin_api()
        uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
        if system.getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)):
            raise OSError(ctypes.get_errno(), "broker peer credentials unavailable")
        peer_uid = uid.value
    else:
        _, peer_uid, _ = struct.unpack(
            "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
    if peer_uid != os.getuid():
        raise ValueError("broker peer owner mismatch")
