"""Windows AMSI adapter for bounded public reference files only."""
import ctypes
import sys

from app.ingestion.attack import MAX_BYTES


def _scan(api, raw: bytes) -> bool:
    context = ctypes.c_void_p()
    verdict = ctypes.c_int(-1)
    api.AmsiInitialize.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
    api.AmsiInitialize.restype = ctypes.c_long
    api.AmsiScanBuffer.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                    ctypes.c_wchar_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    api.AmsiScanBuffer.restype = ctypes.c_long
    api.AmsiUninitialize.argtypes = [ctypes.c_void_p]
    api.AmsiUninitialize.restype = None
    if api.AmsiInitialize("SentinelAI.PublicFeed", ctypes.byref(context)) != 0 or not context.value:
        return False
    try:
        status = api.AmsiScanBuffer(context, raw, len(raw), "reference.json", None,
                                    ctypes.byref(verdict))
        # Accept only CLEAN or NOT_DETECTED. Block policy denials and risk scores.
        return status == 0 and verdict.value in (0, 1)
    finally:
        api.AmsiUninitialize(context)


def scan_public_json(raw: bytes) -> bool:
    if sys.platform != "win32" or type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        return False
    try:
        return _scan(ctypes.WinDLL("amsi.dll", winmode=0x800), raw)
    except (OSError, AttributeError, ctypes.ArgumentError):
        return False
