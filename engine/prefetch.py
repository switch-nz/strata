import datetime
import struct

from . import lzxpress

MAM_MAGIC = b"MAM\x04"
SCCA_MAGIC = b"SCCA"

V_XP = 17
V_VISTA = 23
V_WIN8 = 26
V_WIN10 = 30
V_WIN11 = 31

# version -> (how many last-run times, offset of the run count, size of one
# volume information entry). Windows XP and 2003 (17) and Vista and 7 (23)
# keep one last-run time, Windows 8 and later eight. As libscca documents
# the format and reads it.
_LAYOUTS = {
    V_XP: (1, 0x90, 40),
    V_VISTA: (1, 0x98, 104),
    V_WIN8: (8, 0xD0, 104),
    V_WIN10: (8, 0xD0, 96),
    V_WIN11: (8, 0xD0, 96),
}

def decompression_available():
    return lzxpress.available()

def decompress(data, expected):
    try:
        return lzxpress.decompress(data, expected), None
    except lzxpress.CorruptStream as exc:
        return None, str(exc)

def filetime(v):
    if not v or v == 0xFFFFFFFFFFFFFFFF:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def _utf16(data, off, byte_len):
    return data[off:off + byte_len].decode("utf-16-le", "replace").split("\x00")[0]

def parse(data):
    out = {"findings": [], "compressed": False}

    if data[:4] == MAM_MAGIC:
        out["compressed"] = True
        expected = struct.unpack_from("<I", data, 4)[0]
        plain, why = decompress(data[8:], expected)
        if plain is None:
            out["findings"].append(
                "File is MAM/LZXPRESS compressed and the decoder stopped at "
                "%s, so its contents were not read. That is either damage to "
                "the record or a shape this decoder cannot read; the header "
                "is intact enough to say the file claims %s bytes. It has not "
                "been established which."
                % (why or "an unstated point", format(expected, ",")))
            out["undecoded"] = True
            out["undecoded_why"] = why
            return out
        if len(plain) != expected:
            out["findings"].append(
                "Decompressed to %d bytes but the header declares %d."
                % (len(plain), expected))
        data = plain

    if len(data) < 84 or data[4:8] != SCCA_MAGIC:
        return None

    version = struct.unpack_from("<I", data, 0)[0]
    out["version"] = version
    out["name"] = _utf16(data, 16, 60)
    out["path_hash"] = "0x%08X" % struct.unpack_from("<I", data, 76)[0]

    layout = _LAYOUTS.get(version)
    if layout is None:
        out["findings"].append(
            "Unrecognised prefetch version %d; the header parsed but the file "
            "information section was not read." % version)
        return out
    n_times, rc_off, vol_entry = layout
    if version >= V_WIN10 and struct.unpack_from("<I", data, 84)[0] == 0x128:
        # the shorter Windows 10 file information section (216 bytes, the
        # metrics array at 0x128): the run count is 8 bytes earlier
        rc_off = 0xC8

    try:
        fn_off, fn_len = struct.unpack_from("<II", data, 100)
        vol_off, vol_count, vol_len = struct.unpack_from("<III", data, 108)
        last_off = 120 if version == V_XP else 128
        times = []
        for i in range(n_times):
            t = struct.unpack_from("<Q", data, last_off + i * 8)[0]
            got = filetime(t)
            if got:
                times.append(got)
        out["run_times"] = times
        out["run_count"] = struct.unpack_from("<I", data, rc_off)[0]
        out["run_count_offset"] = "0x%X" % rc_off

        files = []
        if 0 < fn_off < len(data) and fn_len:
            blob = data[fn_off:fn_off + fn_len]
            for s in blob.decode("utf-16-le", "replace").split("\x00"):
                if len(s) > 3:
                    files.append(s)
        out["files"] = files
        out["file_count"] = len(files)

        vols = []
        for i in range(min(vol_count, 32)):
            vb = vol_off + i * vol_entry
            if vb + vol_entry > len(data):
                break
            dev_off, dev_len, created, serial = struct.unpack_from(
                "<IIQI", data, vb)
            vols.append({
                "device": _utf16(data, vol_off + dev_off, dev_len * 2),
                "created": filetime(created),
                "serial": "%08X" % serial,
            })
        out["volumes"] = vols
    except struct.error as exc:
        out["findings"].append("Truncated file information section: %s" % exc)

    out["last_run"] = out.get("run_times", [None])[0] if out.get("run_times") else None
    return out
