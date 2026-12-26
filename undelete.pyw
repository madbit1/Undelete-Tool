"""Small NTFS undelete tool for Windows. Only READS the source drive.
Run:  python undelete.py   (it asks for administrator rights)
"""
import calendar, ctypes, glob, os, re, shutil, string, struct, subprocess, sys, threading
from datetime import datetime, timedelta, timezone
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

SHOW_LIMIT = 5000
TYPES = {
    "All files": "",
    "Photos": "jpg jpeg png gif bmp heic webp tif tiff raw cr2 nef",
    "Videos": "mp4 mov avi mkv wmv m4v 3gp",
    "Documents": "doc docx pdf txt rtf odt xls xlsx csv ppt pptx",
    "Music": "mp3 wav flac m4a aac ogg wma",
    "Archives": "zip rar 7z tar gz",
}


SIGNATURES = [  # header, extension, footer, how far to look for the footer
    (b"PK\x03\x04", "zip", b"PK\x05\x06", 4 * 1024 ** 3),
    (b"\xff\xd8\xff", "jpg", b"\xff\xd9", 60 * 1024 * 1024),
    (b"\x89PNG\r\n\x1a\n", "png", b"IEND\xaeB`\x82", 60 * 1024 * 1024),
    (b"%PDF-", "pdf", b"%%EOF", 300 * 1024 * 1024),
]


class ScanCancelled(Exception):
    pass


def _find_footer(vol, start, header_len, footer, look):
    """Absolute offset of the footer signature, reading forward in 8MB chunks -
    so a multi-GB carve window never has to sit in memory. -1 when absent."""
    chunk, keep = 8 * 1024 * 1024, len(footer) - 1
    pos, tail = start, b""
    end = min(start + look, vol.size)
    while pos < end:
        fresh = vol.read(pos, min(chunk, end - pos))
        if not fresh:
            return -1
        buf = tail + fresh
        base = pos - len(tail)  # absolute offset of buf[0]
        i = buf.find(footer, max(0, start + header_len - base))
        if i >= 0:
            return base + i
        tail = buf[-keep:] if keep else b""
        pos += len(fresh)
    return -1


def volume_bitmap(vol):
    """The $Bitmap record's bytes - one bit per cluster, 1 = in use."""
    rec = parse(vol.read(vol.mft_start + 6 * vol.recsize, vol.recsize))
    if not rec or not rec["data"]:
        return b""
    d = sorted(rec["data"], key=lambda p: p["vcn"])[0]
    if d["resident"] is not None:
        return d["resident"]
    return b"".join(vol.stream(d["runs"], d["size"] or 0))


def mft_record_offset(vol, mft_runs, num):
    """Byte offset of MFT record num - the $MFT itself is usually fragmented,
    so its own run list translates a record index into a disk position."""
    if num is None:
        return None
    want, base = num * vol.recsize, 0
    for lcn, count in mft_runs:
        span = count * vol.cluster
        if want < base + span:
            return None if lcn is None else lcn * vol.cluster + want - base
        base += span
    return None


def carve_signatures(vol, progress):
    """Linear raw scan for file headers the file table has lost (like police carving tools).
    Ignores the file table entirely, so it finds files Scan() cannot, but is slower
    and can't recover a name, folder or date. Only free clusters are carved - the
    $Bitmap says which ones they are - so live files don't flood the results."""
    bitmap = volume_bitmap(vol)
    chunk, overlap = 8 * 1024 * 1024, 64
    next_read, carry, carry_start = 0, b"", 0
    while next_read < vol.size:
        fresh = vol.read(next_read, chunk)
        if not fresh:
            break
        buf = carry + fresh
        # buf[0] is at carry_start when we have a carry-over from last time,
        # otherwise fresh starts exactly at next_read - never re-read the same
        # bytes twice, or the absolute offsets below end up wrong
        buf_start = carry_start if carry else next_read
        for header, ext, footer, look in SIGNATURES:
            at = 0
            while True:
                i = buf.find(header, at)
                if i < 0:
                    break
                at = i + 1
                start = buf_start + i
                cl = start // vol.cluster
                if cl // 8 < len(bitmap) and bitmap[cl // 8] >> (cl % 8) & 1:
                    continue  # inside a live file's space - not a deleted remnant
                foot = _find_footer(vol, start, len(header), footer, look)
                if foot < 0:
                    continue
                end = foot - start
                if ext == "zip":  # the EOCD record is 22 bytes, plus a variable-length comment
                    size = end + 22 + struct.unpack_from("<H", vol.read(foot, 22), 20)[0]
                else:
                    size = end + len(footer)
                yield dict(name=f"carved_{start}.{ext}", folder="(raw signature scan)",
                          size=size, state="Carved (raw signature)", bin=False,
                          modified=0, created=0, deleted=0, raw_range=(start, size))
        carry = buf[-overlap:]
        carry_start = buf_start + len(buf) - len(carry)
        next_read += chunk
        progress(min(100, next_read * 100 // vol.size))


def secure_delete_path(path, passes=3):
    """Overwrite a file's contents before removing it, so normal recovery tools can't read it."""
    os.chmod(path, 0o666)
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for _ in range(passes):
            f.seek(0)
            left = size
            while left > 0:
                n = min(1 << 20, left)
                f.write(os.urandom(n))
                left -= n
            f.flush()
            os.fsync(f.fileno())
    os.remove(path)


def _overwrite(vol, offset, length, fill, progress=None):
    """One pass over [offset, offset+length) in 64MB chunks - fill(n) supplies
    n bytes (os.urandom for random passes, bytes for the final zero pass)."""
    left = length
    while left > 0:
        n = min(64 * 1024 * 1024, left)
        vol.write(offset, fill(n))
        offset, left = offset + n, left - n
        if progress:
            progress(n)


def _progress_tick(progress, total):
    done = [0]
    if not progress:
        return None
    def tick(n):
        done[0] += n
        progress(min(100, done[0] * 100 // total))
    return tick


def wipe_clusters(vol, runs, passes=3, progress=None):
    """Overwrite a deleted file's old disk space directly, then zero it."""
    total = sum(c for lcn, c in runs if lcn is not None) * vol.cluster * (passes + 1) or 1
    tick = _progress_tick(progress, total)
    for lcn, count in runs:
        if lcn is None:
            continue
        offset, length = lcn * vol.cluster, count * vol.cluster
        for _ in range(passes):
            _overwrite(vol, offset, length, os.urandom, tick)
        _overwrite(vol, offset, length, bytes, tick)


def wipe_raw_range(vol, start, size, passes=3, progress=None):
    """Overwrite an arbitrary byte range on disk, in chunks, covering the WHOLE
    range no matter how large - for forensic-carved files, which have no cluster
    list, only a start offset and size. Several random passes, then a final zero
    pass, same as wipe_clusters."""
    tick = _progress_tick(progress, size * (passes + 1) or 1)
    for _ in range(passes):
        _overwrite(vol, start, size, os.urandom, tick)
    _overwrite(vol, start, size, bytes, tick)


def date_text(filetime):
    """Windows timestamp to local 'YYYY-MM-DD HH:MM' ('' if unknown)."""
    if not filetime:
        return ""
    try:
        t = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=filetime // 10)
        return t.astimezone().strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return ""


def split_query(query):
    """Take ext:zip and size:>2GB out of the search text."""
    ext, least, words = "", 0, []
    for word in query.lower().split():
        size = re.fullmatch(r"size:>(\d+(?:\.\d+)?)(kb|mb|gb)", word)
        if word.startswith("ext:"):
            ext = word[4:].lstrip(".")
        elif size:
            least = float(size[1]) * 1024 ** ("kb mb gb".split().index(size[2]) + 1)
        else:
            words.append(word)
    return ext, least, " ".join(words)


def existing_files(roots, progress):
    """Every file still on the drives (nothing is changed)."""
    todo, seen = list(roots), 0
    while todo:
        folder = todo.pop()
        try:
            with os.scandir(folder) as entries:
                for e in entries:
                    try:
                        if e.is_symlink() or getattr(e, "is_junction", lambda: False)():
                            continue
                        if e.is_dir():
                            todo.append(e.path)
                            continue
                        st = e.stat()
                    except OSError:
                        continue
                    seen += 1
                    if seen % 2000 == 0:
                        progress(seen)
                    yield dict(name=e.name, folder=folder, size=st.st_size, path=e.path,
                               bin="$recycle.bin" in folder.lower())
        except OSError:
            pass  # folder we are not allowed to open


def matches(x, where, folder, kind, query, field="Modified", start="", end=""):
    """Does a found file pass the location, type and search filters?"""
    here = os.path.splitdrive(x["folder"])[1].strip("\\").lower()
    if where == "bin" and not x["bin"]:
        return False
    if where == "folder" and folder.strip("; "):
        for one in filter(None, (f.strip() for f in folder.split(";"))):
            drive, want = os.path.splitdrive(one.replace("/", "\\"))
            want = want.strip("\\").lower()
            if drive and x.get("drive") and drive[0].upper() != x["drive"]:
                continue
            if not want or here == want or here.startswith(want + "\\"):
                break
        else:
            return False
    if start or end:
        day = date_text(x[field.lower()])[:10]
        if not day or (start and day < start) or (end and day > end):
            return False
    ext = os.path.splitext(x["name"])[1][1:].lower()
    wanted, least, query = split_query(query)
    if (wanted and ext != wanted) or (least and x["size"] <= least):
        return False
    if TYPES[kind] and ext not in TYPES[kind].split():
        return False
    return query.lower() in (x["folder"] + "\\" + x["name"]).lower()


IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C


def _raw_device_length(file_obj, fallback):
    """The true byte length Windows will let us read from \\\\.\\X:, via its own
    IOCTL - the filesystem's reported size (shutil.disk_usage) can be a little
    smaller, and reading past the real end makes ReadFile fail with Errno 22."""
    try:
        import msvcrt
        handle = msvcrt.get_osfhandle(file_obj.fileno())
        buf, returned = ctypes.create_string_buffer(8), ctypes.c_ulong()
        ok = ctypes.windll.kernel32.DeviceIoControl(
            handle, IOCTL_DISK_GET_LENGTH_INFO, None, 0, buf, 8, ctypes.byref(returned), None)
        if ok:
            return struct.unpack("<q", buf.raw)[0]
    except Exception:
        pass
    return fallback


class Volume:
    def __init__(self, letter, write=False):
        mode = "r+b" if write else "rb"
        self.f = open(r"\\.\%s:" % letter, mode, buffering=0)
        if write:
            self._lock()
        self.size = _raw_device_length(self.f, shutil.disk_usage(f"{letter}:\\").total)
        boot = self.read(0, 512)
        if boot[3:7] != b"NTFS":
            raise ValueError("Not an NTFS drive (USB sticks and SD cards are often FAT/exFAT).")
        bps = struct.unpack_from("<H", boot, 0x0B)[0]
        spc = boot[0x0D]
        self.cluster = bps * (spc if spc <= 128 else 1 << (256 - spc))
        rs = struct.unpack_from("<b", boot, 0x40)[0]
        self.recsize = rs * self.cluster if rs > 0 else 1 << -rs
        self.mft_start = struct.unpack_from("<Q", boot, 0x30)[0] * self.cluster

    def _lock(self):
        # Windows refuses raw writes to a mounted volume unless it is locked and
        # dismounted first (FSCTL_LOCK_VOLUME / FSCTL_DISMOUNT_VOLUME). Both are
        # best-effort: on the system drive they fail, and the writes then report
        # per-file errors instead.
        try:
            import msvcrt
            h = msvcrt.get_osfhandle(self.f.fileno())
            out = ctypes.c_ulong()
            ioctl = ctypes.windll.kernel32.DeviceIoControl
            ioctl(h, 0x00090018, None, 0, None, 0, ctypes.byref(out), None)  # lock
            ioctl(h, 0x00090020, None, 0, None, 0, ctypes.byref(out), None)  # dismount
        except Exception:
            pass

    def write(self, offset, data):
        # raw writes must also be sector aligned; pad with real data at the edges
        pad = offset % 4096
        if pad or len(data) % 4096:
            head = self.read(offset - pad, 4096) if pad else b""
            tail_len = (-len(data) - pad) % 4096
            tail = self.read(offset - pad + pad + len(data), tail_len) if tail_len else b""
            data = head + data + tail
            offset -= pad
        self.f.seek(offset)
        self.f.write(data)

    def read(self, offset, length):
        # Raw drive reads must be sector aligned. Rather than guess exactly where
        # the device's true readable end is (self.size is only an estimate, and
        # can be slightly off in either direction), ask for the full aligned read
        # and, if Windows rejects it (Errno 22), back off a sector at a time and
        # retry - this is correct regardless of which way self.size is wrong, and
        # it never throws away a read that Windows would actually have allowed.
        if length <= 0:
            return b""
        start = offset - offset % 4096
        end = (offset + length + 4095) // 4096 * 4096
        n, data = end - start, b""
        while n > 0:
            try:
                self.f.seek(start)
                data = self.f.read(n)
                break
            except OSError:
                n -= 4096  # that much isn't readable (past the real end, or a locked sector) - shrink and retry
        want = offset - start + length
        if len(data) < want:
            data = data + bytes(want - len(data))  # anything unreadable comes back as zeros, not a crash
        return data[offset - start:want]

    def stream(self, runs, size):
        """Yield a file's bytes from its list of (cluster, count) runs."""
        left = size
        for lcn, count in runs:
            pos, run_len = 0, count * self.cluster
            while pos < run_len and left > 0:
                n = min(1 << 20, run_len - pos, left)
                if lcn is None:
                    yield bytes(n)
                else:
                    chunk = self.read(lcn * self.cluster + pos, n)
                    if len(chunk) != n:
                        raise IOError("Could not read part of the drive")
                    yield chunk
                pos += n
                left -= n


def runlist(buf):
    runs, i, lcn = [], 0, 0
    while i < len(buf) and buf[i]:
        ln, off = buf[i] & 15, buf[i] >> 4
        i += 1
        count = int.from_bytes(buf[i:i + ln], "little")
        i += ln
        if off:
            lcn += int.from_bytes(buf[i:i + off], "little", signed=True)
            i += off
            runs.append((lcn, count))
        else:
            runs.append((None, count))
    return runs


def parse(raw):
    if raw[:4] != b"FILE":
        return None
    rec = bytearray(raw)
    usa, n = struct.unpack_from("<HH", rec, 4)
    for i in range(1, n):
        end = i * 512 - 2
        if rec[end:end + 2] != rec[usa:usa + 2]:
            return None
        rec[end:end + 2] = rec[usa + 2 * i:usa + 2 * i + 2]
    seq = struct.unpack_from("<H", rec, 0x10)[0]
    pos, flags = struct.unpack_from("<HH", rec, 0x14)
    info = dict(seq=seq, used=flags & 1, isdir=flags & 2, name=None, parent=None,
                base=struct.unpack_from("<Q", rec, 0x20)[0] & 0xFFFFFFFFFFFF, data=[])
    while pos + 24 <= len(rec):
        kind, length = struct.unpack_from("<II", rec, pos)
        if kind == 0xFFFFFFFF or length == 0 or pos + length > len(rec):
            break
        nonres, namelen = rec[pos + 8], rec[pos + 9]
        aflags = struct.unpack_from("<H", rec, pos + 12)[0]
        if kind == 0x10 and not nonres:
            v = pos + struct.unpack_from("<H", rec, pos + 20)[0]
            if v + 16 <= len(rec):
                info["created"], info["modified"] = struct.unpack_from("<QQ", rec, v)
        if kind == 0x30 and not nonres:
            v = pos + struct.unpack_from("<H", rec, pos + 20)[0]
            if v + 66 <= len(rec):
                space = rec[v + 65]
                if info["name"] is None or space != 2:  # 2 = short 8.3 name
                    info["parent"] = struct.unpack_from("<Q", rec, v)[0]
                    info["name"] = rec[v + 66:v + 66 + rec[v + 64] * 2].decode("utf-16le", "replace")
        elif kind == 0x80 and namelen == 0:
            part = dict(vcn=0, size=None, init=None, runs=[], resident=None,
                        unsupported=bool(aflags & 0x4001))
            if nonres and pos + 64 <= len(rec):
                part["vcn"] = struct.unpack_from("<Q", rec, pos + 16)[0]
                if part["vcn"] == 0:
                    part["size"], part["init"] = struct.unpack_from("<QQ", rec, pos + 48)
                ro = struct.unpack_from("<H", rec, pos + 32)[0]
                part["runs"] = runlist(rec[pos + ro:pos + length])
            elif not nonres and pos + 22 <= len(rec):
                vlen, vo = struct.unpack_from("<IH", rec, pos + 16)
                part["resident"] = bytes(rec[pos + vo:pos + vo + vlen])
                part["size"] = vlen
            info["data"].append(part)
        pos += length
    return info


def scan(vol, progress):
    mft = parse(vol.read(vol.mft_start, vol.recsize))
    parts = sorted(mft["data"], key=lambda p: p["vcn"])
    runs = [r for p in parts for r in p["runs"]]
    total = parts[0]["size"]
    records, buf, num, done = {}, b"", 0, 0
    for chunk in vol.stream(runs, total):
        buf += chunk
        done += len(chunk)
        whole = len(buf) // vol.recsize * vol.recsize
        for i in range(0, whole, vol.recsize):
            info = parse(buf[i:i + vol.recsize])
            if info:
                info["num"] = num
                records[num] = info
            num += 1
        buf = buf[whole:]
        progress(done * 100 // total)

    # $Bitmap (record 6) shows which clusters are now in use
    bitmap = b""
    bm = records.get(6)
    if bm and bm["data"]:
        d = sorted(bm["data"], key=lambda p: p["vcn"])[0]
        bitmap = d["resident"] or b"".join(vol.stream(d["runs"], d["size"] or 0))

    for r in list(records.values()):  # join data held in extension records
        if r["base"] and r["base"] in records:
            main = records[r["base"]]
            main["data"] += r["data"]
            if not main["name"] and r["name"]:
                main["name"], main["parent"] = r["name"], r["parent"]

    def folder(ref, depth=0):
        n, seq = ref & 0xFFFFFFFFFFFF, ref >> 48
        if n == 5:
            return ""
        p = records.get(n)
        if (not p or not p["name"] or depth > 40
                or p["seq"] not in (seq, seq if p["used"] else seq + 1)):
            return "?"
        return os.path.join(folder(p["parent"], depth + 1), p["name"])

    found = []
    for r in records.values():
        if r["used"] or r["isdir"] or r["base"] or not r["name"]:
            continue
        ps = sorted(r["data"], key=lambda p: p["vcn"])
        first = ps[0] if ps and ps[0]["vcn"] == 0 else {}
        size, resident = first.get("size"), first.get("resident")
        if size == 0 and resident is not None:
            continue  # a genuinely empty file
        fruns = [x for p in ps for x in p["runs"]]
        clusters = [c for lcn, n in fruns if lcn is not None for c in range(lcn, lcn + min(n, 4096))]
        taken = sum(1 for c in clusters if c // 8 < len(bitmap) and bitmap[c // 8] >> (c % 8) & 1)
        guessed = False
        if not size and first and fruns:  # size wiped, but the location survives
            size, guessed = sum(n for _, n in fruns) * vol.cluster, True
        if not size:
            state, size = "Name only (data location lost)", 0
        elif any(p["unsupported"] for p in ps):
            state = "Unsupported (compressed/encrypted)"
        elif resident is None and sum(n for _, n in fruns) * vol.cluster < size:
            state = "Incomplete"
        elif not taken:
            state = "Possibly OK"
        else:
            state = "Overwritten" if taken == len(clusters) else "Partly overwritten"
        if guessed and state == "Possibly OK":
            state = "Possibly OK (size estimated)"
        found.append(dict(name=r["name"], folder=folder(r["parent"]), size=size, state=state,
                          runs=fruns, resident=resident, deleted=0,
                          record=r["num"], mft_runs=runs,
                          created=r.get("created", 0), modified=r.get("modified", 0), init=first.get("init") or size))
    for x in found:  # remember this before the old names are restored
        x["bin"] = x["folder"].split(os.sep)[0].lower() == "$recycle.bin"
    found = original_names(vol, found)
    found.sort(key=lambda x: (not x["state"].startswith("Possibly OK"), x["name"].lower()))
    return found


def original_names(vol, found):
    """Give emptied Recycle Bin files their old names, using the $I records."""
    names, keep = {}, []
    for x in found:
        parts = x["folder"].split(os.sep)
        if (len(parts) == 2 and parts[0].lower() == "$recycle.bin"
                and x["name"].startswith("$I") and x["size"] < 70000):
            try:
                d = x["resident"] or b"".join(vol.stream(x["runs"], x["size"]))
                version = struct.unpack_from("<Q", d)[0]
                if version in (1, 2):
                    raw = d[24:544] if version == 1 else d[28:28 + 2 * struct.unpack_from("<I", d, 24)[0]]
                    old = raw.decode("utf-16le").split("\0")[0]
                    if old:
                        names[(parts[1], x["name"][2:])] = (old, struct.unpack_from("<Q", d, 16)[0])
                        continue
            except Exception:
                pass  # unreadable record: list it as it is
        keep.append(x)
    for x in keep:
        parts = x["folder"].split(os.sep) + [x["name"]]
        if (len(parts) >= 3 and parts[0].lower() == "$recycle.bin"
                and parts[2].startswith("$R")):
            old = names.get((parts[1], parts[2][2:]))
            if old:
                x["deleted"] = old[1]
                full = os.path.join(old[0], *parts[3:])
                x["folder"], x["name"] = os.path.split(full)
    return keep


def save(vol, item, outdir, progress=None):
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", item["name"]).rstrip(" .") or "file"
    stem, ext = os.path.splitext(name)
    path, i = os.path.join(outdir, name), 1
    while os.path.exists(path):
        path, i = os.path.join(outdir, f"{stem} ({i}){ext}"), i + 1
    if item.get("raw_range"):
        start, left = item["raw_range"]
        done, total = 0, left or 1
        with open(path, "xb") as out:
            while left > 0:
                n = min(1 << 20, left)
                out.write(vol.read(start, n))
                start, left = start + n, left - n
                done += n
                if progress:
                    progress(done * 100 // total)
        return
    with open(path, "xb") as out:
        if item["resident"] is not None:
            out.write(item["resident"])
            if progress:
                progress(100)
            return
        valid = min(item["size"], item["init"])
        done, total = 0, item["size"] or 1
        for chunk in vol.stream(item["runs"], valid):
            out.write(chunk)
            done += len(chunk)
            if progress:
                progress(min(99, done * 100 // total))
        out.truncate(item["size"])
        if progress:
            progress(100)


class Palette:
    bg = "#1a1b26"       # main window background
    sidebar = "#13141c"  # left navigation strip
    panel = "#20222f"    # cards / grouped controls
    field = "#2a2d3e"    # inputs, tree rows
    border = "#353849"
    text = "#c7cbe0"
    muted = "#7a7f9a"
    accent = "#7aa2f7"   # selected nav item / primary actions
    accent_dim = "#3b4261"
    good = "#9ece6a"
    warn = "#e0af68"
    danger = "#f7768e"
    danger_dim = "#5c2430"


PASS_COUNTS = {
    "Quick (1 pass)": 1,
    "Standard (3 passes)": 3,
    "Forensic (DoD 5220.22-M, 7 passes)": 7,
    "Paranoid (35 passes)": 35,
}

PAGES = [
    ("recover", "\U0001F50D", "Recover"),
    ("existing", "\U0001F4C2", "Still on disk"),
    ("destroy", "\U0001F5D1", "Destroy"),
    ("about", "\u2139", "About"),
]


def _rgb(canvas, color):
    r, g, b = canvas.winfo_rgb(color)
    return r >> 8, g >> 8, b >> 8


def _rounded_rect_points(x1, y1, x2, y2, r):
    return [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
            x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]


def _rounded_rect(canvas, x1, y1, x2, y2, r, **kw):
    return canvas.create_polygon(_rounded_rect_points(x1, y1, x2, y2, r), smooth=True, **kw)


class GlowButton(tk.Canvas):
    """A rounded button with an icon, text and a short hover-colour animation."""

    def __init__(self, parent, text, command=None, icon="", bg=Palette.field,
                 hover=Palette.accent_dim, fg=Palette.text, width=240, height=42,
                 font=("Segoe UI", 10, "bold")):
        try:  # ttk widgets (e.g. ttk.Frame) don't support "background" via cget - fall back
            bgcolor = parent.cget("background")
        except Exception:
            bgcolor = Palette.panel
        super().__init__(parent, width=width, height=height, highlightthickness=0,
                         bg=bgcolor, cursor="hand2")
        self.command, self.base, self.hover_color, self.enabled = command, bg, hover, True
        self._shape = _rounded_rect(self, 1, 1, width - 1, height - 1, 10, fill=bg, outline="")
        label = (icon + "   " if icon else "") + text
        self._text = self.create_text(width / 2, height / 2, text=label, fill=fg, font=font)
        self._job = None
        self.bind("<Enter>", lambda e: self.enabled and self._animate_to(self.hover_color))
        self.bind("<Leave>", lambda e: self.enabled and self._animate_to(self.base))
        self.bind("<Button-1>", lambda e: self.enabled and self.command and self.command())
        self.bind("<Configure>", self._on_resize)

    def _on_resize(self, event):
        w, h = max(event.width, 20), max(event.height, 20)
        self.coords(self._shape, *_rounded_rect_points(1, 1, w - 1, h - 1, min(10, h / 2)))
        self.coords(self._text, w / 2, h / 2)

    def _animate_to(self, target, steps=8, delay=14):
        if self._job:
            self.after_cancel(self._job)
        c0 = _rgb(self, self.itemcget(self._shape, "fill") or self.base)
        c1 = _rgb(self, target)

        def step(i=0):
            t = i / steps
            rgb = tuple(int(c0[k] + (c1[k] - c0[k]) * t) for k in range(3))
            self.itemconfig(self._shape, fill="#%02x%02x%02x" % rgb)
            self._job = self.after(delay, step, i + 1) if i < steps else None
        step()

    def set_enabled(self, enabled):
        self.enabled = enabled
        self.itemconfig(self._shape, fill=self.base if enabled else Palette.border)
        self.configure(cursor="hand2" if enabled else "arrow")

    def pulse(self, color_a=None, color_b=None):
        """Slow idle colour pulse, to draw the eye to something important."""
        a, b = color_a or self.base, color_b or self.hover_color

        def loop(to_b=True):
            self._animate_to(b if to_b else a, steps=30, delay=40)
            self.after(1300, loop, not to_b)
        loop()


class Toggle(tk.Canvas):
    """A small on/off switch bound to a BooleanVar."""

    def __init__(self, parent, var, width=46, height=24):
        try:  # ttk widgets (e.g. ttk.Frame) don't support "background" via cget - fall back
            bgcolor = parent.cget("background")
        except Exception:
            bgcolor = Palette.panel
        super().__init__(parent, width=width, height=height, highlightthickness=0,
                         bg=bgcolor, cursor="hand2")
        self.var, self.w, self.h = var, width, height
        self._track = _rounded_rect(self, 1, 1, width - 1, height - 1, height / 2, outline="")
        self._knob = self.create_oval(2, 2, height - 2, height - 2, fill="white", outline="")
        self.bind("<Button-1>", lambda e: self.flip())
        self.redraw(animate=False)

    def flip(self):
        self.var.set(not self.var.get())
        self.redraw(animate=True)

    def redraw(self, animate=True):
        on = self.var.get()
        target_fill = Palette.good if on else Palette.border
        target_x = (self.w - self.h) if on else 0
        if not animate:
            self.itemconfig(self._track, fill=target_fill)
            self.coords(self._knob, target_x + 2, 2, target_x + self.h - 2, self.h - 2)
            return
        self.itemconfig(self._track, fill=target_fill)
        x0, _, x1, _ = self.coords(self._knob)
        start = x0

        def step(i=0, steps=8):
            t = i / steps
            x = start + (target_x - start) * t
            self.coords(self._knob, x + 2, 2, x + self.h - 2, self.h - 2)
            if i < steps:
                self.after(12, step, i + 1)
        step()


class App:
    def __init__(self, root):
        self.root, self.vol, self.items, self.busy = root, None, [], False
        self.cancel_requested, self._found = False, []
        root.title("Undelete")
        root.geometry("1200x680")
        P = Palette
        root.configure(bg=P.bg)

        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=P.panel, foreground=P.text,
                        fieldbackground=P.field, bordercolor=P.border,
                        lightcolor=P.panel, darkcolor=P.panel, font=("Segoe UI", 10))
        style.configure("TFrame", background=P.panel)
        style.configure("Bg.TFrame", background=P.bg)
        style.configure("Card.TFrame", background=P.panel, relief="flat")
        style.configure("TLabel", background=P.panel, foreground=P.text)
        style.configure("Muted.TLabel", background=P.panel, foreground=P.muted)
        style.configure("Heading.TLabel", background=P.panel, foreground=P.text,
                        font=("Segoe UI", 15, "bold"))
        style.configure("TButton", background=P.field, foreground=P.text,
                        padding=(10, 6), borderwidth=0, font=("Segoe UI", 10))
        style.map("TButton", background=[("active", P.accent_dim)])
        style.configure("Accent.TButton", background=P.accent, foreground="#10121c")
        style.map("Accent.TButton", background=[("active", "#8fb4ff")])
        style.configure("Danger.TButton", background=P.danger, foreground="#2a0b12")
        style.map("Danger.TButton", background=[("active", "#ff8fa3")])
        style.configure("TCheckbutton", background=P.panel, foreground=P.text)
        style.configure("TRadiobutton", background=P.panel, foreground=P.text)
        style.configure("TEntry", fieldbackground=P.field, foreground=P.text,
                        insertcolor=P.text, bordercolor=P.border)
        style.configure("TCombobox", fieldbackground=P.field, foreground=P.text,
                        selectbackground=P.field, selectforeground=P.text)
        style.map("TCombobox", fieldbackground=[("readonly", P.field)])
        style.configure("Treeview", background=P.field, fieldbackground=P.field,
                        foreground=P.text, rowheight=25, borderwidth=0,
                        font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background=P.border, foreground=P.text,
                        borderwidth=0, font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", P.accent)],
                  foreground=[("selected", "#10121c")])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("TScrollbar", background=P.field, troughcolor=P.bg,
                        bordercolor=P.bg, arrowcolor=P.text)
        style.configure("Accent.Horizontal.TProgressbar", background=P.accent,
                        troughcolor=P.field, bordercolor=P.field, lightcolor=P.accent,
                        darkcolor=P.accent)

        outer = tk.Frame(root, bg=P.bg)
        outer.pack(fill="both", expand=True)

        # ---- left icon sidebar ----
        side = tk.Frame(outer, bg=P.sidebar, width=92)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="\U0001FAA6", bg=P.sidebar, fg=P.accent,
                 font=("Segoe UI Emoji", 22)).pack(pady=(18, 10))
        self.indicator = tk.Canvas(side, width=4, height=40, bg=P.sidebar, highlightthickness=0)
        self.indicator.place(x=0, y=70)
        self.indicator.create_rectangle(0, 0, 4, 40, fill=P.accent, outline="", tags="bar")
        self.nav_buttons = {}
        self.page = tk.StringVar(value="recover")
        for key, icon, label in PAGES:
            cell = tk.Frame(side, bg=P.sidebar)
            cell.pack(fill="x", pady=2)
            btn = tk.Label(cell, text=icon, bg=P.sidebar, fg=P.text,
                          font=("Segoe UI Emoji", 18), cursor="hand2")
            btn.pack(pady=(8, 0))
            cap = tk.Label(cell, text=label, bg=P.sidebar, fg=P.muted,
                          font=("Segoe UI", 8), cursor="hand2")
            cap.pack(pady=(0, 8))
            for w in (cell, btn, cap):
                w.bind("<Button-1>", lambda e, k=key: self.show_page(k))
            self.nav_buttons[key] = (cell, btn, cap)

        # ---- right content area, one frame per page ----
        content = tk.Frame(outer, bg=P.bg)
        content.pack(side="left", fill="both", expand=True, padx=16, pady=16)
        self.pages = {}
        for key, _, label in PAGES:
            frame = ttk.Frame(content, style="Bg.TFrame")
            self.pages[key] = frame
        self.content = content

        self.build_recover_page(self.pages["recover"])
        self.build_existing_page(self.pages["existing"])
        self.build_destroy_page(self.pages["destroy"])
        self.build_about_page(self.pages["about"])
        self.show_page("recover")

    def show_page(self, key):
        P = Palette
        self.page.set(key)
        for frame in self.pages.values():
            frame.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        for k, (cell, btn, cap) in self.nav_buttons.items():
            on = k == key
            cell.configure(bg=P.panel if on else P.sidebar)
            btn.configure(bg=P.panel if on else P.sidebar, fg=P.accent if on else P.text)
            cap.configure(bg=P.panel if on else P.sidebar, fg=P.accent if on else P.muted)
        self.root.update_idletasks()
        cell = self.nav_buttons[key][0]
        self._slide_indicator(cell.winfo_y(), cell.winfo_height())

    def _slide_indicator(self, target_y, height, steps=10):
        y0, _, y1, _ = self.indicator.bbox("bar") or (target_y, 0, target_y + height, 0)
        start = y0

        def step(i=0):
            t = i / steps
            y = start + (target_y - start) * t
            self.indicator.coords("bar", 0, y, 4, y + height)
            if i < steps:
                self.root.after(15, step, i + 1)
        step()

    # ---------------------------------------------------------- Recover page
    def build_recover_page(self, root):
        ttk.Label(root, text="Recover deleted files", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(root, text="Scan a drive's file table for files that can still be pulled back.",
                 style="Muted.TLabel").pack(anchor="w", pady=(0, 12))

        card = ttk.Frame(root, style="Card.TFrame", padding=14)
        card.pack(fill="x")
        top = ttk.Frame(card); top.pack(fill="x")
        ttk.Label(top, text="Drives:").pack(side="left")
        self.drives = {}
        for d in string.ascii_uppercase:
            if os.path.exists(f"{d}:\\"):
                self.drives[d] = tk.BooleanVar(value=d == "C")
                ttk.Checkbutton(top, text=f"{d}:", variable=self.drives[d]).pack(side="left", padx=2)
        ttk.Label(top, text="   Search:").pack(side="left")
        self.query = tk.StringVar()
        self.query.trace_add("write", lambda *a: self.show())
        ttk.Entry(top, textvariable=self.query, width=28).pack(side="left", padx=4)
        GlowButton(top, "Recover selected...", icon="\u2B07", command=self.recover,
                  bg=Palette.accent, hover="#8fb4ff", fg="#10121c",
                  width=190, height=34).pack(side="right")

        row = ttk.Frame(card, padding=(0, 10, 0, 0)); row.pack(fill="x")
        self.where = tk.StringVar(value="all")
        for text, value in (("Whole drive", "all"), ("Recycle Bin", "bin"),
                            ("These folders:", "folder")):
            ttk.Radiobutton(row, text=text, value=value, variable=self.where,
                            command=self.show).pack(side="left", padx=(0, 8))
        self.folder = tk.StringVar()
        self.folder.trace_add("write", lambda *a: self.show())
        ttk.Entry(row, textvariable=self.folder, width=34).pack(side="left")
        ttk.Button(row, text="Add folder...", command=self.browse).pack(side="left", padx=4)
        self.kind = tk.StringVar(value="All files")
        types = ttk.Combobox(row, textvariable=self.kind, values=list(TYPES),
                             state="readonly", width=12)
        types.pack(side="right")
        types.bind("<<ComboboxSelected>>", lambda e: self.show())

        dates = ttk.Frame(card, padding=(0, 10, 0, 0)); dates.pack(fill="x")
        self.field = tk.StringVar(value="Modified")
        self.from_day, self.to_day = tk.StringVar(), tk.StringVar()
        ttk.Label(dates, text="Date:").pack(side="left")
        pick = ttk.Combobox(dates, textvariable=self.field, state="readonly", width=10,
                            values=("Modified", "Created", "Deleted"))
        pick.pack(side="left", padx=4)
        pick.bind("<<ComboboxSelected>>", lambda e: self.show())
        for label, var in (("from", self.from_day), ("to", self.to_day)):
            ttk.Label(dates, text=label).pack(side="left", padx=4)
            ttk.Entry(dates, textvariable=var, width=12).pack(side="left")
            ttk.Button(dates, text="\U0001F4C5", width=3,
                       command=lambda v=var: self.calendar_popup(v)).pack(side="left", padx=2)
            var.trace_add("write", lambda *a: self.show())
        ttk.Button(dates, text="Clear dates",
                   command=lambda: (self.from_day.set(""), self.to_day.set(""))).pack(side="left", padx=8)

        forensic_row = ttk.Frame(card, padding=(0, 12, 0, 0)); forensic_row.pack(fill="x")
        tk.Label(forensic_row, text="\U0001F9EC", bg=Palette.panel, fg=Palette.warn,
                font=("Segoe UI Emoji", 14)).pack(side="left")
        self.forensic = tk.BooleanVar(value=False)
        Toggle(forensic_row, self.forensic).pack(side="left", padx=8)
        ttk.Label(forensic_row, text="Forensic deep scan", font=("Segoe UI", 10, "bold")
                 ).pack(side="left")
        ttk.Label(forensic_row, text="  - raw signature scan of free space; finds files the file table lost; much slower",
                 style="Muted.TLabel").pack(side="left")

        go = ttk.Frame(root, padding=(0, 12, 0, 10)); go.pack(fill="x")
        ttk.Button(go, text="Clear filters", command=self.clear_filters).pack(side="right", padx=(8, 0))
        ttk.Button(go, text="Select all", command=self.select_all_results).pack(side="right", padx=(8, 0))
        self.scan_btn = GlowButton(go, "Scan", icon="\u25B6", command=self.start,
                                   bg=Palette.accent, hover="#8fb4ff", fg="#10121c",
                                   width=1, height=42)
        self.scan_btn.pack(side="left", fill="x", expand=True)
        self.cancel_btn = ttk.Button(go, text="Cancel",
                                     command=lambda: setattr(self, "cancel_requested", True))
        self.progress = ttk.Progressbar(root, maximum=100, style="Accent.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(10, 0))

        mid = ttk.Frame(root)
        mid.pack(fill="both", expand=True)
        cols = ("name", "folder", "size", "modified", "created", "deleted", "state")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", selectmode="extended")
        for c, w in zip(cols, (200, 280, 80, 120, 120, 120, 150)):
            self.tree.heading(c, text=c.title(), command=lambda c=c: self.sort(c))
            self.tree.column(c, width=w)
        bar = ttk.Scrollbar(mid, command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.update_selected_count())
        bottom = ttk.Frame(root); bottom.pack(fill="x")
        self.status = tk.StringVar(value="Tick drives and filters above, then press Scan.")
        ttk.Label(bottom, textvariable=self.status, style="Muted.TLabel", padding=(2, 8)
                 ).pack(side="left", fill="x", expand=True)
        self.selected_count = tk.StringVar(value="")
        ttk.Label(bottom, textvariable=self.selected_count, font=("Segoe UI", 10, "bold"),
                 foreground=Palette.accent).pack(side="right", padx=8)

    def update_selected_count(self):
        if not hasattr(self, "selected_count"):
            return
        n = len(self.tree.selection())
        self.selected_count.set(f"\u2713 {n:,} row(s) selected" if n else "")

    # ------------------------------------------------- Still-on-disk (find existing) page
    def build_existing_page(self, root):
        ttk.Label(root, text="Find a file that is still on your drives", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(root, text="Searches every file still present (not deleted). Nothing is changed.",
                 style="Muted.TLabel").pack(anchor="w", pady=(0, 12))
        card = ttk.Frame(root, style="Card.TFrame", padding=14)
        card.pack(fill="x")
        ttk.Label(card, text="Uses the same Search box, file type, and date filters as Recover.",
                 style="Muted.TLabel", wraplength=600).pack(anchor="w", pady=(0, 10))
        GlowButton(card, "Find files NOT deleted", icon="\U0001F50E", command=self.find_existing,
                  bg=Palette.accent, hover="#8fb4ff", fg="#10121c", width=1, height=42
                  ).pack(fill="x")

    # --------------------------------------------------------------- Destroy page
    def build_destroy_page(self, root):
        P = Palette
        ttk.Label(root, text="Destroy", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(root, text="Permanent, forensic-level deletion. There is no undo past this point.",
                 style="Muted.TLabel").pack(anchor="w", pady=(0, 12))

        method_card = ttk.Frame(root, style="Card.TFrame", padding=14)
        method_card.pack(fill="x", pady=(0, 10))
        ttk.Label(method_card, text="Wipe strength (used by all three actions below)",
                 font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.wipe_method = tk.StringVar(value="Standard (3 passes)")
        row = ttk.Frame(method_card, padding=(0, 8, 0, 0)); row.pack(fill="x")
        ttk.Combobox(row, textvariable=self.wipe_method, state="readonly", width=34,
                    values=list(PASS_COUNTS)).pack(side="left")
        ttk.Label(row, text="  Forensic and Paranoid match police-grade / DoD wipe standards, "
                 "but take much longer.", style="Muted.TLabel").pack(side="left")

        card1 = ttk.Frame(root, style="Card.TFrame", padding=14)
        card1.pack(fill="x", pady=(0, 10))
        ttk.Label(card1, text="Securely delete selected rows", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        ttk.Label(card1, text="Shreds whatever you've ticked in the Recover results list - click rows "
                 "there to pick individual files, or use that page's Select all for everything shown, "
                 "including forensic/carved results, whole file however large.",
                 style="Muted.TLabel", wraplength=600).pack(anchor="w", pady=(0, 8))
        GlowButton(card1, "Destroy selected rows...", icon="\U0001F5D1", command=self.destroy_selected,
                  bg=P.field, hover=P.accent_dim, width=240, height=38).pack(anchor="w")

        card2 = ttk.Frame(root, style="Card.TFrame", padding=14)
        card2.pack(fill="x", pady=(0, 10))
        ttk.Label(card2, text="Securely wipe a folder", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        ttk.Label(card2, text="Pick any folder; every file inside is overwritten, then removed.",
                 style="Muted.TLabel").pack(anchor="w", pady=(0, 8))
        GlowButton(card2, "Choose a folder to wipe...", icon="\U0001F4C1", command=self.wipe_folder_dialog,
                  bg=P.field, hover=P.accent_dim, width=240, height=38).pack(anchor="w")

        card3 = tk.Frame(root, bg=P.danger_dim, padx=16, pady=14, highlightbackground=P.danger,
                         highlightthickness=1)
        card3.pack(fill="x")
        tk.Label(card3, text="\u26A0  Destroy ALL my files on every drive", bg=P.danger_dim,
                fg="#ffd9df", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        tk.Label(card3, bg=P.danger_dim, fg="#ffd9df", justify="left", wraplength=640, text=
            "Shreds your user folders (Desktop, Documents, Pictures, Downloads, Videos, Music) on "
            "the drives you choose, then overwrites free space so older deleted files can't be "
            "recovered either. Windows itself is left alone and will still start."
        ).pack(anchor="w", pady=(4, 10))
        danger_btn = GlowButton(card3, "Open destroy-everything dialog...", icon="\u26A0",
                                command=self.destroy_everything, bg=P.danger, hover="#ff8fa3",
                                fg="#2a0b12", width=320, height=40)
        danger_btn.pack(anchor="w")
        danger_btn.pulse(P.danger, "#ff8fa3")

    # --------------------------------------------------------------- About page
    def build_about_page(self, root):
        ttk.Label(root, text="About", style="Heading.TLabel").pack(anchor="w", pady=(0, 10))
        card = ttk.Frame(root, style="Card.TFrame", padding=14)
        card.pack(fill="x")
        ttk.Label(card, justify="left", wraplength=640, text=
            "Undelete reads a drive's NTFS file table to list files that can still be recovered, "
            "and can fall back to a raw, forensic-style scan for files the file table has lost.\n\n"
            "Recovery is best-effort and never guaranteed - the Overwritten and Partly overwritten "
            "states mean the space has already been reused.\n\n"
            "Anything done from the Destroy page is permanent. There is no recycle bin for it and "
            "no way back."
        ).pack(anchor="w")
    def calendar_popup(self, var):
        try:
            shown = datetime.strptime(var.get().strip(), "%Y-%m-%d")
        except ValueError:
            shown = datetime.now()
        month = [shown.year, shown.month]
        win = tk.Toplevel(self.root)
        win.title("Pick a date")
        win.resizable(False, False)
        win.transient(self.root)
        win.geometry(f"+{self.root.winfo_pointerx()}+{self.root.winfo_pointery()}")
        body = ttk.Frame(win, padding=8)
        body.pack()

        def pick(day):
            var.set(f"{month[0]:04d}-{month[1]:02d}-{day:02d}")
            win.destroy()

        def move(months):
            total = month[0] * 12 + month[1] - 1 + months
            if 1970 * 12 <= total < 2200 * 12:
                month[0], month[1] = total // 12, total % 12 + 1
                draw()

        def draw():
            for w in body.winfo_children():
                w.destroy()
            for col, text, step in ((0, "<<", -12), (1, "<", -1), (5, ">", 1), (6, ">>", 12)):
                ttk.Button(body, text=text, width=4,
                           command=lambda s=step: move(s)).grid(row=0, column=col)
            ttk.Label(body, text=f"{calendar.month_abbr[month[1]]} {month[0]}").grid(
                row=0, column=2, columnspan=3)
            for col, text in enumerate(("Mo", "Tu", "We", "Th", "Fr", "Sa", "Su")):
                ttk.Label(body, text=text).grid(row=1, column=col)
            for r, week in enumerate(calendar.monthcalendar(*month)):
                for col, day in enumerate(week):
                    if day:
                        ttk.Button(body, text=str(day), width=4,
                                   command=lambda d=day: pick(d)).grid(row=r + 2, column=col)

        draw()
        win.grab_set()

    def find_existing(self):
        """Search the ticked drives or chosen folders."""
        kind, query = self.kind.get(), self.query.get()
        if kind == "All files" and not query.strip():
            query = "size:>1GB"
        win = tk.Toplevel(self.root)
        win.title("Files still on your drives (double-click to show in Explorer)")
        win.geometry("950x470")
        win.configure(bg=Palette.bg)
        note = tk.StringVar(value="Searching...")
        ttk.Label(win, textvariable=note, padding=8).pack(fill="x")
        spin = ttk.Progressbar(win, mode="indeterminate", style="Accent.Horizontal.TProgressbar")
        spin.pack(fill="x", padx=8, pady=(0, 8))
        spin.start(12)
        tree = ttk.Treeview(win, columns=("size", "path"), show="headings")
        tree.heading("size", text="Size")
        tree.heading("path", text="Full location")
        tree.column("size", width=100, stretch=False)
        tree.column("path", width=830)
        tree.pack(fill="both", expand=True)
        tree.bind("<Double-1>", lambda e: tree.focus() and subprocess.Popen(
            f'explorer /select,"{tree.set(tree.focus(), "path")}"'))
        state = dict(seen=0, hits=[], done=False)
        roots = self.chosen_folders() or [f"{d}:\\" for d, v in self.drives.items() if v.get()]

        def work():
            for x in existing_files(roots, lambda n: state.update(seen=n)):
                if matches(x, "all", "", kind, query):
                    state["hits"].append(x)
            state["done"] = True

        def poll():
            if not win.winfo_exists():
                return
            if not state["done"]:
                note.set(f"Searching... {state['seen']:,} files checked, {len(state['hits'])} matches")
                win.after(300, poll)
                return
            spin.stop()
            spin.pack_forget()
            hits = sorted(state["hits"], key=lambda x: x["size"], reverse=True)
            for x in hits[:SHOW_LIMIT]:
                tree.insert("", "end", values=(f"{x['size'] / 1024 ** 3:,.2f} GB", x["path"]))
            note.set(f"{len(hits):,} matching files that still exist, biggest first")

        threading.Thread(target=work, daemon=True).start()
        poll()

    def clear_filters(self):
        self.where.set("all")
        self.kind.set("All files")
        for var in (self.folder, self.query, self.from_day, self.to_day):
            var.set("")
        self.show()

    def sort(self, column):
        down = getattr(self, "sorted_by", None) == column  # second click reverses
        self.sorted_by = None if down else column
        self.items.sort(key=lambda x: x[column].lower() if isinstance(x[column], str)
                        else x[column], reverse=down)
        self.show()

    def browse(self):
        picked = filedialog.askdirectory(title="Add a folder to search")
        if not picked:
            return
        folders = [f.strip() for f in self.folder.get().split(";") if f.strip()]
        if picked not in folders:
            folders.append(picked)
        drive = os.path.splitdrive(picked)[0].rstrip(":").upper()
        if drive in self.drives:
            self.drives[drive].set(True)
        self.folder.set("; ".join(folders))
        self.where.set("folder")
        self.show()

    def chosen_folders(self):
        if self.where.get() != "folder":
            return []
        return [f.strip() for f in self.folder.get().split(";") if f.strip()]

    def chosen_drives(self):
        """Drives of the chosen folders, otherwise the ticked drives."""
        named = {os.path.splitdrive(f)[0].rstrip(":").upper() for f in self.chosen_folders()}
        return sorted(named & set(self.drives)) or [d for d, v in self.drives.items() if v.get()]

    def chosen_passes(self):
        return PASS_COUNTS.get(self.wipe_method.get(), 3)

    def select_all_results(self):
        rows = self.tree.get_children()
        if not rows:
            messagebox.showinfo("Select all", "Nothing is listed - scan first, or clear your filters.")
            return
        self.tree.selection_set(rows)
        self.update_selected_count()
        self.status.set(f"Selected all {len(rows):,} visible row(s). Go to Destroy to erase them.")

    def destroy_selected(self):
        picked = [self.items[int(i)] for i in self.tree.selection()]
        if not picked:
            messagebox.showinfo("Destroy", "Select one or more rows on the Recover page first "
                                "(or use Select all there), then come back here.")
            return
        if not self.confirm_destroy(f"permanently erase {len(picked)} item(s) from the drive - "
                                    "every byte, however large, not just the first part of it"):
            return
        passes = self.chosen_passes()
        win, note, bar = self._progress_window("Destroying selected files...",
                                               f"0 of {len(picked)} item(s) wiped...")
        state = dict(done=0, pct=0, errors=[], finished=False)

        def work():
            vols = {}

            def wvol(x):
                # the scan opened each drive read-only; writing needs its own
                # handle, and closing the read one lets the dismount succeed
                d = x["drive"]
                if d not in vols:
                    try:
                        x["vol"].f.close()
                    except Exception:
                        pass
                    vols[d] = Volume(d, write=True)
                return vols[d]

            for x in picked:
                try:
                    vol = wvol(x)
                    if x.get("raw_range"):
                        start, size = x["raw_range"]
                        wipe_raw_range(vol, start, size, passes=passes,
                                       progress=lambda p: state.update(pct=p))
                    else:
                        wipe_clusters(vol, x["runs"], passes=passes,
                                     progress=lambda p: state.update(pct=p))
                        # resident data - and every file's name - lives in the
                        # MFT record itself; wipe the slot too. Re-read it first
                        # in case the slot has been reallocated to a live file.
                        off = mft_record_offset(vol, x.get("mft_runs"), x.get("record"))
                        if off is not None:
                            info = parse(vol.read(off, vol.recsize))
                            if info and not info["used"]:
                                wipe_raw_range(vol, off, vol.recsize, passes=1)
                except Exception as e:
                    state["errors"].append(f"{x['name']}: {e}")
                state["done"] += 1
                state["pct"] = 0
            state["finished"] = True

        def poll():
            if not win.winfo_exists():
                return
            note.set(f"{state['done']} of {len(picked)} item(s) wiped..."
                     + (f" (current item {state['pct']}%)" if not state["finished"] else ""))
            bar["value"] = (state["done"] * 100 + state["pct"]) / len(picked)
            if state["finished"]:
                win.destroy()
                messagebox.showinfo("Destroy", "Done. Those files can no longer be recovered."
                                    + (f"\n{len(state['errors'])} failed:\n"
                                       + "\n".join(state["errors"][:10]) if state["errors"] else ""))
                return
            win.after(150, poll)
        threading.Thread(target=work, daemon=True).start()
        poll()

    def wipe_folder_dialog(self):
        folder = filedialog.askdirectory(title="Folder to securely wipe")
        if not folder:
            return
        files = [os.path.join(r, f) for r, _, fs in os.walk(folder) for f in fs]
        if not files:
            messagebox.showinfo("Destroy", "No files found in that folder.")
            return
        if not self.confirm_destroy(f"permanently shred {len(files)} file(s) in\n{folder}"):
            return
        passes = self.chosen_passes()
        win, note, bar = self._progress_window("Wiping folder...",
                                               f"0 of {len(files)} file(s) wiped...")
        state = dict(done=0, failed=[], finished=False)

        def work():
            for p in files:
                try:
                    secure_delete_path(p, passes=passes)
                except Exception as e:
                    state["failed"].append(f"{p}: {e}")
                state["done"] += 1
            for r, dirs, _ in os.walk(folder, topdown=False):
                for d in dirs:
                    try:
                        os.rmdir(os.path.join(r, d))
                    except OSError:
                        pass
            state["finished"] = True

        def poll():
            if not win.winfo_exists():
                return
            note.set(f"{state['done']} of {len(files)} file(s) wiped...")
            bar["value"] = state["done"] * 100 / len(files)
            if state["finished"]:
                win.destroy()
                failed = state["failed"]
                messagebox.showinfo("Destroy", f"Wiped {len(files) - len(failed)} file(s)."
                                    + (f"\n{len(failed)} failed (open/in use)." if failed else ""))
                return
            win.after(150, poll)
        threading.Thread(target=work, daemon=True).start()
        poll()

    def confirm_destroy(self, action):
        return messagebox.askyesno(
            "This cannot be undone",
            f"This will {action}.\n\nThere is no recycle bin for this and no way back.\n"
            "Continue?", icon="warning", default="no")

    def destroy_everything(self):
        P = Palette
        win = tk.Toplevel(self.root)
        win.title("DESTROY ALL MY FILES")
        win.configure(bg=P.danger_dim)
        win.geometry("580x440")
        win.grab_set()
        tk.Label(win, text="\u26a0  PERMANENT, IRREVERSIBLE DATA DESTRUCTION  \u26a0",
                bg=P.danger_dim, fg="#ffd9df", font=("Segoe UI", 13, "bold")).pack(pady=12)
        tk.Label(win, bg=P.danger_dim, fg="#ffd9df", justify="left", wraplength=540, text=
            "This securely shreds every file in your user folders (Desktop, Documents, "
            "Pictures, Downloads, Videos, Music) on every drive you tick below, then overwrites "
            "the empty space so nothing can be recovered afterwards - forensic-level, not just "
            "a normal delete.\n\nWindows system files are left alone, because this cannot safely "
            "wipe files Windows is currently using while it's running - the PC will still start "
            "afterwards, but your files will be gone for good.\n\n"
            "There is no second chance after this runs."
        ).pack(padx=16, pady=4)
        tk.Label(win, bg=P.danger_dim, fg=P.warn, font=("Segoe UI", 9, "italic"),
                text=f"Wipe strength: {self.wipe_method.get()}").pack(pady=(4, 0))
        row = tk.Frame(win, bg=P.danger_dim); row.pack(pady=10)
        tk.Label(row, text="Drives to destroy:", bg=P.danger_dim, fg="#ffd9df").pack(side="left")
        wipe_vars = {}
        for d, v in self.drives.items():
            wv = tk.BooleanVar(value=False)
            wipe_vars[d] = wv
            tk.Checkbutton(row, text=f"{d}:", variable=wv, bg=P.danger_dim, fg="#ffd9df",
                          selectcolor=P.danger_dim, activebackground=P.danger_dim).pack(side="left")
        tk.Label(win, bg=P.danger_dim, fg="#ffd9df",
                text="Type DESTROY MY FILES to enable the button:").pack(pady=(10, 4))
        phrase = tk.StringVar()
        ttk.Entry(win, textvariable=phrase, width=30, justify="center").pack()
        go = GlowButton(win, "Destroy now", icon="\u26a0", bg=P.danger, hover="#ff8fa3",
                       fg="#2a0b12", width=220, height=42,
                       command=lambda: self.run_destroy_everything(
                           win, [d for d, v in wipe_vars.items() if v.get()]))
        go.set_enabled(False)
        go.pack(pady=16)
        phrase.trace_add("write", lambda *a: go.set_enabled(phrase.get() == "DESTROY MY FILES"))
        ttk.Button(win, text="Cancel", command=win.destroy).pack()

    def run_destroy_everything(self, win, letters):
        if not letters:
            messagebox.showinfo("Destroy", "Tick at least one drive.")
            return
        win.destroy()
        if not messagebox.askyesno("Last chance", f"Really destroy all files on {', '.join(letters)}: ?",
                                   icon="warning", default="no"):
            return
        count = tk.IntVar(value=5)
        wait = tk.Toplevel(self.root); wait.title("Starting...")
        label = ttk.Label(wait, text="", padding=20); label.pack()
        cancelled = []
        ttk.Button(wait, text="Cancel", command=lambda: cancelled.append(1)).pack(pady=(0, 10))

        def tick():
            if cancelled or count.get() <= 0:
                wait.destroy()
                if not cancelled:
                    threading.Thread(target=self._destroy_everything_now, args=(letters,), daemon=True).start()
                return
            label.config(text=f"Destroying in {count.get()}... (Cancel still works)")
            count.set(count.get() - 1)
            self.root.after(1000, tick)
        tick()

    def _destroy_everything_now(self, letters):
        user_dirs = ("Desktop", "Documents", "Pictures", "Downloads", "Videos", "Music")
        passes, errors = self.chosen_passes(), []
        for letter in letters:
            for user in glob.glob(f"{letter}:\\Users\\*"):
                for d in user_dirs:
                    folder = os.path.join(user, d)
                    if not os.path.isdir(folder):
                        continue
                    for r, _, fs in os.walk(folder):
                        for f in fs:
                            try:
                                secure_delete_path(os.path.join(r, f), passes=passes)
                            except Exception as e:
                                errors.append(str(e))
            try:  # overwrite free space too, so already-deleted files stay gone.
                  # $Bitmap says which clusters are unallocated - only runs of
                  # fully-free bytes are touched, so live data is never written.
                vol = Volume(letter, write=True)
                bitmap = volume_bitmap(vol)
                if not bitmap:
                    raise ValueError("could not read the drive's $Bitmap")
                for m in re.finditer(b"\x00+", bitmap):
                    try:
                        wipe_raw_range(vol, m.start() * 8 * vol.cluster,
                                       (m.end() - m.start()) * 8 * vol.cluster, passes=1)
                    except Exception as e:
                        errors.append(f"{letter}: free-space wipe stopped part-way ({e})")
                        break
            except Exception as e:
                errors.append(f"{letter}: free-space wipe skipped ({e})")
        self.root.after(0, lambda: messagebox.showinfo(
            "Destroy", "Finished." + (f"\n{len(errors)} file(s)/area(s) could not be wiped "
                                      "(in use by Windows)." if errors else "")))

    def start(self):
        letters = self.chosen_drives()
        if self.busy or not letters:
            return
        self.busy, self.items, self.cancel_requested, self._found = True, [], False, []
        self.show()
        self.scan_btn.set_enabled(False)
        self.cancel_btn.pack(side="right", padx=(8, 0))
        self.pct, self.current, self.result = 0, letters[0], None

        def progress(p):
            if self.cancel_requested:
                raise ScanCancelled()
            self.pct = p

        def work():
            found, errors = [], []
            self._found = found
            try:
                for letter in letters:
                    self.current, self.pct = letter, 0
                    try:
                        vol = Volume(letter)
                        for x in scan(vol, progress):
                            x["vol"], x["drive"] = vol, letter
                            found.append(x)
                        if self.forensic.get():
                            for x in carve_signatures(vol, progress):
                                x["vol"], x["drive"] = vol, letter
                                found.append(x)
                    except ScanCancelled:
                        break
                    except Exception as e:
                        errors.append(f"{letter}: {e}")
            finally:
                self.result = (found, errors)
        threading.Thread(target=work, daemon=True).start()
        self.poll()

    def poll(self):
        if self.result is None:
            self.status.set(f"Scanning {self.current}: {self.pct}% - "
                            f"{len(self._found):,} found so far")
            self.progress["value"] = self.pct
            self.root.after(200, self.poll)
            return
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.cancel_btn.pack_forget()
        self.progress["value"] = 100
        self.items, errors = self.result
        self.show()
        if self.cancel_requested:
            self.status.set("Stopped early - " + self.status.get())
        if errors:
            messagebox.showerror("Undelete", "\n".join(errors))

    def show(self):
        if not hasattr(self, "tree"):
            return
        self.tree.delete(*self.tree.get_children())
        self.update_selected_count()
        filters = (self.where.get(), self.folder.get(), self.kind.get(), self.query.get(),
                   self.field.get(), self.from_day.get().strip(), self.to_day.get().strip())
        hits = [(i, x) for i, x in enumerate(self.items) if matches(x, *filters)]
        for i, x in hits[:SHOW_LIMIT]:
            self.tree.insert("", "end", iid=str(i), values=(
                x["name"], x["folder"] if os.path.splitdrive(x["folder"])[0]
                else f"{x['drive']}:\\{x['folder']}", f"{x['size'] / 1024:,.0f} KB", date_text(x["modified"]),
                date_text(x["created"]), date_text(x["deleted"]), x["state"]))
        if self.busy:
            return
        self.status.set(f"Showing {len(hits):,} of {len(self.items):,} deleted files found" +
                        (" - your filters hide them all, press Clear filters"
                         if self.items and not hits else "") +
                        (f" (showing {SHOW_LIMIT:,}, use Search)" if len(hits) > SHOW_LIMIT else ""))

    def _progress_window(self, title, note_text=""):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.configure(bg=Palette.bg)
        win.geometry("480x130")
        note = tk.StringVar(value=note_text)
        ttk.Label(win, textvariable=note, padding=10).pack(fill="x")
        bar = ttk.Progressbar(win, maximum=100, style="Accent.Horizontal.TProgressbar")
        bar.pack(fill="x", padx=10)
        return win, note, bar

    def recover(self):
        picked = [self.items[int(i)] for i in self.tree.selection()]
        if not picked:
            return
        out = filedialog.askdirectory(title="Save to a DIFFERENT drive")
        if not out:
            return
        if os.path.splitdrive(os.path.abspath(out))[0].rstrip(":").upper() in {x["drive"] for x in picked}:
            messagebox.showerror("Undelete", "Choose another drive, or you may destroy the files.")
            return
        win, note, bar = self._progress_window("Recovering files...", f"0 of {len(picked)} file(s)")
        state = dict(done=0, pct=0, ok=0, failed=[], finished=False)

        def work():
            for x in picked:
                try:
                    if x["state"].startswith(("Unsupported", "Incomplete", "Name only")):
                        raise ValueError(x["state"])
                    save(x["vol"], x, out, progress=lambda p: state.update(pct=p))
                    state["ok"] += 1
                except Exception as e:
                    state["failed"].append(f"{x['name']}: {e}")
                state["done"] += 1
                state["pct"] = 0
            state["finished"] = True

        def poll():
            if not win.winfo_exists():
                return
            note.set(f"{state['done']} of {len(picked)} file(s)"
                     + (f" - current file {state['pct']}%" if not state["finished"] else ""))
            bar["value"] = (state["done"] * 100 + state["pct"]) / len(picked)
            if state["finished"]:
                win.destroy()
                messagebox.showinfo("Undelete", f"Recovered {state['ok']} file(s). "
                                    "Open them to check.\n" + "\n".join(state["failed"][:10]))
                return
            win.after(150, poll)
        threading.Thread(target=work, daemon=True).start()
        poll()


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This tool only runs on Windows.")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        exe = sys.executable
        # relaunch through pythonw.exe so no console window opens beside the GUI
        if os.path.basename(exe).lower() == "python.exe":
            w = os.path.join(os.path.dirname(exe), "pythonw.exe")
            if os.path.exists(w):
                exe = w
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, f'"{os.path.abspath(__file__)}"', None, 1)
        sys.exit()
    window = tk.Tk()
    # no console, so show any errors in a box
    window.report_callback_exception = lambda kind, err, tb: messagebox.showerror("Undelete", f"{kind.__name__}: {err}")
    App(window)
    window.mainloop()
