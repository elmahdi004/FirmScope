"""Step 2: find file systems and compressed data anywhere in the image and unpack them recursively."""
import bz2
import hashlib
import lzma
import os
import re
import shutil
import stat
import struct
import tarfile
import time
import zipfile
import zlib
from pathlib import Path

from .. import config, jffs2, util

SIGNATURES = re.compile(
    rb"(?P<squashfs>hsqs|sqsh|qshs|shsq)|(?P<uimage>\x27\x05\x19\x56)|(?P<gzip>\x1f\x8b\x08)|(?P<xz>\xfd7zXZ\x00)"
    rb"|(?P<lzma>[\x5d\x6d]\x00\x00[\x00-\xff][\x00-\x04][\x00-\xff]{3}[\x00\xff])|(?P<cpio>0707(?:01|02)[0-9A-Fa-f]{8})"
    rb"|(?P<jffs2>\x85\x19[\x01-\x03]\x20|\x85\x19[\x01\x02]\xe0|\x19\x85\x20[\x01-\x03]|\x19\x85\xe0[\x01\x02])"
    rb"|(?P<ubi>UBI#\x01)|(?P<cramfs>\x45\x3d\xcd\x28|\x28\xcd\x3d\x45)|(?P<romfs>-rom1fs-)|(?P<zip>PK\x03\x04)"
    rb"|(?P<dtb>\xd0\x0d\xfe\xed)|(?P<config><\?xml version=)|(?P<uboot>U-Boot \d[\w.\-]+)")
UIMAGE_COMP = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo"}
LLS = re.compile(r"^([-dl][rwxsStT-]{9})\s+(\S+)\s+\d+\s+\S+ \S+\s+squashfs-root/(.+?)(?: -> .*)?$")


class Unpacker:
    def __init__(self, sc):
        self.sc, self.parts, self.bytes, self.files, self.n = sc, [], 0, 0, 0
        self.layout, self.modes, self.hashes, self.missing = [], {}, set(), set()
        self.tmp = sc.work / "carved"
        self.tmp.mkdir(exist_ok=True)

    # ---- bookkeeping
    def folder(self, kind):
        self.n += 1
        return self.sc.root / f"{self.n:02d}-{kind}"

    def account(self, size, files=1):
        self.bytes += size
        self.files += files
        if self.bytes > config.MAX_EXTRACT_BYTES or self.files > config.MAX_EXTRACT_FILES:
            raise RuntimeError("The unpacked data is larger than the allowed limit (possible decompression bomb).")
        self.sc.check()

    def added(self, out, kind, source, offset, size, note="", modes=None):
        count = total = 0
        for base, dirs, names in os.walk(out):
            for d in dirs:
                p = Path(base, d)
                if not p.is_symlink():
                    os.chmod(p, 0o755)
            for name in names:
                p = Path(base, name)
                st = p.lstat()
                if stat.S_ISREG(st.st_mode):
                    os.chmod(p, 0o644)
                    total += st.st_size
                count += 1
        self.account(total, count)
        if not count:
            return 0
        for rel, mode in (modes or {}).items():
            self.modes[f"{out.name}/{rel}"] = mode
        names = {p.name for p in out.iterdir()} if out.is_dir() else set()
        rootfs = len(names & {"bin", "sbin", "etc", "usr", "lib", "var", "proc", "dev"}) >= 4
        self.parts.append(dict(name=out.name, kind=kind, source=source, offset=offset, size=size, files=count,
                               bytes=total, rootfs=rootfs, note=note))
        self.sc.log(f"{kind} at {offset:#x} in {source}: {count} files, {util.human(total)}"
                    + (" (root file system)" if rootfs else ""))
        return count

    def blob(self, data, kind, name, source, offset, size, note=""):
        out = self.folder(kind)
        out.mkdir()
        (out / name).write_bytes(data)
        self.added(out, kind, source, offset, size, note)
        return out / name

    # ---- main walk
    def process(self, path, source, depth=0, deep=True):
        if depth > config.MAX_DEPTH or path.stat().st_size < 64:
            return
        data = util.read(path, 1 << 30)
        digest = hashlib.sha256(data).digest()
        if digest in self.hashes:
            return
        self.hashes.add(digest)
        if self.archive(path, data, source, depth):
            return
        if not deep:
            return
        end = 0
        for m in SIGNATURES.finditer(data):
            self.sc.check()
            if m.start() < end:
                continue
            kind, off = m.lastgroup, m.start()
            try:
                used = getattr(self, "at_" + kind)(data, off, source, depth)
            except (zlib.error, lzma.LZMAError, struct.error, ValueError, EOFError, OSError) as e:
                used = 0
                if kind in ("squashfs", "uimage", "ubi"):
                    self.sc.log(f"{kind} at {off:#x} could not be read: {e}", "warn")
            if used:
                end = off + used
                if depth == 0:
                    self.layout.append(dict(kind=kind, offset=off, size=used))
            if depth == 0:
                self.sc.progress(0.05 + 0.8 * off / len(data), f"Scanning {source}")

    def children(self, out, depth, deep):
        for p in sorted(out.rglob("*")):
            if p.is_file() and not p.is_symlink():
                self.process(p, str(p.relative_to(self.sc.root)), depth + 1, deep)

    # ---- whole-file containers
    def archive(self, path, data, source, depth):
        whole = lambda kind: depth == 0 and self.layout.append(dict(kind=kind, offset=0, size=len(data)))
        if data[:4] == b"PK\x03\x04" and zipfile.is_zipfile(path):
            out = self.folder("zip")
            with zipfile.ZipFile(path) as z:
                self.account(sum(i.file_size for i in z.infolist()), 0)
                for i in z.infolist():
                    name = util.clean_member(i.filename)
                    if i.is_dir() or not name:
                        continue
                    dst = out / name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(i) as s, open(dst, "wb") as d:
                        shutil.copyfileobj(s, d)
            self.added(out, "zip", source, 0, len(data))
        elif data[257:262] == b"ustar":
            out = self.folder("tar")
            out.mkdir()
            with tarfile.open(path) as t:
                members = t.getmembers()
                self.account(sum(m.size for m in members), 0)
                for m in members:
                    try:
                        t.extract(m, out, filter="data")
                    except (tarfile.TarError, OSError) as e:
                        self.sc.log(f"Skipped {m.name}: {e}", "warn")
            self.added(out, "tar", source, 0, len(data),
                       modes={m.name.removeprefix("./"): m.mode & 0o7777 for m in members if m.isfile()})
        elif data[:3] == b"BZh":
            raw = self.inflate(bz2.BZ2Decompressor(), data)[0]
            out = self.blob(raw, "bzip2", "data.bin", source, 0, len(data)).parent
        else:
            return False
        whole(self.parts[-1]["kind"])
        self.children(out, depth, True)
        return True

    def inflate(self, dec, data):
        """Decompress one stream; returns (data, bytes consumed) and enforces the size limit."""
        out, limit = bytearray(), 256 << 20
        view = memoryview(data)
        for i in range(0, len(view), 1 << 16):
            out += dec.decompress(view[i:i + (1 << 16)])
            if len(out) > limit:
                raise RuntimeError("A compressed block grows past 256 MB (possible decompression bomb).")
            if dec.eof:
                rest = getattr(dec, "unused_data", b"")
                return bytes(out), min(i + (1 << 16), len(view)) - len(rest)
        return bytes(out), len(view)

    # ---- signatures at any offset
    def at_squashfs(self, d, off, source, depth):
        endian = "<" if d[off:off + 4] in (b"hsqs", b"shsq") else ">"
        inodes = struct.unpack_from(endian + "I", d, off + 4)[0]
        major = struct.unpack_from(endian + "H", d, off + 28)[0]
        if not 1 <= major <= 4 or not 0 < inodes < 1 << 22:
            return 0
        used = struct.unpack_from(endian + "Q", d, off + (40 if major == 4 else 63))[0] if major >= 3 else 0
        if not 96 <= used <= len(d) - off:
            used = len(d) - off
        img = self.tmp / f"{off:x}-{len(self.parts)}.squashfs"
        img.write_bytes(d[off:off + ((used + 4095) & ~4095)])
        out = self.folder("squashfs")
        modes = {}
        for tool in [t for t in ("sasquatch", "unsquashfs") if shutil.which(t)]:
            shutil.rmtree(out, ignore_errors=True)
            _, log, late = self.sc.run([tool, "-no-progress", "-no-xattrs", "-d", out, img], timeout=120)
            if out.is_dir() and any(out.iterdir()):
                _, listing, _ = self.sc.run([tool, "-lls", img], timeout=60)
                for line in listing.splitlines():
                    if m := LLS.match(line):
                        modes[m[3]] = self.mode(m[1])
                break
        if not out.is_dir():
            self.sc.log(f"squashfs v{major} at {off:#x} could not be unpacked: {log[-200:]}", "warn")
            return used
        self.added(out, "squashfs", source, off, used, f"version {major}, {'little' if endian == '<' else 'big'} endian",
                   modes)
        self.children(out, depth, False)
        return used

    @staticmethod
    def mode(text):
        bits = sum(1 << (8 - i) for i, c in enumerate(text[1:]) if c not in "-ST")
        return bits | (0o4000 if text[3] in "sS" else 0) | (0o2000 if text[6] in "sS" else 0) | \
            (0o1000 if text[9] in "tT" else 0)

    def at_uimage(self, d, off, source, depth):
        _, hcrc, when, size, load, entry, _, _, _, typ, comp = struct.unpack_from(">7I4B", d, off)
        head = bytearray(d[off:off + 64])
        head[4:8] = bytes(4)
        if zlib.crc32(head) != hcrc or not 0 < size <= len(d) - off:
            return 0
        name = d[off + 32:off + 64].split(b"\0")[0].decode("ascii", "replace")
        body = d[off + 64:off + 64 + size]
        note = f"'{name}', {UIMAGE_COMP.get(comp, comp)}, built {time.strftime('%Y-%m-%d', time.gmtime(when))}"
        raw = body
        if comp == 1:
            raw, _ = self.inflate(zlib.decompressobj(47), body)
        elif comp == 2:
            raw, _ = self.inflate(bz2.BZ2Decompressor(), body)
        elif comp == 3:
            raw, _ = self.inflate(lzma.LZMADecompressor(lzma.FORMAT_ALONE), body)
        p = self.blob(raw, "kernel", "kernel.bin", source, off, size + 64, note)
        self.process(p, str(p.relative_to(self.sc.root)), depth + 1, True)
        return size + 64

    def stream(self, dec, d, off, source, depth, kind, minimum=2048):
        raw, used = self.inflate(dec, d[off:])
        if len(raw) < minimum:
            return 0
        kernel = b"Linux version " in raw
        p = self.blob(raw, "kernel" if kernel else kind, "kernel.bin" if kernel else "data.bin", source, off, used)
        self.process(p, str(p.relative_to(self.sc.root)), depth + 1, True)
        return used

    def at_gzip(self, d, off, source, depth):
        return 0 if d[off + 3] > 31 else self.stream(zlib.decompressobj(47), d, off, source, depth, "gzip")

    def at_xz(self, d, off, source, depth):
        return self.stream(lzma.LZMADecompressor(lzma.FORMAT_XZ), d, off, source, depth, "xz")

    def at_lzma(self, d, off, source, depth):
        size = struct.unpack_from("<Q", d, off + 5)[0]
        if size != 2**64 - 1 and not 4096 <= size <= 256 << 20:
            return 0
        lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(d[off:off + 4096], 4096)   # fast reject
        return self.stream(lzma.LZMADecompressor(lzma.FORMAT_ALONE), d, off, source, depth, "lzma", 4096)

    def at_jffs2(self, d, off, source, depth):
        endian = "<" if d[off] == 0x85 else ">"
        stop = len(d)
        if m := re.compile(rb"hsqs|sqsh|\x27\x05\x19\x56").search(d, off):
            stop = m.start()
        region = d[off:stop]
        if off % 4 or not jffs2.looks_valid(region, endian):
            return 0
        out = self.folder("jffs2")
        files, notes, modes = jffs2.extract(region, out, endian, config.MAX_EXTRACT_BYTES - self.bytes)
        for n in notes[:5]:
            self.sc.log(f"jffs2: {n}", "warn")
        self.added(out, "jffs2", source, off, len(region),
                   modes={str(p.relative_to(out)): m for p, m in modes.items()})
        self.children(out, depth, False)
        return len(region)

    def at_cpio(self, d, off, source, depth):
        out, pos, n, modes = self.folder("cpio"), off, 0, {}
        while d[pos:pos + 5] == b"07070":
            f = [int(d[pos + 6 + i * 8:pos + 14 + i * 8], 16) for i in range(13)]
            mode, size, nlen = f[1], f[6], f[11]
            name = d[pos + 110:pos + 110 + nlen - 1].decode("utf-8", "replace")
            start = off + ((pos - off + 110 + nlen + 3) & ~3)
            body, pos = d[start:start + size], off + ((start - off + size + 3) & ~3)
            if name == "TRAILER!!!":
                break
            rel = util.clean_member(name)
            if not rel:
                continue
            dst = out / rel
            if any(p.is_symlink() for p in dst.parents):      # never write through an unpacked link
                continue
            if stat.S_ISDIR(mode):
                dst.mkdir(parents=True, exist_ok=True)
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink() or dst.exists():
                continue
            if stat.S_ISLNK(mode):
                os.symlink(os.fsdecode(body) or "?", dst)
            elif stat.S_ISREG(mode):
                dst.write_bytes(body)
                modes[rel] = stat.S_IMODE(mode)
            n += 1
        if n:
            self.added(out, "cpio", source, off, pos - off, modes=modes)
            self.children(out, depth, False)
            return pos - off
        shutil.rmtree(out, ignore_errors=True)
        return 0

    def at_ubi(self, d, off, source, depth):
        tool = shutil.which("ubireader_extract_files")
        if not tool:
            self.missing.add("UBI (install python3-ubireader)")
            return 0
        return self.external([tool, "-o"], d, off, len(d) - off, "ubi", source, depth)

    def at_cramfs(self, d, off, source, depth):
        endian = "<" if d[off] == 0x45 else ">"
        size = struct.unpack_from(endian + "I", d, off + 4)[0]
        if d[off + 16:off + 32] != b"Compressed ROMFS" or size > len(d) - off:
            return 0
        return self.external(["7z", "x", "-y", "-o"], d, off, size, "cramfs", source, depth)

    def at_zip(self, d, off, source, depth):
        tail = d.find(b"PK\x05\x06", off)
        if tail < 0:
            return 0
        return self.external(["7z", "x", "-y", "-o"], d, off, tail + 22 - off, "zip", source, depth)

    def external(self, cmd, d, off, size, kind, source, depth):
        img, out = self.tmp / f"{off:x}.{kind}", self.folder(kind)
        img.write_bytes(d[off:off + size])
        cmd = [*cmd[:-1], f"-o{out}", img] if cmd[0] == "7z" else [*cmd, out, img]
        self.sc.run(cmd, timeout=120)
        if not out.is_dir() or not any(out.iterdir()):
            shutil.rmtree(out, ignore_errors=True)
            return 0
        self.added(out, kind, source, off, size)
        self.children(out, depth, kind == "zip")
        return size

    def at_romfs(self, d, off, source, depth):
        self.missing.add("ROMFS")
        return 0

    def at_dtb(self, d, off, source, depth):
        size = struct.unpack_from(">I", d, off + 4)[0]
        return size if 64 < size < 1 << 20 and off + size <= len(d) else 0

    def at_config(self, d, off, source, depth):
        """A settings partition stored as XML directly in flash: typical for a dump of a used device."""
        if depth or off == 0:
            return 0
        end = min((i for i in (d.find(b"\0", off), d.find(b"\xff\xff", off)) if i > 0), default=len(d))
        body = d[off:min(end, off + (1 << 20))]
        if len(body) < 256:
            return 0
        self.blob(body, "config", "device-config.xml", source, off, len(body), "saved device settings")
        return len(body)

    def at_uboot(self, d, off, source, depth):
        return len(d[off:off + 80].split(b"\0")[0]) if depth == 0 else 0


def run(sc):
    code, table, _ = sc.run(["binwalk", sc.image], timeout=60)
    sigs = []
    for line in table.splitlines():
        if m := re.match(r"^(\d+)\s+(0x[0-9A-F]+)\s+(.+)$", line):
            sigs.append(dict(offset=int(m[1]), text=m[3][:300]))
    sc.log(f"binwalk reports {len(sigs)} signatures")
    sc.progress(0.05, "Looking for file systems")
    u = Unpacker(sc)
    u.process(sc.image, "image")
    if not any(p["files"] > 5 for p in u.parts):
        sc.log("No file system found directly. Trying binwalk's own extractors.")
        out = u.folder("binwalk")
        sc.run(["binwalk", "-e", "-M", "-d", "4", "-q", "-C", out, sc.image], timeout=150)
        if out.is_dir() and any(p.is_file() for p in out.rglob("*")):
            u.added(out, "binwalk", "image", 0, sc.image.stat().st_size)
    shutil.rmtree(u.tmp, ignore_errors=True)
    for m in u.missing:
        sc.log(f"Found data that cannot be unpacked here: {m}", "warn")
    if not u.parts:
        raise RuntimeError("Nothing could be unpacked. The image may be encrypted or use an unknown format.")
    sc.ctx.results["modes"] = u.modes
    roots = [p["name"] for p in u.parts if p["rootfs"]]
    return dict(_message=f"{u.files} files in {len(u.parts)} parts, {util.human(u.bytes)}", signatures=sigs[:400],
                parts=u.parts, layout=sorted(u.layout, key=lambda x: x["offset"]), rootfs=roots,
                files=u.files, bytes=u.bytes, unsupported=sorted(u.missing))
