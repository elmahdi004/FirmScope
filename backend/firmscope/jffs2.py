"""Minimal JFFS2 reader (both endians; none, zero, rtime, zlib and lzma compression)."""
import lzma
import os
import stat
import struct
import zlib
from pathlib import Path

MAGIC, DIRENT, INODE = 0x1985, 0xE001, 0xE002


def _crc(data):
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _rtime(src, size):
    out, pos, i = bytearray(), [0] * 256, 0
    while len(out) < size and i + 1 < len(src):
        value, repeat = src[i], src[i + 1]
        i += 2
        out.append(value)
        back, pos[value] = pos[value], len(out)
        for _ in range(repeat):
            if len(out) >= size:
                break
            out.append(out[back])
            back += 1
    return bytes(out)


def _lzma(src, size):
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x2000, "lc": 0, "lp": 0, "pb": 0}]
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters).decompress(src, size)


def _unpack(kind, src, size):
    if kind == 0:
        return src[:size]
    if kind == 1:
        return bytes(size)
    if kind == 2:
        return _rtime(src, size)
    if kind == 6:
        return zlib.decompressobj().decompress(src, size)
    if kind == 8:
        return _lzma(src, size)
    raise ValueError(f"compression {kind} not supported")


def nodes(data, endian):
    head = struct.Struct(endian + "HHII")
    magic, i, n = struct.pack(endian + "H", MAGIC), 0, len(data)
    while True:
        i = data.find(magic, i)
        if i < 0 or i + 12 > n:
            return
        _, kind, length, crc = head.unpack_from(data, i)
        if i % 4 or length < 12 or i + length > n or _crc(data[i:i + 8]) != crc:
            i += 2
            continue
        yield i, kind | 0x2000, data[i:i + length]     # obsolete nodes only lose the ACCURATE bit
        i += (length + 3) & ~3


def looks_valid(data, endian, need=3):
    found = 0
    for _ in nodes(data[:1024 * 1024], endian):
        found += 1
        if found >= need:
            return True
    return False


def extract(data: bytes, out: Path, endian="<", max_bytes=1 << 30):
    """Returns (files written, notes)."""
    dirents, inodes, notes = {}, {}, set()
    de, ino_s = struct.Struct(endian + "IIIIBB2xII"), struct.Struct(endian + "IIIHHIIIIIIIBBHII")
    for _, kind, node in nodes(data, endian):
        if kind == DIRENT and len(node) > 40:
            pino, ver, ino, _, nsize, typ, _, _ = de.unpack_from(node, 12)
            name = node[40:40 + nsize].decode("utf-8", "replace")
            if ver >= dirents.get((pino, name), (-1,))[0]:
                dirents[pino, name] = (ver, ino, typ)
        elif kind == INODE and len(node) >= 68:
            ino, ver, mode, _, _, isize, _, _, _, off, csize, dsize, comp, _, _, _, _ = ino_s.unpack_from(node, 12)
            inodes.setdefault(ino, []).append((ver, mode, isize, off, dsize, comp, node[68:68 + csize]))
    children = {}
    for (pino, name), (_, ino, typ) in dirents.items():
        if ino and name not in ("", ".", "..") and "/" not in name and "\0" not in name:
            children.setdefault(pino, []).append((name, ino, typ))
    written, total, modes = 0, 0, {}
    stack, seen = [(1, out)], set()
    while stack:
        pino, folder = stack.pop()
        if pino in seen:
            continue
        seen.add(pino)
        folder.mkdir(parents=True, exist_ok=True)
        for name, ino, typ in children.get(pino, []):
            path, versions = folder / name, sorted(inodes.get(ino, []), key=lambda v: v[0])
            if typ == 4:
                stack.append((ino, path))
                continue
            if typ not in (8, 10) or not versions or path.is_symlink() or path.exists():
                continue
            mode, size = versions[-1][1], versions[-1][2]
            if total + size > max_bytes:
                notes.add("size limit reached")
                return written, sorted(notes), modes
            buf = bytearray(size)
            for _, _, _, off, dsize, comp, src in versions:
                try:
                    piece = _unpack(comp, src, dsize)
                    buf[off:off + len(piece)] = piece
                except Exception as e:
                    notes.add(f"{name}: {e}")
            if typ == 10 or stat.S_ISLNK(mode):
                os.symlink(bytes(buf[:4096]).split(b"\0")[0] or b"?", os.fsencode(path))
            else:
                path.write_bytes(bytes(buf[:size]))
                modes[path] = stat.S_IMODE(mode)
            written, total = written + 1, total + size
    return written, sorted(notes), modes
