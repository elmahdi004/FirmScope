"""Small ELF reader for stripped embedded binaries (32/64 bit, both endians, no section headers needed)."""
import struct

MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 42: "SuperH", 62: "x86-64", 183: "AArch64", 243: "RISC-V",
            93: "ARC", 195: "ARCv2"}
UNSAFE = {"strcpy": 3, "strcat": 3, "sprintf": 3, "vsprintf": 3, "gets": 5, "scanf": 2, "sscanf": 2, "fscanf": 2,
          "system": 5, "popen": 5, "execl": 2, "execlp": 2, "execve": 1, "execv": 1, "execvp": 1, "stpcpy": 2,
          "doSystemCmd": 5, "twsystem": 5, "util_execSystem": 5, "do_system": 5, "CsteSystem": 5}
NETWORK = {"socket", "accept", "listen", "bind", "recv", "recvfrom", "recvmsg", "SSL_read", "FCGI_Accept"}


class NotElf(ValueError):
    pass


def parse(data: bytes) -> dict:
    if data[:4] != b"\x7fELF" or len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise NotElf()
    is64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        return _parse(data, is64, e)
    except struct.error as err:
        raise NotElf(str(err))


def _parse(d, is64, e):
    etype, mach = struct.unpack_from(e + "HH", d, 16)
    if is64:
        entry, phoff, shoff, flags, _, phsz, phn, shsz, shn, _ = struct.unpack_from(e + "QQQIHHHHHH", d, 24)
    else:
        entry, phoff, shoff, flags, _, phsz, phn, shsz, shn, _ = struct.unpack_from(e + "IIIIHHHHHH", d, 24)
    ph = []
    for i in range(min(phn, 64)):
        o = phoff + i * phsz
        if is64:
            t, f, off, va, _, fs, ms, _ = struct.unpack_from(e + "IIQQQQQQ", d, o)
        else:
            t, off, va, _, fs, ms, f, _ = struct.unpack_from(e + "IIIIIIII", d, o)
        ph.append((t, f, off, va, fs, ms))
    seg = {t: (f, off, va, fs) for t, f, off, va, fs, _ in ph}

    def at(va):
        for t, _, off, base, fs, _ in ph:
            if t == 1 and base <= va < base + fs:
                return off + va - base
        return None

    def cstr(o):
        return d[o:d.find(b"\0", o, o + 512)].decode("latin-1") if o is not None and 0 <= o < len(d) else ""

    dyn, needed = {}, []
    if 2 in seg:
        _, off, _, fs = seg[2]
        fmt, sz = (e + "QQ", 16) if is64 else (e + "II", 8)
        for i in range(min(fs // sz, 512)):
            tag, val = struct.unpack_from(fmt, d, off + i * sz)
            if tag == 0:
                break
            needed.append(val) if tag == 1 else dyn.setdefault(tag, val)
    strtab = at(dyn[5]) if 5 in dyn else None
    libs = [cstr(strtab + n) for n in needed] if strtab is not None else []
    imports, exports = set(), 0
    symtab = at(dyn[6]) if 6 in dyn else None
    if symtab is not None and strtab is not None:
        size = 24 if is64 else 16
        count = None
        if 4 in dyn and (h := at(dyn[4])) is not None:
            count = struct.unpack_from(e + "II", d, h)[1]            # DT_HASH: nchain is the symbol count
        if count is None and mach == 8 and 0x70000011 in dyn:
            count = dyn[0x70000011]                                  # DT_MIPS_SYMTABNO
        if count is None:
            count = (strtab - symtab) // size if strtab > symtab else 4096
        for i in range(1, min(count, 60000)):
            o = symtab + i * size
            if o + size > len(d):
                break
            if is64:
                name, _, _, shndx = struct.unpack_from(e + "IBBH", d, o)
            else:
                name, _, _, _, _, shndx = struct.unpack_from(e + "IIIBBH", d, o)
            if shndx == 0:
                imports.add(cstr(strtab + name))
            else:
                exports += 1
    imports.discard("")
    has_symtab = False
    if shoff and shsz and shoff + shn * shsz <= len(d):
        has_symtab = any(struct.unpack_from(e + "I", d, shoff + i * shsz + 4)[0] == 2 for i in range(shn))
    executable = 3 in seg or etype == 2
    kind = "kernel module" if etype == 1 else "program" if executable else "library"
    now = 24 in dyn or dyn.get(30, 0) & 8 or dyn.get(0x6FFFFFFB, 0) & 1
    protections = dict(
        nx=bool(0x6474E551 in seg and not seg[0x6474E551][0] & 1),
        pie=etype == 3 if kind == "program" else None,
        relro=("full" if now else "partial") if 0x6474E552 in seg else "none",
        canary=bool(imports & {"__stack_chk_fail", "__stack_chk_guard"}),
        fortify=any(n.startswith("__") and n.endswith("_chk") for n in imports))
    rpath = [cstr(strtab + dyn[t]) for t in (15, 29) if t in dyn and strtab is not None]
    return dict(arch=MACHINES.get(mach, f"machine {mach}"), bits=64 if is64 else 32,
                endian="little" if e == "<" else "big", kind=kind, entry=entry, flags=flags, libs=libs,
                static=executable and 2 not in seg, stripped=not has_symtab, rpath=rpath, exports=exports,
                imports=sorted(imports), protections=protections,
                unsafe=sorted((imports & UNSAFE.keys()) | {i for i in imports if "doSystem" in i}),
                network=sorted(imports & NETWORK))
