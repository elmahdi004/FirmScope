"""Tests use their own data folder and a small firmware image that is built on the spot."""
import datetime
import io
import os
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
_data = tempfile.mkdtemp(prefix="firmscope-test-")
os.environ["FIRMSCOPE_DATA"] = _data
os.environ["FIRMSCOPE_SAMPLES"] = _data + "/samples"


def pytest_unconfigure(config):
    shutil.rmtree(_data, ignore_errors=True)


@pytest.fixture(scope="session")
def rootfs(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from firmscope.stages.credentials import crypt
    r = tmp_path_factory.mktemp("rootfs")
    for d in ("bin", "etc/init.d", "www", "lib"):
        (r / d).mkdir(parents=True)
    program = Path(shutil.which("true")).read_bytes()
    (r / "bin/busybox").write_bytes(program + b"\0BusyBox v1.19.2 (2018-06-13) multi-call binary\0")
    (r / "bin/telnetd").symlink_to("busybox")
    (r / "etc/passwd").write_text("root:x:0:0:root:/:/bin/sh\nadmin:x:0:0::/:/bin/sh\n")
    (r / "etc/shadow").write_text(f"root:{crypt('admin123', '$1$abcdefgh$')}:0:0:99999:7:::\nadmin::0:0:99999:7:::\nguest:*:0:0:99999:7:::\n")
    (r / "etc/init.d/rcS").write_text("#!/bin/sh\nmount -t proc proc /proc\n# telnetd is off\ntelnetd -l /bin/sh &\n")
    (r / "etc/snmpd.conf").write_text("rocommunity public\nrwcommunity private\n")
    (r / "www/ping.php").write_text("<?php\n// exec($_GET['comment']);\n$h = $_GET['host'];\nexec('ping ' . $h);\n"
                                    "system('id ' . escapeshellarg($_POST['safe']));\npassthru(\"trace \" . $_REQUEST['ip']);\n?>\n")
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.datetime(2010, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
    (r / "etc/server.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM))
    return r


@pytest.fixture(scope="session")
def image(rootfs, tmp_path_factory):
    """Boot loader bytes, a SquashFS file system and padding, like a small flash dump."""
    if not shutil.which("mksquashfs"):
        pytest.skip("mksquashfs is not installed")
    d = tmp_path_factory.mktemp("image")
    subprocess.run(["mksquashfs", rootfs, d / "fs", "-quiet", "-no-progress", "-all-root", "-comp", "xz"], check=True, capture_output=True)
    f = d / "firmware.bin"
    f.write_bytes(random.Random(1).randbytes(0x8000) + (d / "fs").read_bytes() + b"\xff" * 0x4000)
    return f


@pytest.fixture
def evil_tar():
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for name in ("../../escape.txt", "/abs.txt", "ok.txt"):
            i = tarfile.TarInfo(name)
            i.size = 2000
            t.addfile(i, io.BytesIO(b"A" * 2000))
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(link)
    return b.getvalue()
