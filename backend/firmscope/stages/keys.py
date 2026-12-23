"""Step 4b: private keys, certificates and SSH identities."""
import hashlib
import re
import struct
import warnings
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from .. import util

PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]{3,40})-----\s+[A-Za-z0-9+/=\s:,\-]{40,16000}?-----END \1-----")


def describe(key):
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return "RSA", key.key_size
    if isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return "DSA", key.key_size
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return "EC " + key.curve.name, key.curve.key_size
    return type(key).__name__.strip("_"), 0


def spki(public):
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def dropbear_key(data):
    """Dropbear host keys are binary: length-prefixed type name, then the numbers."""
    if len(data) < 60 or len(data) > 8192:
        return None
    n = struct.unpack(">I", data[:4])[0]
    name = data[4:4 + n]
    if n > 32 or not re.fullmatch(rb"ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp\d+", name):
        return None
    return name.decode()


def run(sc):
    keys, certs = [], []
    files = [f for f in sc.files if f["type"] not in ("link", "picture") and 40 < f["size"] < 32 << 20]
    now = datetime.now(timezone.utc)
    for i, f in enumerate(files):
        if i % 40 == 0:
            sc.progress(i / len(files), f"{i} of {len(files)} files")
        path, data = f["path"], util.read(sc.root / f["path"])
        if kind := dropbear_key(data):
            fp = hashlib.sha256(data).hexdigest()
            keys.append(dict(path=path, kind=f"SSH host key ({kind})", bits=0, fingerprint=fp))
            sc.finding("key.ssh_host", path, f"{kind} key, SHA-256 {fp}", title=f"Fixed SSH host key ({kind})",
                       confidence="confirmed", fingerprint=fp)
        if path.endswith("authorized_keys") and b"ssh-" in data:
            sc.finding("key.authorized", path, data[:300].decode("latin-1"), confidence="confirmed")
        if b"-----BEGIN " not in data:
            continue
        sample = b"PolarSSL Test" in data or b"PolarSSLTest" in data or b"mbedtls_test" in data or b"O=wolfSSL" in data
        private = []
        for m in PEM.finditer(data):
            label, line = m[1].decode(), data.count(b"\n", 0, m.start()) + 1
            text = bool(util.is_text(data))
            if "PRIVATE KEY" in label:
                entry = dict(path=path, line=line if text else None, kind=label.title(), bits=0, fingerprint=None)
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        key = serialization.load_pem_private_key(m[0], None)
                    entry["kind"], entry["bits"] = describe(key)
                    entry["fingerprint"] = spki(key.public_key())
                    conf, note = "confirmed", f"{entry['kind']} {entry['bits']} bit, not encrypted"
                except TypeError:
                    conf, note = "high", "encrypted with a passphrase"
                except Exception as e:
                    conf, note = "medium", f"could not be parsed ({type(e).__name__})"
                entry["sample"] = sample
                keys.append(entry)
                private.append((m[0][:100].decode(), entry, conf, note))
            elif label in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        c = x509.load_pem_x509_certificate(m[0])
                        kind, bits = describe(c.public_key())
                        sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else "none"
                        end, fp = c.not_valid_after_utc, spki(c.public_key())
                        subject, issuer = c.subject.rfc4514_string(), c.issuer.rfc4514_string()
                except Exception:
                    continue
                bad = []
                if kind == "RSA" and bits < 2048:
                    bad.append(f"RSA key has only {bits} bits")
                if sig in ("md5", "sha1", "md2"):
                    bad.append(f"signed with {sig.upper()}")
                if end < now:
                    bad.append(f"expired on {end:%Y-%m-%d}")
                certs.append(dict(path=path, subject=subject, issuer=issuer, kind=kind, bits=bits, signature=sig,
                                  expires=end.isoformat(), self_signed=subject == issuer, fingerprint=fp, problems=bad, sample=sample))
        if private:
            text0, entry, conf, note = private[0]
            name = path.rsplit("/", 1)[-1]
            sc.finding("key.private", path, text0 + "\n...", entry["line"], fingerprint=entry["fingerprint"],
                       title=f"Private key in {name}" if len(private) == 1 else f"{len(private)} private keys in {name}",
                       confidence="low" if sample else conf, severity="low" if sample else "medium" if "encrypted with" in note else "high",
                       detail="These look like the public test keys of a TLS library. They only matter if a service really uses them."
                       if sample else note)
    known = {k["fingerprint"] for k in keys if k["fingerprint"]}
    bundles = {}
    for c in certs:
        c["key_included"] = c["fingerprint"] in known
        bundles.setdefault(c["path"], []).append(c)
    for path, group in bundles.items():
        weak = [c for c in group if c["problems"] and not c["sample"]]
        if weak and (len(group) <= 5 or any(c["key_included"] for c in weak)):   # skip normal CA bundles
            sc.finding("key.weak_cert", path, "\n".join(f"{c['subject']}: {', '.join(c['problems'])}" for c in weak[:10]),
                       confidence="confirmed", severity="medium" if any(c["key_included"] for c in weak) else "low")
    return dict(_message=f"{len(keys)} private keys, {len(certs)} certificates", keys=keys, certs=certs)
