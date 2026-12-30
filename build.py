#!/usr/bin/env python3
"""Build the smallest installable APK: only a binary AndroidManifest.xml
plus a v1 (JAR) signature. No dex, no resources, no activity/icon."""
import datetime, glob, hashlib, base64, os, shutil, subprocess, sys, zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "dist", "Small-APK.apk")


def find_tool():
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or ""
    cands = sorted(glob.glob(os.path.join(sdk, "build-tools", "*", "aapt"))) if sdk else []
    if cands:
        return cands[-1]
    return shutil.which("aapt") or shutil.which("aapt2")


def find_jar():
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or ""
    cands = sorted(glob.glob(os.path.join(sdk, "platforms", "*", "android.jar"))) if sdk else []
    if cands:
        return cands[-1]
    return os.environ.get("ANDROID_JAR", "")


def compile_manifest(tmpdir):
    aapt, jar = find_tool(), find_jar()
    if not aapt:
        sys.exit("aapt not found: install Android SDK build-tools (or set ANDROID_HOME)")
    if not jar:
        sys.exit("android.jar not found: install an SDK platform (e.g. platforms;android-35)")
    unsigned = os.path.join(tmpdir, "unsigned.apk")
    subprocess.run([aapt, "package", "-f", "-M",
                    os.path.join(ROOT, "AndroidManifest.xml"),
                    "-F", unsigned, "-I", jar], check=True)
    with zipfile.ZipFile(unsigned) as z:
        return z.read("AndroidManifest.xml")


def b64(digest):
    return base64.b64encode(digest).decode()


def sign(manifest):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import NameOID
    from asn1crypto import cms, x509 as ax509

    # v1 JAR signing entries
    sec = (b"Name: AndroidManifest.xml\r\nSHA-256-Digest: "
           + b64(hashlib.sha256(manifest).digest()).encode() + b"\r\n")
    mani = b"Manifest-Version: 1.0\r\n\r\n" + sec + b"\r\n"
    sf_sec = (b"Name: AndroidManifest.xml\r\nSHA-256-Digest: "
              + b64(hashlib.sha256(sec + b"\r\n").digest()).encode() + b"\r\n")
    sf = (b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: "
          + b64(hashlib.sha256(mani).digest()).encode() + b"\r\n\r\n" + sf_sec + b"\r\n")

    # self-signed cert (CN=a, RSA-1024 keeps the block small)
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    cert = ax509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))

    signer = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({"issuer_and_serial_number":
             cms.IssuerAndSerialNumber({"issuer": cert.issuer,
                                        "serial_number": cert.serial_number})}),
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": cms.CMSAttributes([
            cms.CMSAttribute({"type": "content_type",
                              "values": [cms.ContentType("data")]}),
            cms.CMSAttribute({"type": "signing_time",
                              "values": [cms.Time({"utc_time": now})]}),
            cms.CMSAttribute({"type": "message_digest",
                              "values": [hashlib.sha256(sf).digest()]}),
        ]),
        "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
        "signature": b"",
    })
    # PKCS7 signatures cover the SET OF encoding (tag 0x31), not the [0] form
    attrs = signer["signed_attrs"].dump()
    if attrs[0] == 0xA0:
        attrs = b"\x31" + attrs[1:]
    signer["signature"] = key.sign(attrs, padding.PKCS1v15(), hashes.SHA256())

    sd = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [cms.DigestAlgorithm({"algorithm": "sha256"})],
        "encap_content_info": {"content_type": "data"},
        "certificates": [cert],
        "signer_infos": [signer],
    })
    pkcs7 = cms.ContentInfo({"content_type": "signed_data", "content": sd}).dump()
    return mani, sf, pkcs7


def main():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        manifest = compile_manifest(td)
    mani, sf, pkcs7 = sign(manifest)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in [("AndroidManifest.xml", manifest),
                           ("META-INF/MANIFEST.MF", mani),
                           ("META-INF/CERT.SF", sf),
                           ("META-INF/CERT.RSA", pkcs7)]:
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
    print(f"{OUT}  {os.path.getsize(OUT)} bytes")


if __name__ == "__main__":
    main()
