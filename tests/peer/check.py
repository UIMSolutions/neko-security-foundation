"""Exercise OpenSSL's server handshake over a disposable socketpair."""
import hashlib
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

binary = Path(__file__).resolve().parent / "security-peer-check"


def generate(*args):
    subprocess.run(["openssl", *args], cwd=root, check=True, stderr=subprocess.PIPE)


with tempfile.TemporaryDirectory() as root:
    generate("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
             "-subj", "/CN=test-ca", "-keyout", "ca.key", "-out", "ca.pem",
             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name in ("server", "worker"):
        generate("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=" + name,
                 "-keyout", name + ".key", "-out", "leaf.csr")
        ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        ext += "authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n"
        ext += ("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:server\n"
                if name == "server" else "extendedKeyUsage=clientAuth\n")
        Path(root, "ext").write_text(ext)
        generate("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                 "-CAcreateserial", "-days", "1", "-extfile", "ext", "-out", name + ".pem")
    der = ssl.PEM_cert_to_DER_cert(Path(root, "worker.pem").read_text())
    fingerprint = hashlib.sha256(der).hexdigest().upper()
    for case in ("revoked", "wrong", "expired", "rollback", "absent"):
        client = ssl.create_default_context(cafile=str(Path(root, "ca.pem")))
        if case != "absent":
            client.load_cert_chain(Path(root, "worker.pem"), Path(root, "worker.key"))
        left, right = socket.socketpair()
        with left, right:
            fd = left.fileno()
            pin = fingerprint if case != "wrong" else "0" * 64
            proc = subprocess.Popen([binary, str(fd), pin, case], cwd=root, pass_fds=(fd,))
            left.close()
            right.settimeout(8)
            try:
                with client.wrap_socket(right, server_hostname="server"):
                    assert proc.wait(timeout=8) == 0
            except ssl.SSLError:
                if case != "absent":
                    raise
                assert proc.wait(timeout=8) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        print(case, "passed")
