import ssl, hashlib, datetime, os, tempfile, subprocess

def tls_context_server(cert_path, key_path, ca_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    ctx.load_verify_locations(ca_path)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx

def tls_context_client(cert_path, key_path, ca_path, verify_hostname=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    ctx.load_verify_locations(ca_path)
    if not verify_hostname:
        ctx.check_hostname = False
    return ctx

def cert_fingerprint(cert_pem_bytes):
    return hashlib.sha256(cert_pem_bytes).hexdigest()

def cert_fingerprint_from_der(der):
    return hashlib.sha256(der).hexdigest()

def validate_crl_file(crl_path, ca_path, max_age_seconds=86400):
    if not crl_path or not os.path.isfile(crl_path):
        raise RuntimeError("mandatory CRL missing")
    result = subprocess.run(["openssl", "crl", "-in", crl_path, "-noout", "-verify", "-CAfile", ca_path],
                            capture_output=True, text=True)
    if result.returncode != 0 or "verify ok" not in (result.stdout + result.stderr).lower():
        raise RuntimeError("mandatory CRL signature invalid")
    times = subprocess.run(["openssl", "crl", "-in", crl_path, "-noout", "-lastupdate", "-nextupdate"],
                           capture_output=True, text=True, check=True).stdout
    values = {}
    for line in times.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    if "lastUpdate" not in values or "nextUpdate" not in values:
        raise RuntimeError("mandatory CRL validity timestamps missing")
    now = datetime.datetime.now(datetime.timezone.utc)
    if now > values["nextUpdate"]:
        raise RuntimeError("mandatory CRL expired")
    if now - values["lastUpdate"] > datetime.timedelta(seconds=max_age_seconds):
        raise RuntimeError("mandatory CRL stale")
    return True


def tls_context_server_with_crl(cert_path, key_path, ca_path, crl_path):
    validate_crl_file(crl_path, ca_path)
    ctx = tls_context_server(cert_path, key_path, ca_path)
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    combined = open(ca_path, "rb").read() + b"\n" + open(crl_path, "rb").read()
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
        f.write(combined)
        path = f.name
    try:
        ctx.load_verify_locations(path)
    finally:
        os.unlink(path)
    return ctx
