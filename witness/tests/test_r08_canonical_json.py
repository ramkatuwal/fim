import datetime
import json
import os
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, "/opt/FIM/witness")
from protocol.canonical import CanonicalJsonError, canonical_bytes, canonical_digest, parse_request_json

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

D = tempfile.mkdtemp()
results = []


def report(label, ok, detail=""):
    print(("PASS" if ok else "FAIL"), label, detail)
    results.append(bool(ok))


def sign_cms(data, name):
    content_path = os.path.join(D, name + ".bin")
    sig_path = os.path.join(D, name + ".der")
    output_path = os.path.join(D, name + ".out")
    with open(content_path, "wb") as f:
        f.write(data)
    subprocess.run(["openssl", "cms", "-sign", "-binary", "-nodetach", "-in", content_path,
                    "-signer", SIGN_CRT, "-inkey", SIGN_KEY, "-outform", "DER", "-out", sig_path],
                   check=True, capture_output=True)
    return sig_path, content_path, output_path


def verify_cms(sig_path, content_path, output_path):
    return subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sig_path,
                           "-content", content_path, "-CAfile", ROOT_CRT, "-certfile", SIGN_CRT,
                           "-out", output_path, "-purpose", "any"], capture_output=True, text=True)


ca_key = ec.generate_private_key(ec.SECP384R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "r08-ca")])
ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
           .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
           .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
           .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
               content_commitment=False, key_encipherment=False, data_encipherment=False,
               key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
           .sign(ca_key, hashes.SHA384()))
ROOT_CRT = os.path.join(D, "root.pem")
with open(ROOT_CRT, "wb") as f:
    f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

sign_key = ec.generate_private_key(ec.SECP384R1())
signer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "r08-signer")])
sign_cert = (x509.CertificateBuilder().subject_name(signer_name).issuer_name(ca_cert.subject)
             .public_key(sign_key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
             .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .sign(ca_key, hashes.SHA384()))
SIGN_CRT = os.path.join(D, "signer.pem")
SIGN_KEY = os.path.join(D, "signer.key")
with open(SIGN_CRT, "wb") as f:
    f.write(sign_cert.public_bytes(serialization.Encoding.PEM))
with open(SIGN_KEY, "wb") as f:
    f.write(sign_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))


# RFC 8785 section 3.2.2/3.2.3 full canonicalization example.
rfc_input = r'''{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}'''
rfc_sample = parse_request_json(rfc_input.encode("utf-8"))
rfc_expected = (b'{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
                b'"string":"\xe2\x82\xac$' + b"\\u000f\\nA'B\\\"\\\\\\\\\\\"/" + b'"}')
report("RFC 8785 section 3.2.2 sample", canonical_bytes(rfc_sample) == rfc_expected,
       canonical_bytes(rfc_sample).decode("utf-8"))


# RFC 8785 Appendix B binary64 number serialization vectors.
number_vectors = {
    "0000000000000000": "0",
    "8000000000000000": "0",
    "0000000000000001": "5e-324",
    "8000000000000001": "-5e-324",
    "7fefffffffffffff": "1.7976931348623157e+308",
    "ffefffffffffffff": "-1.7976931348623157e+308",
    "4340000000000000": "9007199254740992",
    "c340000000000000": "-9007199254740992",
    "4430000000000000": "295147905179352830000",
    "44b52d02c7e14af5": "9.999999999999997e+22",
    "44b52d02c7e14af6": "1e+23",
    "44b52d02c7e14af7": "1.0000000000000001e+23",
    "444b1ae4d6e2ef4e": "999999999999999700000",
    "444b1ae4d6e2ef4f": "999999999999999900000",
    "444b1ae4d6e2ef50": "1e+21",
    "3eb0c6f7a0b5ed8c": "9.999999999999997e-7",
    "3eb0c6f7a0b5ed8d": "0.000001",
    "41b3de4355555553": "333333333.3333332",
    "41b3de4355555554": "333333333.33333325",
    "41b3de4355555555": "333333333.3333333",
    "41b3de4355555556": "333333333.3333334",
    "41b3de4355555557": "333333333.33333343",
    "becbf647612f3696": "-0.0000033333333333333333",
    "43143ff3c1cb0959": "1424953923781206.2",
}
vector_failures = []
for bits, expected in number_vectors.items():
    number = struct.unpack(">d", bytes.fromhex(bits))[0]
    actual = canonical_bytes(number).decode("ascii")
    if actual != expected:
        vector_failures.append((bits, actual, expected))
report("RFC 8785 Appendix B binary64 vectors", not vector_failures,
       "count=%d failures=%s" % (len(number_vectors), vector_failures[:3]))


# UTF-16 property-name ordering sample from RFC 8785 section 3.2.3.
sort_sample = {
    "\u20ac": "Euro Sign",
    "\r": "Carriage Return",
    "\ufb33": "Hebrew Letter Dalet With Dagesh",
    "1": "One",
    "\U0001f600": "Emoji: Grinning Face",
    "\u0080": "Control",
    "\u00f6": "Latin Small Letter O With Diaeresis",
}
sort_expected = ('{"\\r":"Carriage Return","1":"One","\u0080":"Control",'
                 '"ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign",'
                 '"😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}').encode("utf-8")
report("RFC 8785 UTF-16 property-name ordering", canonical_bytes(sort_sample) == sort_expected,
       canonical_bytes(sort_sample).decode("utf-8"))
surrogate_pair = parse_request_json(b'{"emoji":"\\ud83d\\ude00"}')
report("I-JSON valid escaped surrogate pair becomes Unicode scalar",
       canonical_bytes(surrogate_pair) == '{"emoji":"😀"}'.encode("utf-8"))


# Nested objects and arrays preserve array order while sorting each object.
nested = {"z": [3, {"b": 2, "a": 1}], "a": {"y": True, "x": None}}
report("RFC 8785 nested objects and arrays",
       canonical_bytes(nested) == b'{"a":{"x":null,"y":true},"z":[3,{"a":1,"b":2}]}')
report("RFC 8785 integer-valued float", canonical_bytes({"n": 4.0}) == b'{"n":4}')
parsed_large_integer = parse_request_json(b'{"n":9007199254740992}')
report("RFC 8785 I-JSON binary64 integer rounding",
       canonical_bytes(parsed_large_integer) == b'{"n":9007199254740992}')
report("RFC 8785 negative zero", canonical_bytes({"n": -0.0}) == b'{"n":0}')
report("RFC 8785 exponent normalization",
       canonical_bytes([1e20, 1e21, 1e-6, 1e-7]) == b'[100000000000000000000,1e+21,0.000001,1e-7]')


# Strict I-JSON ingress.
negative_inputs = [
    (b'{"x":1,"x":2}', "duplicate_json_member"),
    (b'{"x":"\\ud800"}', "invalid_unicode_surrogate"),
    (b'{"x":NaN}', "non_finite_number"),
    (b'{"x":Infinity}', "non_finite_number"),
    (b'{"x":1e400}', "non_finite_or_out_of_range_number"),
    (b'{"x":' + b'9' * 400 + b'}', "non_finite_or_out_of_range_number"),
    (b'\x80{"x":1}', "utf-8"),
]
for index, (payload, expected_error) in enumerate(negative_inputs):
    try:
        parse_request_json(payload)
        report("R08 I-JSON negative %02d" % index, False, "accepted")
    except CanonicalJsonError as e:
        report("R08 I-JSON negative %02d" % index, expected_error in str(e), str(e))

for label, value in (("float infinity", float("inf")), ("float NaN", float("nan")),
                     ("integer outside binary64", 10**400), ("unsupported Decimal", __import__("decimal").Decimal("1.2"))):
    try:
        canonical_bytes(value)
        report("R08 direct I-JSON negative " + label, False, "accepted")
    except CanonicalJsonError as e:
        report("R08 direct I-JSON negative " + label, True, str(e))

try:
    parse_request_json(b'[]')
    report("R08 request root object required", False, "accepted array")
except CanonicalJsonError:
    report("R08 request root object required", True)


# Digest consistency and canonicalization disagreement with non-JCS Python defaults.
digest_obj = {"b": "é", "a": 1.0}
report("R08 digest consistency", canonical_digest(digest_obj) == canonical_digest({"a": 1, "b": "é"}),
       canonical_digest(digest_obj))
report("R08 differs from non-JCS codepoint ordering",
       canonical_bytes(sort_sample) != json.dumps(sort_sample, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


# CMS authenticates exactly the canonical byte sequence.
cms_body = {"z": "café", "a": [1.0, -0.0, {"é": "\n"}]}
canonical = canonical_bytes(cms_body)
sig_path, content_path, output_path = sign_cms(canonical, "canonical")
verify = verify_cms(sig_path, content_path, output_path)
report("R08 CMS verifies exact JCS bytes", verify.returncode == 0, verify.stderr.strip())

noncanonical_path = os.path.join(D, "noncanonical.json")
with open(noncanonical_path, "wb") as f:
    f.write(json.dumps(cms_body, ensure_ascii=False).encode("utf-8"))
verify_wrong_bytes = verify_cms(sig_path, noncanonical_path, os.path.join(D, "wrong.out"))
report("R08 CMS rejects noncanonical serialization", verify_wrong_bytes.returncode != 0,
       "exit=%d" % verify_wrong_bytes.returncode)

print("RFC 8785/I-JSON TESTS:", "PASS" if all(results) else "FAIL")
sys.exit(0 if all(results) else 1)
