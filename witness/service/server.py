import http.server, ssl, json, os, threading
from handler import Handler
from auth.certs import tls_context_server, tls_context_server_with_crl, cert_fingerprint_from_der
from protocol.canonical import parse_request_json

class WitnessHTTPHandler(http.server.BaseHTTPRequestHandler):
    server_version = "FiberMapWitness/1.0"

    def _handler(self):
        return self.server.handler

    def _actor(self):
        cert = self.request.getpeercert(binary_form=True)
        fp = cert_fingerprint_from_der(cert) if cert else None
        return fp

    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, self._handler().health())
            return
        if self.path.startswith("/checkpoint/"):
            pid = self.path.split("/checkpoint/", 1)[1]
            try:
                r = self._handler().read_checkpoint(pid)
                self._send(200, r)
            except Exception as e:
                code = getattr(e, "code", None)
                if not isinstance(code, str) or not code.replace("_", "").replace(":", "").isalnum():
                    code = "internal_error"
                self._send(getattr(e, "status", 500), {"error": code})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.read(length)
        try:
            body = parse_request_json(raw)
        except ValueError:
            self._send(400, {"error": "invalid_json"})
            return
        fp = self._actor()
        path = self.path
        h = self._handler()
        try:
            if path.startswith("/advance/"):
                pid = path.split("/advance/", 1)[1]
                res = h.advance(pid, body, fp)
                self._send(200, res)
            elif path.startswith("/recover/"):
                pid = path.split("/recover/", 1)[1]
                res = h.recover(pid, body, fp)
                self._send(200, res)
            else:
                self._send(404, {"error": "not_found"})
        except Exception as e:
            code = getattr(e, "code", None)
            if not isinstance(code, str) or not code.replace("_", "").replace(":", "").isalnum():
                code = "internal_error"
            self._send(getattr(e, "status", 500), {"error": code})

    def read(self, n):
        chunks = []
        rem = n
        while rem > 0:
            d = self.rfile.read(min(rem, 65536))
            if not d:
                break
            chunks.append(d)
            rem -= len(d)
        return b"".join(chunks)

    def log_message(self, *a):
        pass

def serve(db_path, cert, key, ca, signer, root_fp, host="0.0.0.0", port=8443,
          witness_identity="fibermap-witness", cert_authorizations=None,
          approver_certs=None, recovery_root_cert_pem=None, crl=None):
    ctx = tls_context_server_with_crl(cert, key, ca, crl)
    handler = Handler(db_path, signer, root_fp, witness_identity=witness_identity,
                      approver_certs=approver_certs, recovery_root_cert_pem=recovery_root_cert_pem,
                      cert_authorizations=cert_authorizations or {})
    httpd = http.server.ThreadingHTTPServer((host, port), WitnessHTTPHandler)
    httpd.handler = handler
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()
