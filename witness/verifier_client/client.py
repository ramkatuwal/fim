import ssl, json, urllib.request, hashlib

class WitnessClient:
    def __init__(self, base_url, cert, key, ca, timeout=10):
        self.base_url = base_url.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=ca)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.timeout = timeout

    def get(self, path):
        req = urllib.request.Request(self.base_url + path)
        with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
            return json.loads(r.read())

    def post(self, path, body):
        data = json.dumps(body).encode()
        req = urllib.request.Request(self.base_url + path, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
            return json.loads(r.read())

    def checkpoint(self, profile_id):
        return self.get("/checkpoint/" + profile_id)

    def advance(self, profile_id, body):
        return self.post("/advance/" + profile_id, body)
