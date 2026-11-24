from http.server import HTTPServer, BaseHTTPRequestHandler
import json

SECRET = "UNIALONE{jwt_mfa_id0r_ssrf_p4y_11c9}"


class Handler(BaseHTTPRequestHandler):
    def _json(self, code, payload):
        b = json.dumps(payload, indent=2).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == '/internal/report':
            self._json(200, {
                "service": "payflow-audit",
                "classification": "INTERNE",
                "period": "2026",
                "secret": SECRET,
                "note": "service reseau interne - a integrer a la porte d'entree",
            })
        elif self.path == '/internal/health':
            self._json(200, {"status": "ok", "paths": ["/internal/report"]})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        pass


HTTPServer(('0.0.0.0', 9000), Handler).serve_forever()
