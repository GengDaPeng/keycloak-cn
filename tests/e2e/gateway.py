from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP_HEADERS = {
    "connection", "keep-alive", "transfer-encoding", "proxy-authenticate",
    "proxy-authorization", "upgrade", "te", "trailer",
}


class Gateway(BaseHTTPRequestHandler):
    def do_GET(self):
        self.proxy()

    def do_POST(self):
        self.proxy()

    def do_PUT(self):
        self.proxy()

    def do_DELETE(self):
        self.proxy()

    def proxy(self):
        host, port = ("mock", 9000) if self.path.startswith(("/mock/", "/app")) else ("keycloak", 8080)
        connection = HTTPConnection(host, port, timeout=20)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_HEADERS}
            connection.request(self.command, self.path, body=data, headers=headers)
            response = connection.getresponse()
            body = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in HOP_HEADERS | {"content-length", "server", "date"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            self.send_error(502, "Sandbox server unavailable")
        finally:
            connection.close()

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Gateway).serve_forever()
