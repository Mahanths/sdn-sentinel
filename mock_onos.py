from http.server import BaseHTTPRequestHandler, HTTPServer
import json

class MockONOSHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({"success": True}).encode())
        
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        if self.path.endswith('/devices'):
            self.wfile.write(json.dumps({"devices": [{"id": "of:0000000000000001", "available": True}]}).encode())
        elif self.path.endswith('/flows'):
            self.wfile.write(json.dumps({"flows": []}).encode())
        else:
            self.wfile.write(json.dumps({}).encode())

    def do_DELETE(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass # suppress logs

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8181), MockONOSHandler)
    print("Starting mock ONOS on 8181...")
    server.serve_forever()
