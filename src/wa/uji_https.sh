#!/bin/sh
# Uji wa_https terhadap server HTTPS LOKAL (CA buatan sendiri). Butuh python3 + openssl.
#   sh uji_https.sh
set -e
cd "$(dirname "$0")"
mkdir -p ../../_tmp
D=$(mktemp -d)
trap 'kill $PID 2>/dev/null; rm -rf "$D"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Uji CA" -keyout $D/ca.key -out $D/ca.pem 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=CA Salah" -keyout $D/salah.key -out $D/salah.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout $D/srv.key -out $D/srv.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost\n' > $D/ext
openssl x509 -req -in $D/srv.csr -CA $D/ca.pem -CAkey $D/ca.key -CAcreateserial -days 2 -extfile $D/ext -out $D/srv.pem 2>/dev/null
cat > $D/srv.py <<'PY'
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/cl":
            b = bytes(i % 251 for i in range(70000))
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path == "/ch":
            self.send_response(200); self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            for part in (b"c"*5000, b"d"*3000):
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/alih":
            self.send_response(302); self.send_header("Location", "/cl"); self.send_header("Content-Length", "0"); self.end_headers()
        elif self.path == "/origin":
            b = (self.headers.get("Origin") or "").encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        else:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
        self.close_connection = True
s = http.server.HTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
print(s.server_address[1], flush=True)
s.serve_forever()
PY
python3 $D/srv.py $D/srv.pem $D/srv.key > $D/port &
PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s $D/port ] && break; sleep 0.3; done
g++ -std=gnu++98 -Wall -Wextra -Wno-unused-parameter -O1 -I. wa_https.cpp test_https.cpp \
    -lmbedtls -lmbedx509 -lmbedcrypto -o test_https
./test_https "$(cat $D/port)" $D/ca.pem $D/salah.pem
