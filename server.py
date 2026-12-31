"""Backend BrankasKita v2: menyimpan berkas TERENKRIPSI + metadata di SQLite.
Server tidak pernah menerima kunci atau bagian kunci.
Perbaikan v2: id 128 bit tanpa daftar publik, validasi ketat input, header keamanan."""
import json, sqlite3, os, re, base64, binascii
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
DB = os.environ.get('BK_DB', 'brankas.db')
MAX_FILE = 10 * 1024 * 1024
MAX_BODY = 15 * 1024 * 1024           # base64 dari 10 MB + overhead
ID_RE = re.compile(r'[0-9a-f]{32}')
CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"
def db():
    c = sqlite3.connect(DB)
    c.execute('create table if not exists vault(id text primary key, nama text, created text default current_timestamp, size int, enc blob)')
    return c
def b64len(s, lo, hi, exact=None):
    if not isinstance(s, str): return None
    try: n = len(base64.b64decode(s, validate=True))
    except (binascii.Error, ValueError): return None
    if (exact is not None and n != exact) or not (lo <= n <= hi): return None
    return n
def validasi(d):
    """Kembalikan dict bersih atau None bila tidak valid."""
    if not isinstance(d, dict) or d.get('v') != 1: return None
    i, nama, fname = d.get('id'), d.get('nama'), d.get('fname', '')
    if not (isinstance(i, str) and ID_RE.fullmatch(i)): return None
    if not (isinstance(nama, str) and 1 <= len(nama) <= 100): return None
    if not (isinstance(fname, str) and len(fname) <= 255): return None
    if b64len(d.get('iv'), 12, 12, 12) is None: return None
    n = b64len(d.get('ct'), 16, MAX_FILE + 16)
    if n is None: return None
    return dict(v=1, id=i, nama=nama, fname=fname, iv=d['iv'], ct=d['ct']), n
class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype='application/json', extra=None):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(b)))
        self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Security-Policy', CSP)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path in ('/', '/index.html'):
            return self.send(200, open('index.html', 'rb').read(), 'text/html; charset=utf-8')
        if self.path == '/shamir.js':
            return self.send(200, open('shamir.js', 'rb').read(), 'application/javascript')
        m = re.fullmatch(r'/api/vaults/([0-9a-f]{32})/enc', self.path)
        if m:
            with db() as c: r = c.execute('select enc from vault where id=?', (m[1],)).fetchone()
            return self.send(200, r[0], 'application/json') if r else self.send(404, {'error': 'tidak ditemukan'})
        self.send(404, {'error': 'tidak ditemukan'})
    def do_POST(self):
        if self.path != '/api/vaults': return self.send(404, {'error': 'tidak ditemukan'})
        try: n = int(self.headers.get('Content-Length', ''))
        except ValueError: return self.send(411, {'error': 'Content-Length wajib'})
        if n < 0: return self.send(400, {'error': 'permintaan tidak valid'})
        if n > MAX_BODY: return self.send(413, {'error': 'terlalu besar'}, extra={'Connection': 'close'})
        try: hasil = validasi(json.loads(self.rfile.read(n)))
        except (ValueError, UnicodeDecodeError): hasil = None
        if not hasil: return self.send(400, {'error': 'berkas tidak valid'})
        d, size = hasil
        with db() as c:
            try: c.execute('insert into vault(id,nama,size,enc) values(?,?,?,?)', (d['id'], d['nama'], size, json.dumps(d).encode()))
            except sqlite3.IntegrityError: return self.send(409, {'error': 'id sudah ada'})
        self.send(201, {'id': d['id']})
    def _no(self): self.send(405, {'error': 'metode tidak diizinkan'}, extra={'Allow': 'GET, POST'})
    do_PUT = do_DELETE = do_PATCH = _no
    def log_message(self, *a): pass
if __name__ == '__main__':
    print('BrankasKita di http://localhost:8000'); ThreadingHTTPServer(('127.0.0.1', 8000), H).serve_forever()
