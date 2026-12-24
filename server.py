"""Backend BrankasKita: menyimpan berkas TERENKRIPSI + metadata di SQLite.
Server tidak pernah menerima kunci atau bagian kunci."""
import json, sqlite3, os, re
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
DB = os.environ.get('BK_DB', 'brankas.db'); MAX = 15 * 1024 * 1024
def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute('create table if not exists vault(id text primary key, nama text, created text default current_timestamp, size int, enc blob)')
    return c
class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype='application/json'):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path in ('/', '/index.html'):
            return self.send(200, open('static/index.html','rb').read(), 'text/html; charset=utf-8')
        if self.path == '/shamir.js':
            return self.send(200, open('static/shamir.js','rb').read(), 'application/javascript')
        if self.path == '/api/vaults':
            with db() as c: r = [dict(x) for x in c.execute('select id,nama,created,size from vault order by created desc')]
            return self.send(200, r)
        m = re.fullmatch(r'/api/vaults/([0-9a-f]{8})/enc', self.path)
        if m:
            with db() as c: r = c.execute('select enc from vault where id=?', (m[1],)).fetchone()
            return self.send(200, r['enc'], 'application/octet-stream') if r else self.send(404, {'error': 'tidak ditemukan'})
        self.send(404, {'error': 'tidak ditemukan'})
    def do_POST(self):
        if self.path != '/api/vaults': return self.send(404, {'error': 'tidak ditemukan'})
        n = int(self.headers.get('Content-Length', 0))
        if n > MAX: return self.send(413, {'error': 'terlalu besar'})
        try:
            d = json.loads(self.rfile.read(n)); assert re.fullmatch(r'[0-9a-f]{8}', d['id']) and d['v'] == 1 and d['nama'] and d['iv'] and d['ct']
        except Exception: return self.send(400, {'error': 'berkas tidak valid'})
        with db() as c:
            try: c.execute('insert into vault(id,nama,size,enc) values(?,?,?,?)', (d['id'], d['nama'][:100], len(d['ct']), json.dumps(d).encode()))
            except sqlite3.IntegrityError: return self.send(409, {'error': 'id sudah ada'})
        self.send(201, {'id': d['id']})
    def log_message(self, *a): pass
if __name__ == '__main__':
    print('BrankasKita di http://localhost:8000'); ThreadingHTTPServer(('127.0.0.1', 8000), H).serve_forever()
