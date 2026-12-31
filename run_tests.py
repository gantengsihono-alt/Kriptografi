"""Uji terstruktur BrankasKita. Pakai: python3 run_tests.py <folder_aplikasi> <ID_LEN> <keluaran.json>
Server dijalankan otomatis dengan database sementara. Hanya data uji."""
import sys, os, json, time, base64, sqlite3, subprocess, http.client, itertools, secrets, re, signal
from playwright.sync_api import sync_playwright
APP, IDLEN, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
DB = '/tmp/uji_brankas.db'; PORT = 8000
for f in (DB,):
    if os.path.exists(f): os.remove(f)
srv = subprocess.Popen([sys.executable, 'server.py'], cwd=APP, env={**os.environ, 'BK_DB': DB}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.2)
R = []
def rec(i, desc, exp, act, ok): R.append(dict(id=i, skenario=desc, harapan=exp, aktual=str(act)[:110], lulus=bool(ok)))
def http_(method, path, body=None, headers=None):
    c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=15)
    try:
        c.request(method, path, body=body, headers=headers or {}); r = c.getresponse(); d = r.read(); return r.status, dict(r.getheaders()), d
    except Exception as e: return 'ERR', {}, str(e).encode()
    finally: c.close()
def valid(id_=None, **kw):
    d = dict(v=1, id=id_ or secrets.token_hex(IDLEN // 2), nama='uji', fname='a.txt', iv=base64.b64encode(os.urandom(12)).decode(), ct=base64.b64encode(os.urandom(48)).decode()); d.update(kw); return d
post = lambda d: http_('POST', '/api/vaults', json.dumps(d).encode() if not isinstance(d, bytes) else d, {'Content-Type': 'application/json'})
# ---------- API ----------
v0 = valid(); s, h, _ = post(v0); rec('A0', 'Simpan brankas valid', '201', s, s == 201)
s, _, _ = post(b'{bukan json'); rec('A1', 'POST JSON rusak', '400', s, s == 400)
d = valid(); del d['ct']; s, _, _ = post(d); rec('A2', 'POST tanpa field ct', '400', s, s == 400)
s, _, _ = post(valid(iv='!!!bukan-base64!!!')); rec('A3', 'POST iv bukan base64', '400', s, s == 400)
s, _, _ = post(valid(iv=base64.b64encode(os.urandom(5)).decode())); rec('A4', 'POST iv bukan 12 byte', '400', s, s == 400)
s, _, _ = post(valid(ct=base64.b64encode(os.urandom(3)).decode())); rec('A5', 'POST ct lebih pendek dari tag GCM (16 byte)', '400', s, s == 400)
s, _, _ = post(valid(id_='zz' * (IDLEN // 2))); rec('A6', 'POST id bukan heksadesimal', '400', s, s == 400)
s, _, _ = post(v0); rec('A7', 'POST id duplikat', '409', s, s == 409)
s, _, _ = post(valid(nama='x' * 300)); rec('A8', 'POST nama 300 karakter', '400', s, s == 400)
s, _, _ = http_('POST', '/api/vaults', b'x' * (16 * 1024 * 1024), {'Content-Type': 'application/json'}); rec('A9', 'POST badan 16 MB', '413 (atau koneksi ditolak)', s, s in (413, 'ERR'))
s, _, _ = http_('GET', '/api/vaults/' + '0' * IDLEN + '/enc'); rec('A10', 'GET id tidak ada', '404', s, s == 404)
s, _, b = http_('GET', '/api/vaults'); rec('A11', 'GET daftar semua brankas tanpa hak akses', 'tidak 200 (daftar tidak boleh terbuka)', s, s != 200)
for p in ('/../server.py', '/%2e%2e/server.py', '/server.py'):
    s, _, b = http_('GET', p); rec('A12', 'GET ' + p + ' (path traversal / berkas sumber)', '404, kode sumber tidak bocor', s, s == 404 and b'BK_DB' not in b)
for m in ('PUT', 'DELETE'):
    s, _, _ = http_(m, '/api/vaults/' + v0['id'] + '/enc'); s2, _, _ = http_('GET', '/api/vaults/' + v0['id'] + '/enc'); rec('A13', m + ' pada brankas tersimpan', 'bukan 2xx; data tetap ada', f'{s}; GET={s2}', s not in (200, 201, 204) and s2 == 200)
s, h, _ = http_('GET', '/api/vaults/' + v0['id'] + '/enc'); rec('A14', 'Header keamanan (nosniff, no-store) pada unduhan', 'ada', {k: v for k, v in h.items() if k.lower() in ('x-content-type-options', 'cache-control')}, h.get('X-Content-Type-Options') == 'nosniff' and 'no-store' in h.get('Cache-Control', ''))
# ---------- UI ----------
orig = b'DATA UJI: kode pemulihan contoh ABC-123 (bukan kredensial asli)\n'
os.makedirs('/tmp/uji', exist_ok=True); open('/tmp/uji/data.txt', 'wb').write(orig)
def tamper(vid, fn):
    c = sqlite3.connect(DB); m = json.loads(c.execute('select enc from vault where id=?', (vid,)).fetchone()[0]); fn(m)
    c.execute('update vault set enc=? where id=?', (json.dumps(m).encode(), vid)); c.commit(); c.close()
with sync_playwright() as p:
    br = p.chromium.launch(); ctx = br.new_context(accept_downloads=True, viewport={'width': 900, 'height': 700}); pg = ctx.new_page()
    errs = []; pg.on('pageerror', lambda e: errs.append(str(e))); pg.on('dialog', lambda d: (errs.append('DIALOG ' + d.message), d.dismiss()))
    def tunggu(fn, detik):
        t0 = time.time()
        while time.time() - t0 < detik:
            if pg.evaluate(fn): return True
            time.sleep(0.1)
        return False
    def buat(path='/tmp/uji/data.txt', nama='Brankas uji', buf=None):
        pg.goto(f'http://127.0.0.1:{PORT}/'); pg.click('[data-p=buat]'); pg.fill('#nama', nama)
        pg.set_input_files('#fileIn', path if buf is None else dict(name='f.bin', mimeType='application/octet-stream', buffer=buf))
        pg.click('#btnBuat'); tunggu("() => !!(document.querySelector('#shares .share')||document.querySelector('#errBuat').textContent)", 20)
        if not pg.locator('#shares .share').count(): return None, pg.inner_text('#errBuat')
        sh = pg.locator('#shares code').all_inner_texts(); return sh, sh[0].split('-')[1]
    def buka(lines, vid=None):
        pg.click('[data-p=buka]'); pg.wait_for_timeout(250)
        if pg.locator('#vsel').count(): pg.select_option('#vsel', vid)
        pg.fill('#bagian', '\n'.join(lines)); pg.dispatch_event('#bagian', 'input'); pg.click('#btnBuka')
        if not tunggu("() => document.querySelector('#res').textContent.trim().length>0", 8): return 'TIMEOUT', None
        t = pg.inner_text('#res')
        if pg.locator('#dlOut').count():
            with pg.expect_download() as d: pg.click('#dlOut')
            d.value.save_as('/tmp/uji/out.bin'); return t, open('/tmp/uji/out.bin', 'rb').read()
        return t, None
    sh, vid = buat(); rec('U0', 'Buat brankas dari berkas uji', '5 bagian kunci', len(sh) if sh else vid, sh and len(sh) == 5 and len(vid) == IDLEN)
    okc = 0
    for c in itertools.combinations(range(5), 3):
        t, data = buka([sh[i] for i in c], vid); okc += (data == orig)
    rec('U1', 'Pulihkan dengan 10 kombinasi 3 dari 5 bagian', '10 identik', f'{okc} identik', okc == 10)
    t, data = buka(sh, vid); rec('U2', 'Pulihkan dengan 5 bagian', 'berhasil, identik', t[:40], data == orig)
    t, data = buka(sh[:2], vid); rec('U3', 'Hanya 2 bagian', 'ditolak dengan pesan jelas', t, data is None and 'minimal 3' in t.lower())
    t, data = buka([sh[0], sh[1], sh[2][:-6] + ('AAAAAA' if not sh[2].endswith('AAAAAA') else 'BBBBBB')], vid); rec('U4', '3 bagian, satu bagian diubah (kunci salah)', 'ditolak, tidak ada berkas', t, data is None and 'gagal' in t.lower())
    sh2, vid2 = buat(nama='Brankas lain'); t, data = buka([sh[0], sh[1], sh2[2]], vid); rec('U5', 'Bagian dari brankas lain dicampur', 'ditolak dengan pesan jelas', t, data is None and 'brankas lain' in t.lower())
    t, data = buka([sh[0], sh[0], sh[1]], vid); rec('U6', 'Bagian yang sama ditempel dua kali + 1 bagian lain', 'ditolak (hanya 2 bagian berbeda)', t, data is None and 'minimal 3' in t.lower())
    t, data = buka(['halo dunia', 'BK1-xx', '123'], vid); rec('U7', 'Format bagian kunci ngawur', 'ditolak dengan pesan format', t, data is None and ('format' in t.lower() or 'minimal' in t.lower()))
    t, data = buka([''], vid); rec('U8', 'Kolom bagian kunci kosong', 'ditolak', t, data is None and t != 'TIMEOUT')
    bad = sh[3][:-6] + ('AAAAAA' if not sh[3].endswith('AAAAAA') else 'BBBBBB')
    t, data = buka([sh[0], sh[1], sh[2], bad], vid); rec('U9', '4 bagian: 3 benar + 1 rusak', 'berhasil memakai 3 bagian yang benar', t[:60], data == orig)
    sh3, vid3 = buat(buf=b''); t, data = buka(sh3[:3], vid3); rec('U10', 'Berkas kosong (0 byte)', 'berhasil, identik (kosong)', t[:40], data == b'')
    r_, e_ = buat(buf=os.urandom(10 * 1024 * 1024 + 1)); rec('U11', 'Berkas 10 MB + 1 byte', 'ditolak di klien', e_, r_ is None and '10 MB' in e_)
    sh4, vid4 = buat(buf=os.urandom(10 * 1024 * 1024)); rec('U12', 'Berkas tepat 10 MB', 'berhasil dibuat', 'dibuat' if sh4 else e_, sh4 is not None)
    if sh4: t, data = buka(sh4[:3], vid4)
    rec('U13', 'Berkas 10 MB dipulihkan', 'berhasil, ukuran sama', t[:30] + ' ' + str(len(data or b'')), data is not None and len(data) == 10 * 1024 * 1024)
    for i, (nm, fn) in enumerate([('ciphertext diubah', lambda m: m.update(ct=base64.b64encode(bytes([x ^ 1 if j == 5 else x for j, x in enumerate(base64.b64decode(m['ct']))])).decode())),
                                  ('nama brankas diubah (AAD)', lambda m: m.update(nama='diubah')), ('nonce diubah', lambda m: m.update(iv=base64.b64encode(os.urandom(12)).decode())),
                                  ('ciphertext dipotong', lambda m: m.update(ct=base64.b64encode(base64.b64decode(m['ct'])[:-3]).decode()))]):
        s_, v_ = buat(nama='tamper' + str(i)); tamper(v_, fn); t, data = buka(s_[:3], v_); rec('U14' + 'abcd'[i], 'Data di database diubah: ' + nm, 'dekripsi ditolak', t, data is None and 'gagal' in t.lower())
    s_, v_ = buat(nama='x'); blob = sqlite3.connect(DB).execute('select group_concat(enc) from vault').fetchone()[0]; db_raw = open(DB, 'rb').read()
    leak = any(x.split('-')[2].encode() in db_raw for x in s_); rec('U15', 'Server/DB tidak menyimpan bagian kunci', 'tidak ada bagian kunci di database', 'bocor' if leak else 'tidak ada', not leak)
    ncheck = '<img src=x onerror="window.__xss=1">'; s_, v_ = buat(nama=ncheck); t, data = buka(s_[:3], v_); pg.wait_for_timeout(300)
    rec('U16', 'Nama brankas berisi HTML/skrip', 'tampil sebagai teks, tidak dieksekusi', 'xss=' + str(pg.evaluate('window.__xss')), pg.evaluate('window.__xss') is None and data == orig)
    srv.terminate(); srv.wait(); time.sleep(0.5)
    pg.click('[data-p=buka]'); pg.fill('#bagian', '\n'.join(sh[:3])); pg.click('#btnBuka'); pg.wait_for_timeout(800)
    t = pg.inner_text('#res'); rec('U17', 'Server mati saat membuka brankas', 'pesan "server tidak dapat dihubungi"', t, 'server' in t.lower() and 'hubungi' in t.lower())
    rec('U18', 'Tidak ada galat JavaScript tak tertangani / dialog', 'kosong', errs[:3], not errs)
    br.close()
json.dump(R, open(OUT, 'w'), ensure_ascii=False, indent=1)
for r in R: print(('LULUS ' if r['lulus'] else 'GAGAL ') + r['id'].ljust(5) + r['skenario'][:62].ljust(63) + '| ' + r['aktual'][:60])
print(sum(r['lulus'] for r in R), '/', len(R))
