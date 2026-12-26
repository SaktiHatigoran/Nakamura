#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Server web Nakamura Chess Academy + API Galeri (khusus admin).

Menjalankan situs (index.html) sekaligus menyediakan API galeri:
  GET    /api/photos          -> daftar foto galeri (publik, untuk ditampilkan)
  POST   /api/admin/login     -> {password} ... berhasil: cookie admin
  POST   /api/admin/logout    -> keluar mode admin
  GET    /api/admin/me        -> {admin: true/false}
  POST   /api/photos          -> unggah foto (WAJIB login admin) {title, cap, src}
  DELETE /api/photos/<id>     -> hapus foto (WAJIB login admin)

Foto tersimpan di folder uploads/ dan daftarnya di photos.json.
Hanya butuh Python 3 (tanpa library tambahan).

Jalankan:
  python3 server.py
  ADMIN_PASSWORD=xxxxx PORT=3000 python3 server.py

Password admin diatur lewat env ADMIN_PASSWORD
(default "nakamura2026" — SEGERA GANTI untuk pemakaian nyata).
"""

import base64
import hashlib
import hmac
import html
import json
import mimetypes
import os
import re
import secrets
import threading
import time
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote

ROOT = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(ROOT, "uploads")
DATA_FILE = os.path.join(ROOT, "photos.json")
PORT = int(os.environ.get("PORT", "8000"))
PASSWORD = os.environ.get("ADMIN_PASSWORD", "nakamura2026")
PW_HASH = hashlib.sha256(PASSWORD.encode()).hexdigest()
TOKENS = set()          # token admin yang sedang login (hilang saat server restart)
LOCK = threading.Lock()
MAX_BODY = 10 * 1024 * 1024     # 10 MB maksimum per request
MAX_IMAGE = 6 * 1024 * 1024     # 6 MB maksimum per foto (setelah decode)


# ---------------- penyimpanan metadata ----------------
def load_photos():
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def save_photos(photos):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(photos, f, ensure_ascii=False, indent=1)

# ---------------- teks situs yang bisa diedit admin ----------------
TEXTS_FILE = os.path.join(ROOT, "texts.json")
ALLOWED_TAGS = {"b", "i", "em", "strong", "span", "br", "a", "small", "sub", "sup", "u", "s", "ul", "ol", "li", "p", "div"}


class _Sanitizer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []

    def _attrs(self, attrs):
        parts = []
        for k, v in attrs:
            k = (k or "").lower()
            if k.startswith("on") or k in ("style", "srcdoc"):
                continue
            if k == "href" and (v or "").strip().lower().startswith("javascript:"):
                continue
            if k in ("href", "title", "class", "id", "target", "rel") and v is not None:
                parts.append(f'{k}="{html.escape(v, quote=True)}"')
        return (" " + " ".join(parts)) if parts else ""

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in ALLOWED_TAGS:
            self.out.append(f"<{tag}{self._attrs(attrs)}>")

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if tag in ALLOWED_TAGS:
            if tag == "br":
                self.out.append("<br>")
            else:
                self.out.append(f"<{tag}{self._attrs(attrs)}></{tag}>")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ALLOWED_TAGS and tag != "br":
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        self.out.append(html.escape(data))


def sanitize_html(value):
    parser = _Sanitizer()
    try:
        parser.feed(value or "")
        parser.close()
    except Exception:
        return html.escape(value or "")
    return "".join(parser.out).strip()


def load_editable_keys():
    try:
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
            src = f.read()
        return set(re.findall(r'data-edit="([^"]+)"', src))
    except Exception:
        return set()


EDITABLE_KEYS = load_editable_keys()


def load_texts():
    try:
        with open(TEXTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_texts_file(texts):
    with open(TEXTS_FILE, "w", encoding="utf-8") as f:
        json.dump(texts, f, ensure_ascii=False, indent=1)



# ---------------- validasi gambar dari base64 ----------------
def decode_image(src):
    """src = data URL dari browser. Kembalikan (bytes, ekstensi) atau (None, None)."""
    if not isinstance(src, str) or "," not in src:
        return None, None
    header, b64 = src.split(",", 1)
    if "base64" not in header:
        return None, None
    try:
        raw = base64.b64decode(b64, validate=False)
    except Exception:
        return None, None
    if not raw or len(raw) > MAX_IMAGE:
        return None, None
    if raw[:3] == b"\xff\xd8\xff":
        return raw, ".jpg"
    if raw[:4] == b"\x89PNG":
        return raw, ".png"
    if raw[:4] == b"GIF8":
        return raw, ".gif"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return raw, ".webp"
    return None, None


class Handler(BaseHTTPRequestHandler):
    # ---------------- util ----------------
    def send_json(self, code, obj, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > MAX_BODY:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def admin_token(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("nca_admin="):
                return part[len("nca_admin="):]
        return None

    def is_admin(self):
        t = self.admin_token()
        return bool(t and t in TOKENS)

    def log_message(self, fmt, *args):
        print(f"{self.client_address[0]} - {fmt % args}", flush=True)

    # ---------------- GET ----------------
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/photos":
            with LOCK:
                photos = load_photos()
            return self.send_json(200, photos)
        if path == "/api/admin/me":
            return self.send_json(200, {"admin": self.is_admin()})
        if path == "/api/texts":
            with LOCK:
                return self.send_json(200, load_texts())
        if path.startswith("/api/"):
            return self.send_json(404, {"error": "tidak ditemukan"})
        return self.serve_static(path)

    def serve_static(self, path):
        path = unquote(path)
        if path in ("/", ""):
            path = "/index.html"
        elif path == "/admin":
            path = "/admin.html"
        if path in ("/server.py", "/photos.json", "/texts.json"):
            return self.send_json(404, {"error": "tidak ditemukan"})
        full = os.path.normpath(os.path.join(ROOT, path.lstrip("/")))
        if not full.startswith(ROOT) or not os.path.isfile(full):
            return self.send_json(404, {"error": "tidak ditemukan"})
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        with open(full, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---------------- POST ----------------
    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/admin/login":
            body = self.read_json()
            if body is None:
                return self.send_json(413, {"error": "terlalu besar"})
            pw = str(body.get("password") or "")
            h = hashlib.sha256(pw.encode()).hexdigest()
            if hmac.compare_digest(h, PW_HASH):
                token = secrets.token_hex(32)
                TOKENS.add(token)
                cookie = f"nca_admin={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                return self.send_json(200, {"ok": True}, {"Set-Cookie": cookie})
            return self.send_json(401, {"error": "kata sandi salah"})
        if path == "/api/admin/logout":
            t = self.admin_token()
            if t in TOKENS:
                TOKENS.discard(t)
            return self.send_json(200, {"ok": True},
                                  {"Set-Cookie": "nca_admin=; Path=/; HttpOnly; Max-Age=0"})
        if path == "/api/texts":
            return self.save_texts_endpoint()
        if path == "/api/photos":
            return self.upload_photo()
        return self.send_json(404, {"error": "tidak ditemukan"})

    def upload_photo(self):
        if not self.is_admin():
            return self.send_json(401, {"error": "khusus admin"})
        body = self.read_json()
        if body is None:
            return self.send_json(413, {"error": "terlalu besar"})
        title = str(body.get("title") or "Kegiatan Akademi").strip()[:80]
        cap = str(body.get("cap") or "").strip()[:160]
        raw, ext = decode_image(body.get("src") or "")
        if raw is None:
            return self.send_json(400, {"error": "format gambar tidak dikenali"})
        pid = f"{int(time.time() * 1000)}-{secrets.token_hex(4)}"
        fname = pid + ext
        with open(os.path.join(UPLOAD_DIR, fname), "wb") as f:
            f.write(raw)
        photo = {"id": pid, "title": title, "cap": cap, "file": fname,
                 "ts": int(time.time() * 1000)}
        with LOCK:
            photos = load_photos()
            photos.insert(0, photo)
            save_photos(photos)
        return self.send_json(200, {"ok": True, "photo": photo})

    def save_texts_endpoint(self):
        if not self.is_admin():
            return self.send_json(401, {"error": "khusus admin"})
        body = self.read_json()
        if body is None:
            return self.send_json(413, {"error": "terlalu besar"})
        texts = body.get("texts") or {}
        if not isinstance(texts, dict):
            return self.send_json(400, {"error": "format tidak valid"})
        with LOCK:
            current = load_texts()
            for k, v in texts.items():
                if k not in EDITABLE_KEYS:
                    continue
                v = str(v or "")
                if len(v) > 3000:
                    v = v[:3000]
                clean = sanitize_html(v)
                if clean:
                    current[k] = clean
                else:
                    current.pop(k, None)
            save_texts_file(current)
        return self.send_json(200, {"ok": True, "texts": current})

    # ---------------- DELETE ----------------
    def do_DELETE(self):
        path = urlparse(self.path).path
        m = re.match(r"^/api/photos/([A-Za-z0-9-]+)$", path)
        if not m:
            return self.send_json(404, {"error": "tidak ditemukan"})
        if not self.is_admin():
            return self.send_json(401, {"error": "khusus admin"})
        pid = m.group(1)
        with LOCK:
            photos = load_photos()
            target = next((x for x in photos if x.get("id") == pid), None)
            if not target:
                return self.send_json(404, {"error": "foto tidak ditemukan"})
            photos = [x for x in photos if x.get("id") != pid]
            save_photos(photos)
        try:
            os.remove(os.path.join(UPLOAD_DIR, os.path.basename(target.get("file", ""))))
        except OSError:
            pass
        return self.send_json(200, {"ok": True})


def main():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    if not os.path.exists(DATA_FILE):
        save_photos([])
    if not os.path.exists(TEXTS_FILE):
        save_texts_file({})
    print("=" * 56)
    print(f"Server Nakamura Chess Academy: http://0.0.0.0:{PORT}/")
    if "ADMIN_PASSWORD" not in os.environ:
        print("PERINGATAN: password admin masih default 'nakamura2026'.")
        print("Ganti lewat:  ADMIN_PASSWORD=xxxxx python3 server.py")
    print("Folder foto: uploads/ | Metadata: photos.json")
    print("=" * 56, flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
