#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared helpers for the AINUS Photos dynamic API (Vercel Serverless, Python).

The gallery's storage stays where it always was: encrypted blobs committed to
the public GitHub repository (linrise/ainus-photos).  The only thing that
changes is *who* talks to GitHub — the server, with its own token — so a phone
browser needs nothing but the passcode.

    bytes  = b"AINUSENC1" + iv(12) + ciphertext + tag(16)     AES-256-GCM
    AAD    = "mk" | "manifest" | "photo:<id>" | "thumb:<id>"
    KEK    = PBKDF2-HMAC-SHA256(passcode, crypto.json: salt, iterations)
    key.enc = AESGCM(KEK, master key)          (AAD "mk")
    manifest.enc, photos/<id>.enc, thumbs/<id>.enc = AESGCM(master key, ...)

Environment
-----------
    GALLERY_PASSCODE   the 6-digit passcode (required) — also unlocks the key
    GH_TOKEN           GitHub token with Contents: read & write on the repo
    GALLERY_REPO       default "linrise/ainus-photos"
    GALLERY_BRANCH     default "main"
    GALLERY_LOCAL_DIR  test only: use a local directory instead of GitHub
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

MAGIC = b"AINUSENC1"
KST = timezone(timedelta(hours=9))
API_ROOT = "https://api.github.com"
REPO = os.environ.get("GALLERY_REPO", "linrise/ainus-photos")
BRANCH = os.environ.get("GALLERY_BRANCH", "main")
PASSCODE = os.environ.get("GALLERY_PASSCODE", "")
GH_TOKEN = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
LOCAL_DIR = os.environ.get("GALLERY_LOCAL_DIR", "")
MAX_BODY = 8 * 1024 * 1024          # Vercel itself caps request bodies near 4.5 MB
UA = "ainus-photos-api/1.0"


class NotAuthorized(Exception):
    pass


class Conflict(Exception):
    pass


def now_iso() -> str:
    return datetime.now(KST).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# AES-256-GCM  (same wire format as upload.py and index.html)
# --------------------------------------------------------------------------- #
def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:  # pragma: no cover - Vercel installs requirements.txt
        from Crypto.Cipher import AES  # pycryptodome fallback

        class _Adapter:
            def __init__(self, key):
                self.key = key

            def encrypt(self, iv, pt, aad):
                c = AES.new(self.key, AES.MODE_GCM, nonce=iv)
                c.update(aad)
                ct, tag = c.encrypt_and_digest(pt)
                return ct + tag

            def decrypt(self, iv, ct, aad):
                c = AES.new(self.key, AES.MODE_GCM, nonce=iv)
                c.update(aad)
                return c.decrypt_and_verify(ct[:-16], ct[-16:])

        return _Adapter
    return AESGCM


def pbkdf2(pw: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, int(iterations), 32)


def seal(key: bytes, plaintext: bytes, aad: str) -> bytes:
    iv = secrets.token_bytes(12)
    ct = _aesgcm()(key).encrypt(iv, plaintext, aad.encode())
    return MAGIC + iv + ct


def unseal(key: bytes, blob: bytes, aad: str) -> bytes:
    if not blob or not blob.startswith(MAGIC):
        raise ValueError("not an AINUSENC1 blob")
    iv, ct = blob[len(MAGIC): len(MAGIC) + 12], blob[len(MAGIC) + 12:]
    return _aesgcm()(key).decrypt(iv, ct, aad.encode())


# --------------------------------------------------------------------------- #
# storage — GitHub Contents API, or a local directory for tests
# --------------------------------------------------------------------------- #
class Store:
    def __init__(self, repo: str = REPO, branch: str = BRANCH, token: str = GH_TOKEN):
        self.repo, self.branch, self.token = repo, branch, token
        self.local = LOCAL_DIR

    # -- local directory backend (tests / offline) -------------------------- #
    def _local_path(self, path: str) -> str:
        return os.path.join(self.local, path)

    # -- GitHub backend ----------------------------------------------------- #
    def _gh(self, method: str, path: str, body=None, accept="application/vnd.github+json"):
        if not self.token:
            raise RuntimeError("GH_TOKEN is not configured")
        url = "%s/repos/%s/%s" % (API_ROOT, self.repo, path)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self.token)
        req.add_header("Accept", accept)
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", UA)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 409, 422):
                return exc.code, exc.read()
            raise

    def get_bytes(self, path: str) -> bytes | None:
        data, _ = self.get_with_sha(path)
        return data

    def sha_of(self, path: str) -> str | None:
        """Git blob sha of a path at the branch head, or None when it is absent."""
        if self.local:
            full = self._local_path(path)
            if not os.path.exists(full):
                return None
            with open(full, "rb") as fh:
                return hashlib.sha1(fh.read()).hexdigest()
        status, raw = self._gh("GET", "git/trees/%s?recursive=1" % self.branch)
        if status != 200:
            raise RuntimeError("github tree: %s" % status)
        for entry in json.loads(raw).get("tree", []):
            if entry.get("path") == path and entry.get("type") == "blob":
                return entry.get("sha")
        return None

    def get_with_sha(self, path: str):
        """Return (bytes|None, sha|None).

        The Git blob API is used rather than the contents API: the contents API
        answers text files as a re-encoded string, which silently corrupts
        AES-GCM blobs (InvalidTag on the other side).
        """
        if self.local:
            full = self._local_path(path)
            if not os.path.exists(full):
                return None, None
            with open(full, "rb") as fh:
                data = fh.read()
            return data, hashlib.sha1(data).hexdigest()
        sha = self.sha_of(path)
        if not sha:
            return None, None
        status, raw = self._gh("GET", "git/blobs/%s" % sha)
        if status != 200:
            raise RuntimeError("github blob %s: %s" % (path, status))
        meta = json.loads(raw)
        content = meta.get("content") or ""
        if meta.get("encoding") == "base64":
            return base64.b64decode(content), sha
        return content.encode("utf-8"), sha

    def put(self, path: str, data: bytes, message: str, sha: str | None = None) -> None:
        if self.local:
            full = self._local_path(path)
            os.makedirs(os.path.dirname(full) or ".", exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(data)
            return
        if sha is None:
            sha = self.sha_of(path)
        body = {"message": message, "content": base64.b64encode(data).decode(),
                "branch": self.branch}
        if sha:
            body["sha"] = sha
        status, raw = self._gh("PUT", "contents/%s" % path, body)
        if status == 409:
            raise Conflict(path)
        if status not in (200, 201):
            raise RuntimeError("github write %s: %s %s" % (path, status, raw[:200]))

    def delete(self, path: str, message: str) -> None:
        if self.local:
            full = self._local_path(path)
            if os.path.exists(full):
                os.remove(full)
            return
        sha = self.sha_of(path)
        if not sha:
            return
        status, raw = self._gh("DELETE", "contents/%s" % path,
                               {"message": message, "sha": sha, "branch": self.branch})
        if status not in (200, 204):
            raise RuntimeError("github delete %s: %s %s" % (path, status, raw[:200]))

    # -- one commit for many files ----------------------------------------- #
    def _git_json(self, method: str, path: str, body=None) -> dict:
        status, raw = self._gh(method, path, body)
        if status not in (200, 201):
            raise RuntimeError("github %s %s: %s %s" % (method, path, status, raw[:200]))
        return json.loads(raw) if raw else {}

    def commit(self, puts: dict | None = None, deletes: list | None = None,
               message: str = "update", expect: dict | None = None,
               attempts: int = 3) -> str:
        """Write/remove many paths in ONE commit through the Git Data API.

        `expect` maps path -> blob sha that the caller read; the commit only goes
        through if the branch still holds exactly those blobs, so a concurrent
        upload or delete makes it retry instead of silently overwriting.
        Faster and race-free compared with one Contents-API call per file.
        """
        puts, deletes, expect = puts or {}, deletes or [], expect or {}
        if self.local:
            for path in deletes:
                full = self._local_path(path)
                if os.path.exists(full):
                    os.remove(full)
            for path, data in puts.items():
                full = self._local_path(path)
                os.makedirs(os.path.dirname(full) or ".", exist_ok=True)
                with open(full, "wb") as fh:
                    fh.write(data)
            return "local"
        if not self.token:
            raise RuntimeError("GH_TOKEN is not configured")
        for attempt in range(attempts):
            head = self._git_json("GET", "git/ref/heads/%s" % self.branch)
            parent = head["object"]["sha"]
            tree = self._git_json("GET", "git/commits/%s" % parent)["tree"]["sha"]
            # one recursive listing serves both the conflict check and the
            # "only delete blobs that are really there" filter (a tree entry with
            # sha:null for a path that does not exist makes GitHub reject the tree)
            listing = self._git_json("GET", "git/trees/%s?recursive=1" % tree).get("tree", [])
            now = {e.get("path"): e.get("sha") for e in listing if e.get("type") == "blob"}
            if expect:
                stale = [p for p, sha in expect.items() if now.get(p) != sha]
                if stale:
                    if attempt == attempts - 1:
                        raise Conflict(", ".join(stale))
                    time.sleep(0.5 * (attempt + 1))
                    continue
            entries = []
            for path, data in puts.items():
                blob = self._git_json("POST", "git/blobs",
                                      {"content": base64.b64encode(data).decode(),
                                       "encoding": "base64"})
                entries.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})
            for path in deletes:
                if path in now:
                    entries.append({"path": path, "mode": "100644", "type": "blob", "sha": None})
            if not entries:
                return parent
            new_tree = self._git_json("POST", "git/trees",
                                      {"base_tree": tree, "tree": entries})["sha"]
            new_commit = self._git_json("POST", "git/commits",
                                        {"message": message, "tree": new_tree,
                                         "parents": [parent]})["sha"]
            status, raw = self._gh("PATCH", "git/refs/heads/%s" % self.branch,
                                   {"sha": new_commit, "force": False})
            if status in (200, 201):
                return new_commit
            if status in (409, 422):
                if attempt == attempts - 1:
                    raise Conflict("heads/%s" % self.branch)
                time.sleep(0.5 * (attempt + 1))
                continue
            raise RuntimeError("github ref update: %s %s" % (status, raw[:200]))
        raise Conflict("heads/%s" % self.branch)


STORE = Store()


# --------------------------------------------------------------------------- #
# keys and manifest
# --------------------------------------------------------------------------- #
_MK_CACHE: dict[str, bytes] = {}


def master_key(store: Store | None = None) -> bytes:
    store = store or STORE
    if not PASSCODE:
        raise NotAuthorized("GALLERY_PASSCODE is not configured on the server")
    if PASSCODE in _MK_CACHE:
        return _MK_CACHE[PASSCODE]
    raw = store.get_bytes("crypto.json")
    if not raw:
        raise RuntimeError("crypto.json missing from the repository")
    meta = json.loads(raw)
    kek = pbkdf2(PASSCODE, base64.b64decode(meta["salt"]), int(meta["iterations"]))
    if hashlib.sha256(kek).hexdigest() != meta.get("check"):
        raise NotAuthorized("GALLERY_PASSCODE does not match crypto.json")
    blob = store.get_bytes(meta.get("keyFile", "key.enc"))
    if not blob:
        raise RuntimeError("key.enc missing from the repository")
    mk = unseal(kek, blob, "mk")
    _MK_CACHE[PASSCODE] = mk
    return mk


def read_manifest(store: Store | None = None):
    store = store or STORE
    mk = master_key(store)
    blob, sha = store.get_with_sha("manifest.enc")
    if not blob:
        return {"version": 1, "updated": now_iso(), "items": []}, None
    return json.loads(unseal(mk, blob, "manifest").decode()), sha


def manifest_bytes(manifest: dict, mk: bytes) -> bytes:
    manifest["version"] = 1
    manifest["updated"] = now_iso()
    manifest["items"].sort(key=lambda it: it.get("date", ""), reverse=True)
    return seal(mk, json.dumps(manifest, ensure_ascii=False,
                               separators=(",", ":")).encode(), "manifest")


def update_manifest(fn, store: Store | None = None, attempts: int = 3):
    """Read → change → write the manifest, retrying when the branch moved."""
    store = store or STORE
    mk = master_key(store)
    for attempt in range(attempts):
        manifest, sha = read_manifest(store)
        fn(manifest)
        blob = manifest_bytes(manifest, mk)
        try:
            store.put("manifest.enc", blob, "manifest: %d photo(s)" % len(manifest["items"]),
                      sha=sha)
            return manifest, blob
        except Conflict:
            if attempt == attempts - 1:
                raise
            time.sleep(0.6 * (attempt + 1))
    raise Conflict("manifest.enc")


# --------------------------------------------------------------------------- #
# images
# --------------------------------------------------------------------------- #
SUPPORTED = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff",
             ".heic", ".heif", ".avif"}
MIME_BY_EXT = {
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
    ".webp": "image/webp", ".gif": "image/gif", ".bmp": "image/bmp",
    ".tif": "image/tiff", ".tiff": "image/tiff", ".heic": "image/heic",
    ".heif": "image/heif", ".avif": "image/avif",
}


def _heif():
    try:
        import pillow_heif

        pillow_heif.register_heif_opener()
        return True
    except Exception:
        return False


def describe_image(data: bytes, filename: str):
    """Return (stored bytes, mime, width, height, thumb_jpeg|None, exif date|None)."""
    from PIL import Image, ImageOps

    ext = os.path.splitext(filename or "")[1].lower()
    mime = MIME_BY_EXT.get(ext, "application/octet-stream")
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        if ext in {".heic", ".heif"} and _heif():
            img = Image.open(io.BytesIO(data))
            img.load()
        else:
            raise ValueError("could not read the image (%s)" % ext)

    img = ImageOps.exif_transpose(img)
    taken = None
    try:
        exif = img.getexif()
        ifd = exif.get_ifd(0x8769) if hasattr(exif, "get_ifd") else {}
        stamp = ifd.get(36867) or exif.get(306)
        if stamp:
            taken = datetime.strptime(str(stamp)[:19], "%Y:%m:%d %H:%M:%S").replace(tzinfo=KST)
    except Exception:
        taken = None

    w, h = img.size
    if mime in {"image/jpeg", "image/png", "image/webp", "image/gif"} and ext != ".heic":
        stored, stored_mime = data, mime
    else:                                  # HEIC/TIFF/BMP/AVIF → JPEG the browser can show
        buf = io.BytesIO()
        img.convert("RGB").save(buf, "JPEG", quality=92, optimize=True)
        stored, stored_mime = buf.getvalue(), "image/jpeg"

    flat = img.convert("RGB") if img.mode not in ("RGB", "L") else img
    thumb_img = ImageOps.fit(flat, (400, 400), method=Image.Resampling.LANCZOS)
    tbuf = io.BytesIO()
    thumb_img.save(tbuf, "JPEG", quality=82, optimize=True, progressive=True)
    return stored, stored_mime, w, h, tbuf.getvalue(), taken


def stamp_id(when: datetime) -> str:
    return "%s-%s" % (when.strftime("%Y%m%d-%H%M%S"), secrets.token_hex(3))


# --------------------------------------------------------------------------- #
# HTTP plumbing for BaseHTTPRequestHandler functions
# --------------------------------------------------------------------------- #
def request_params(handler):
    url = urlparse(handler.path)
    return url.path, {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}


def request_body(handler) -> bytes:
    try:
        length = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        length = 0
    if length > MAX_BODY:
        raise ValueError("payload too large")
    return handler.rfile.read(length) if length else b""


def provided_passcode(handler, params=None, body=None) -> str:
    value = handler.headers.get("X-Gallery-Passcode") or ""
    if not value and params:
        value = params.get("passcode") or params.get("p") or ""
    if not value and isinstance(body, dict):
        value = body.get("passcode") or ""
    if not value:
        auth = handler.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            value = auth[7:]
    return value


def require_passcode(handler, params=None, body=None) -> None:
    given = provided_passcode(handler, params, body)
    if not PASSCODE:
        raise NotAuthorized("server passcode is not configured")
    if not given or not hmac.compare_digest(given, PASSCODE):
        raise NotAuthorized("wrong passcode")


def send_json(handler, code: int, payload: dict) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(raw)


def send_bytes(handler, code: int, data: bytes, content_type="application/octet-stream",
               cache="no-store") -> None:
    handler.send_response(code)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", cache)
    handler.end_headers()
    handler.wfile.write(data)


def fail(handler, exc: Exception) -> None:
    name = type(exc).__name__
    text = str(exc)[:280]
    if not text:
        text = name
    elif name not in text:
        text = "%s: %s" % (name, text)
    if isinstance(exc, NotAuthorized):
        send_json(handler, 401, {"ok": False, "error": "unauthorized", "message": text})
    elif isinstance(exc, ValueError):
        send_json(handler, 400, {"ok": False, "error": "bad-request", "message": text})
    else:
        send_json(handler, 500, {"ok": False, "error": "server", "message": text})
    try:
        import traceback
        traceback.print_exc()             # shows up in the Vercel function log
    except Exception:
        pass


def parse_json(raw: bytes) -> dict:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except Exception:
        raise ValueError("body is not JSON")
    if not isinstance(value, dict):
        raise ValueError("body must be a JSON object")
    return value


def merge_metadata(params: dict, headers, name: str = "") -> dict:
    def pick(header: str, key: str) -> str:
        return (headers.get(header) or params.get(key) or "").strip()

    filename = name or pick("X-Filename", "name") or "photo.jpg"
    return {
        "name": filename,
        "model": pick("X-Model", "model"),
        "prompt": pick("X-Prompt", "prompt"),
        "date": pick("X-Date", "date"),
    }


def meta_response(handler) -> None:
    """GET /api  — what this deployment is and how to call it."""
    send_json(handler, 200, {
        "ok": True,
        "service": "ainus-photos",
        "repo": REPO,
        "branch": BRANCH,
        "endpoints": {
            "POST /api/auth": {"passcode": "..."},
            "GET  /api/manifest": "encrypted photo index",
            "GET  /api/blob?id=<id>&k=full|thumb": "encrypted picture bytes",
            "POST /api/upload": "raw image body; ?name= &model= &prompt= &date=",
            "POST /api/delete": {"id": "..."},
            "POST /api/delete (many)": {"ids": ["...", "..."]},
            "POST /api/favorite": {"id": "...", "fav": True},
        },
    })
