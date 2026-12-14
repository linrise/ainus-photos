#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AINUS Photos — encrypt photos and publish them to a public GitHub Pages gallery.

The site (index.html) is served from a PUBLIC repository, so nothing may be
readable there by itself. Every payload file is AES-256-GCM sealed:

    bytes = b"AINUSENC1" + iv(12) + ciphertext + tag(16)
    AAD   = the file's logical name: "mk" | "manifest" | "photo:<id>" | "thumb:<id>"

    crypto.json   {v, kdf, iterations, salt(b64), check}   -- public
                  check = SHA-256(KEK) in hex, so a passcode can be tested
                  without publishing the passcode itself.
    key.enc       master key (32 random bytes), sealed with KEK (AAD "mk")
    manifest.enc  JSON index of all photos, sealed with the master key
    photos/<id>.enc, thumbs/<id>.enc   image bytes, sealed with the master key

    KEK = PBKDF2-HMAC-SHA256(passcode, salt, iterations, dkLen=32)

Because photos are sealed with the master key and only the wrapped master key
depends on the passcode, changing the passcode (`--set-password`) rewrites two
small files and never re-encrypts the images.

Usage
-----
    python3 upload.py --init --password 850927
    python3 upload.py --file ./IMG_0421.jpg --model "FLUX.1 dev" --prompt "새벽 안개 낀 산"
    python3 upload.py --dir ./out --model "SDXL" --prompt "겨울 숲"
    python3 upload.py --list
    python3 upload.py --delete 20261214-183012-a1b2c3
    python3 upload.py --set-password

The passcode is read from --password, then $AINUS_PHOTOS_PASSWORD, then
~/.ainus-photos/passcode. It is never stored inside this repository.

GitHub access uses $GH_TOKEN / $GITHUB_TOKEN, or the `gh` CLI when it is
already signed in (`gh auth login`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta

DEFAULT_REPO = "linrise/ainus-photos"
DEFAULT_BRANCH = "main"
ITERATIONS = 600_000
MAGIC = b"AINUSENC1"
KST = timezone(timedelta(hours=9))
PASSFILE = os.path.expanduser("~/.ainus-photos/passcode")


# --------------------------------------------------------------------------- #
# crypto backend (cryptography, then pycryptodome)
# --------------------------------------------------------------------------- #
def _install_hint():
    print(
        "\n!! AES-GCM backend missing.\n"
        "   pip3 install cryptography      (recommended)\n"
        "   or: pip3 install pycryptodome\n",
        file=sys.stderr,
    )


def ensure_backend(allow_install=True):
    global _aead_encrypt, _aead_decrypt, _pbkdf2
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives import hashes

        def _aead_encrypt(key, iv, pt, aad):
            return AESGCM(key).encrypt(iv, pt, aad)

        def _aead_decrypt(key, iv, ct, aad):
            return AESGCM(key).decrypt(iv, ct, aad)

        def _pbkdf2(pw, salt, iterations):
            return PBKDF2HMAC(
                algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations
            ).derive(pw)

        return "cryptography"
    except ImportError:
        pass
    try:
        from Crypto.Cipher import AES
        from Crypto.Protocol.KDF import PBKDF2 as _c_pbkdf2

        def _aead_encrypt(key, iv, pt, aad):
            c = AES.new(key, AES.MODE_GCM, nonce=iv)
            c.update(aad)
            ct, tag = c.encrypt_and_digest(pt)
            return ct + tag

        def _aead_decrypt(key, iv, ct, aad):
            c = AES.new(key, AES.MODE_GCM, nonce=iv)
            c.update(aad)
            return c.decrypt_and_verify(ct[:-16], ct[-16:])

        def _pbkdf2(pw, salt, iterations):
            return _c_pbkdf2(pw, salt, dkLen=32, count=iterations)

        return "pycryptodome"
    except ImportError:
        pass

    if allow_install:
        print("* installing 'cryptography' (one time)…", file=sys.stderr)
        for cmd in (
            [sys.executable, "-m", "pip", "install", "--user", "-q", "cryptography"],
            [sys.executable, "-m", "pip", "install", "-q", "--break-system-packages", "cryptography"],
        ):
            try:
                subprocess.run(cmd, check=True, timeout=180)
                return ensure_backend(allow_install=False)
            except Exception:
                continue
    _install_hint()
    raise SystemExit(2)


# --------------------------------------------------------------------------- #
# sealed blob helpers
# --------------------------------------------------------------------------- #
def seal(key: bytes, plaintext: bytes, aad: str) -> bytes:
    iv = secrets.token_bytes(12)
    return MAGIC + iv + _aead_encrypt(key, iv, plaintext, aad.encode())


def unseal(key: bytes, blob: bytes, aad: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("not an AINUSENC1 blob (was it encrypted with another tool?)")
    iv, ct = blob[len(MAGIC): len(MAGIC) + 12], blob[len(MAGIC) + 12:]
    return _aead_decrypt(key, iv, ct, aad.encode())


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


# --------------------------------------------------------------------------- #
# GitHub contents API — token (urllib) or gh CLI
# --------------------------------------------------------------------------- #
class GitHub:
    def __init__(self, repo: str, branch: str = DEFAULT_BRANCH):
        self.repo = repo
        self.branch = branch
        self.token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        self.use_gh = not self.token
        if self.token and not self._token_ok():
            print("! $GH_TOKEN was rejected (401) — falling back to the gh CLI", file=sys.stderr)
            self.token, self.use_gh = "", True
        if self.use_gh and not _has_gh():
            raise SystemExit(
                "GitHub access needs either a valid $GH_TOKEN or the gh CLI (`gh auth login`)."
            )

    def _token_ok(self) -> bool:
        req = urllib.request.Request(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {self.token}", "User-Agent": "ainus-photos-upload"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status == 200
        except Exception:
            return False

    # -- low level ---------------------------------------------------------- #
    # Binary never travels through the CLI: the contents API is queried as JSON
    # and every payload is base64 here, so no byte can be re-encoded on the way.
    def _api(self, method: str, path: str, body=None) -> tuple[int, bytes]:
        if self.use_gh:
            cmd = ["gh", "api", "-X", method, f"repos/{self.repo}/{path}"]
            if body is not None:
                cmd += ["--input", "-"]
            try:
                proc = subprocess.run(
                    cmd,
                    input=json.dumps(body).encode() if body is not None else None,
                    capture_output=True,
                )
            except FileNotFoundError:
                raise SystemExit("gh CLI not found.")
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", "replace")
                if "HTTP 404" in err or "Not Found" in err:
                    return 404, b""
                raise SystemExit(f"gh api failed ({method} {path}):\n{err.strip()}")
            return 200, proc.stdout

        url = f"https://api.github.com/repos/{self.repo}/{path}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ainus-photos-upload",
        }
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return 404, b""
            raise SystemExit(f"GitHub API error {exc.code} on {method} {path}: {exc.read()[:300]!r}")

    def _meta(self, path: str):
        code, raw = self._api("GET", f"contents/{urllib.parse.quote(path)}")
        if code != 200 or not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return None

    # -- files -------------------------------------------------------------- #
    def get(self, path: str) -> tuple[bytes | None, str | None]:
        """Return (bytes, sha); (None, None) when the file does not exist."""
        meta = self._meta(path)
        if meta is None:
            return None, None
        sha = meta.get("sha")
        # The contents endpoint re-encodes bytes it considers text, so the payload
        # always comes from the blob endpoint, which is byte exact.
        if sha:
            code, raw = self._api("GET", f"git/blobs/{sha}")
            if code == 200:
                try:
                    content = (json.loads(raw.decode("utf-8", "replace")).get("content") or "").strip()
                    if content:
                        return base64.b64decode(content), sha
                except Exception:
                    pass
        content = (meta.get("content") or "").strip()
        return (base64.b64decode(content) if content else b""), sha

    def sha(self, path: str) -> str | None:
        meta = self._meta(path)
        return meta.get("sha") if meta else None

    def put(self, path: str, data: bytes, message: str) -> dict:
        sha = self.sha(path)
        body = {
            "message": message,
            "content": b64e(data),
            "branch": self.branch,
        }
        if sha:
            body["sha"] = sha
        code, raw = self._api("PUT", f"contents/{urllib.parse.quote(path)}", body=body)
        return json.loads(raw.decode("utf-8", "replace")) if raw else {}

    def delete(self, path: str, message: str) -> None:
        sha = self.sha(path)
        if not sha:
            return
        self._api(
            "DELETE",
            f"contents/{urllib.parse.quote(path)}",
            body={"message": message, "sha": sha, "branch": self.branch},
        )


def _has_gh() -> bool:
    import shutil

    if not shutil.which("gh"):
        return False
    try:
        proc = subprocess.run(["gh", "auth", "status"], capture_output=True, timeout=20)
    except Exception:
        return True  # the binary exists; let the first real call report auth problems
    return proc.returncode == 0 or proc.stdout is not None


# --------------------------------------------------------------------------- #
# gallery state
# --------------------------------------------------------------------------- #
def get_passcode(cli_value: str | None) -> str:
    pw = cli_value or os.environ.get("AINUS_PHOTOS_PASSWORD")
    if not pw and os.path.exists(PASSFILE):
        pw = open(PASSFILE, encoding="utf-8").read().strip()
    if not pw:
        raise SystemExit(
            "Passcode required: --password <code>, $AINUS_PHOTOS_PASSWORD, "
            f"or a file at {PASSFILE}\n"
            "(It is deliberately not stored in this public repository.)"
        )
    return pw


def derive_kek(pw: str, salt: bytes, iterations: int) -> bytes:
    return _pbkdf2(pw.encode(), salt, iterations)


def load_crypto(gh: GitHub) -> dict:
    raw, _ = gh.get("crypto.json")
    if not raw:
        raise SystemExit("crypto.json not found in the repository — run --init first.")
    return json.loads(raw)


def unlock(gh: GitHub, pw: str) -> tuple[bytes, dict]:
    """Verify the passcode and return (master_key, crypto_meta)."""
    meta = load_crypto(gh)
    kek = derive_kek(pw, b64d(meta["salt"]), int(meta["iterations"]))
    check = hashlib.sha256(kek).hexdigest()
    if check != meta["check"]:
        raise SystemExit("Wrong passcode (does not match crypto.json check).")
    blob, _ = gh.get(meta.get("keyFile", "key.enc"))
    if not blob:
        raise SystemExit("key.enc not found in the repository.")
    return unseal(kek, blob, "mk"), meta


def read_manifest(gh: GitHub, mk: bytes) -> dict:
    blob, _ = gh.get("manifest.enc")
    if not blob:
        return {"version": MAJOR_MANIFEST, "updated": now_iso(), "items": []}
    return json.loads(unseal(mk, blob, "manifest").decode())


MAJOR_MANIFEST = 1


def write_manifest(gh: GitHub, mk: bytes, manifest: dict) -> None:
    manifest["version"] = MAJOR_MANIFEST
    manifest["updated"] = now_iso()
    manifest["items"].sort(key=lambda it: it.get("date", ""), reverse=True)
    blob = seal(mk, json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode(), "manifest")
    gh.put("manifest.enc", blob, "manifest: %d photo(s)" % len(manifest["items"]))


def now_iso() -> str:
    return datetime.now(KST).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# image handling
# --------------------------------------------------------------------------- #
def _pil():
    try:
        from PIL import Image, ImageOps
        return Image, ImageOps
    except ImportError:
        return None, None


def register_heif():
    try:
        import pillow_heif

        pillow_heif.register_heif_opener()
        return True
    except ImportError:
        return False


SUPPORTED = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".heif", ".avif"}


def describe_image(path: str):
    """Return (bytes, mime, width, height, thumb_jpeg, exif_taken_at)."""
    Image, ImageOps = _pil()
    ext = os.path.splitext(path)[1].lower()
    raw = open(path, "rb").read()
    mime = {
        ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
        ".webp": "image/webp", ".gif": "image/gif", ".bmp": "image/bmp",
        ".tif": "image/tiff", ".tiff": "image/tiff", ".heic": "image/heic",
        ".heif": "image/heif", ".avif": "image/avif",
    }.get(ext, "application/octet-stream")

    taken = None
    if Image is None:
        return raw, mime, 0, 0, None, taken

    try:
        img = Image.open(io.BytesIO(raw))
        img.load()
    except Exception as exc:
        if ext in {".heic", ".heif"} and not register_heif():
            raise SystemExit(
                f"{path}: HEIC/HEIF needs a reader.  pip3 install pillow-heif\n"
                "  (or convert first:  sips -s format jpeg file.heic --out file.jpg)"
            )
        if ext in {".heic", ".heif"}:
            img = Image.open(io.BytesIO(raw))
            img.load()
        else:
            raise SystemExit(f"{path}: could not read image ({exc})")

    img = ImageOps.exif_transpose(img)
    try:
        exif = img.getexif()
        ifd = exif.get_ifd(0x8769) if hasattr(exif, "get_ifd") else {}
        stamp = ifd.get(36867) or exif.get(306)
        if stamp:
            taken = datetime.strptime(str(stamp)[:19], "%Y:%m:%d %H:%M:%S").replace(tzinfo=KST)
    except Exception:
        taken = None

    w, h = img.size
    # The stored picture: original bytes when the browser can show them directly,
    # otherwise a JPEG re-encode (HEIC, TIFF, …).
    if mime in {"image/jpeg", "image/png", "image/webp", "image/gif"} and ext != ".heic":
        stored, stored_mime = raw, mime
    else:
        buf = io.BytesIO()
        img.convert("RGB").save(buf, "JPEG", quality=92, optimize=True)
        stored, stored_mime = buf.getvalue(), "image/jpeg"

    # Grid thumbnail: square centre crop, small enough to decrypt on a phone.
    flat = img.convert("RGB") if img.mode not in ("RGB", "L") else img
    thumb_img = ImageOps.fit(flat, (400, 400), method=Image.Resampling.LANCZOS)
    tbuf = io.BytesIO()
    thumb_img.save(tbuf, "JPEG", quality=82, optimize=True, progressive=True)

    return stored, stored_mime, w, h, tbuf.getvalue(), taken


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #
def cmd_init(args, gh: GitHub) -> None:
    pw = get_passcode(args.password)
    meta_raw, _ = gh.get("crypto.json")
    if meta_raw and not args.force:
        raise SystemExit("crypto.json already exists (use --force to reset, which rewrites the master key).")
    if meta_raw and args.force:
        try:
            old_items = len(read_manifest(gh, unlock(gh, pw)[0])["items"])
        except SystemExit:
            old_items = 0
        if old_items:
            print(
                "!! --force issues a NEW master key: the %d photo(s) already in the repository\n"
                "   become permanently unreadable. Copy them out first if you need them." % old_items,
                file=sys.stderr,
            )
    salt = secrets.token_bytes(16)
    kek = derive_kek(pw, salt, ITERATIONS)
    mk = secrets.token_bytes(32)
    meta = {
        "v": 1,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": ITERATIONS,
        "salt": b64e(salt),
        "check": hashlib.sha256(kek).hexdigest(),
        "cipher": "AES-256-GCM",
        "keyFile": "key.enc",
        "note": "Public on purpose: the salt and a key check are safe to publish. "
                "The passcode is not in this repository.",
    }
    gh.put("crypto.json", (json.dumps(meta, indent=2) + "\n").encode(), "crypto: passcode salt + key check")
    gh.put("key.enc", seal(kek, mk, "mk"), "crypto: wrapped master key")
    write_manifest(gh, mk, read_manifest_raw_or_empty(gh, mk))
    gh.put(".nojekyll", b"", "pages: skip Jekyll")
    print("✓ initialised %s (passcode set, master key wrapped)" % gh.repo)


def read_manifest_raw_or_empty(gh: GitHub, mk: bytes) -> dict:
    blob, _ = gh.get("manifest.enc")
    if not blob:
        return {"version": MAJOR_MANIFEST, "updated": now_iso(), "items": []}
    try:
        return json.loads(unseal(mk, blob, "manifest").decode())
    except Exception:
        return {"version": MAJOR_MANIFEST, "updated": now_iso(), "items": []}


def cmd_set_password(args, gh: GitHub) -> None:
    old = get_passcode(args.password)
    mk, meta = unlock(gh, old)
    new = args.new_password or os.environ.get("AINUS_PHOTOS_NEW_PASSWORD")
    if not new:
        raise SystemExit("Give the new passcode: --new-password <code> (or $AINUS_PHOTOS_NEW_PASSWORD)")
    salt = secrets.token_bytes(16)
    kek = derive_kek(new, salt, ITERATIONS)
    meta.update({
        "salt": b64e(salt),
        "iterations": ITERATIONS,
        "check": hashlib.sha256(kek).hexdigest(),
    })
    gh.put("crypto.json", (json.dumps(meta, indent=2) + "\n").encode(), "crypto: passcode changed")
    gh.put("key.enc", seal(kek, mk, "mk"), "crypto: re-wrap master key")
    print("✓ passcode changed — photos were not re-encrypted.")


def cmd_add(args, gh: GitHub) -> None:
    pw = get_passcode(args.password)
    mk, _ = unlock(gh, pw)
    paths: list[str] = []
    if args.file:
        paths += [args.file]
    if args.dir:
        for root, _dirs, files in os.walk(args.dir):
            for name in sorted(files):
                if os.path.splitext(name)[1].lower() in SUPPORTED:
                    paths.append(os.path.join(root, name))
    if not paths:
        raise SystemExit("Nothing to add: pass --file or --dir.")

    manifest = read_manifest(gh, mk)
    by_hash = {it.get("hash"): it for it in manifest["items"] if it.get("hash")}

    added, skipped = 0, 0
    for path in paths:
        if not os.path.isfile(path):
            print("  ! missing: %s" % path, file=sys.stderr)
            continue
        data, mime, w, h, thumb, taken = describe_image(path)
        digest = hashlib.sha256(data).hexdigest()
        if digest in by_hash:
            print("  = already in gallery: %s" % os.path.basename(path))
            skipped += 1
            continue

        when = args.date or (taken.isoformat(timespec="seconds") if taken else
                             datetime.fromtimestamp(os.path.getmtime(path), KST).isoformat(timespec="seconds"))
        pid = "%s-%s" % (datetime.fromisoformat(when).strftime("%Y%m%d-%H%M%S"), secrets.token_hex(3))
        gh.put("photos/%s.enc" % pid, seal(mk, data, "photo:" + pid), "photo: %s" % os.path.basename(path))
        gh.put("thumbs/%s.enc" % pid, seal(mk, thumb, "thumb:" + pid), "thumb: %s" % os.path.basename(path))

        item = {
            "id": pid,
            "date": when,
            "w": w,
            "h": h,
            "mime": mime,
            "size": len(data),
            "hash": digest,
            "name": os.path.basename(path),
            "model": args.model or "",
            "prompt": args.prompt or "",
            "src": "photos/%s.enc" % pid,
            "thumb": "thumbs/%s.enc" % pid,
            "thumbW": 400,
            "thumbH": 400,
        }
        manifest["items"].append(item)
        by_hash[digest] = item
        added += 1
        print("  + %s  (%dx%d, %.1f KB)" % (pid, w, h, len(data) / 1024))

    if added:
        write_manifest(gh, mk, manifest)
    print("✓ %d added, %d skipped — %d photo(s) in gallery" % (added, skipped, len(manifest["items"])))


def cmd_list(args, gh: GitHub) -> None:
    pw = get_passcode(args.password)
    mk, _ = unlock(gh, pw)
    manifest = read_manifest(gh, mk)
    print("%-28s  %-20s  %-9s  %s" % ("id", "date", "size", "prompt"))
    for it in manifest["items"]:
        print("%-28s  %-20s  %8.1fK  %s" % (
            it["id"], it["date"][:19].replace("T", " "),
            it.get("size", 0) / 1024, (it.get("prompt") or "")[:40]))
    print("\n%d photo(s), manifest updated %s" % (len(manifest["items"]), manifest.get("updated")))


def cmd_delete(args, gh: GitHub) -> None:
    pw = get_passcode(args.password)
    mk, _ = unlock(gh, pw)
    manifest = read_manifest(gh, mk)
    keep = [it for it in manifest["items"] if it["id"] != args.delete]
    if len(keep) == len(manifest["items"]):
        raise SystemExit("No photo with id %s" % args.delete)
    gh.delete("photos/%s.enc" % args.delete, "delete photo %s" % args.delete)
    gh.delete("thumbs/%s.enc" % args.delete, "delete thumb %s" % args.delete)
    manifest["items"] = keep
    write_manifest(gh, mk, manifest)
    print("✓ deleted %s — %d left" % (args.delete, len(keep)))


# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Encrypt photos and publish them to a GitHub Pages gallery.")
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--branch", default=DEFAULT_BRANCH)
    ap.add_argument("--password", help="passcode (else $AINUS_PHOTOS_PASSWORD, else ~/.ainus-photos/passcode)")
    ap.add_argument("--file", help="one image to add")
    ap.add_argument("--dir", help="directory of images to add")
    ap.add_argument("--model", default="", help="model / camera label stored in metadata")
    ap.add_argument("--prompt", default="", help="prompt or caption stored in metadata")
    ap.add_argument("--date", help="override capture date, e.g. 2026-12-14T18:30:00+09:00")
    ap.add_argument("--init", action="store_true", help="create crypto.json + key.enc + manifest.enc")
    ap.add_argument("--force", action="store_true", help="with --init: overwrite existing keys")
    ap.add_argument("--set-password", action="store_true", help="re-wrap the master key under a new passcode")
    ap.add_argument("--new-password", help="new passcode for --set-password")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--delete", metavar="ID")
    args = ap.parse_args(argv)

    ensure_backend()
    gh = GitHub(args.repo, args.branch)

    if args.init:
        return cmd_init(args, gh) or 0
    if args.set_password:
        return cmd_set_password(args, gh) or 0
    if args.list:
        return cmd_list(args, gh) or 0
    if args.delete:
        return cmd_delete(args, gh) or 0
    return cmd_add(args, gh) or 0


if __name__ == "__main__":
    sys.exit(main())
