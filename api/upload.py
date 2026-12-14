#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POST /api/upload — put one picture in the gallery.

Two ways in, both one request:

    # raw image bytes (what the web app sends)
    curl -X POST "https://gallery.ainus.dev/api/upload?name=IMG_0421.jpg&model=FLUX.1&prompt=새벽" \\
         -H "X-Gallery-Passcode: ******" \\
         -H "Content-Type: image/jpeg" --data-binary @IMG_0421.jpg

    # JSON with base64 (handy from a script)
    {"passcode":"…","name":"IMG_0421.jpg","model":"…","prompt":"…",
     "date":"2026-12-14T15:40:00+09:00","data":"<base64>"}

The server makes the 400×400 thumbnail, seals both blobs with the gallery's
master key, commits them to the repository and updates manifest.enc — so the
phone browser only needs the passcode.
"""

import base64
import hashlib
import os
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _lib import (  # noqa: E402
    KST, STORE, describe_image, fail, master_key, merge_metadata, parse_json,
    read_manifest, request_body, request_params, require_passcode, seal,
    send_json, stamp_id, update_manifest,
)

MAX_UPLOAD = 6 * 1024 * 1024


def _when(raw: str, fallback: datetime) -> datetime:
    if not raw:
        return fallback
    text = raw.strip().replace("Z", "+00:00")
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        value = None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y%m%d"):
            try:
                value = datetime.strptime(text[:19], fmt)
                break
            except ValueError:
                continue
        if value is None:
            return fallback
    return value if value.tzinfo else value.replace(tzinfo=KST)


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        try:
            _, params = request_params(self)
            body_raw = request_body(self)
            ctype = (self.headers.get("Content-Type") or "").lower()
            body = parse_json(body_raw) if ctype.startswith("application/json") else {}
            require_passcode(self, params, body)

            meta = merge_metadata(params, self.headers, str(body.get("name") or ""))
            if body.get("data"):
                try:
                    data = base64.b64decode(body["data"])
                except Exception:
                    raise ValueError("data is not valid base64")
                meta["model"] = meta["model"] or str(body.get("model") or "")
                meta["prompt"] = meta["prompt"] or str(body.get("prompt") or "")
                meta["date"] = meta["date"] or str(body.get("date") or "")
            else:
                data = body_raw
            if not data:
                raise ValueError("empty body — send the image bytes or a JSON 'data' field")
            if len(data) > MAX_UPLOAD:
                raise ValueError("image is larger than 6 MB; scale it down before uploading")

            stored, mime, width, height, thumb, taken = describe_image(data, meta["name"])
            digest = hashlib.sha256(stored).hexdigest()
            mk = master_key()

            manifest, _ = read_manifest()
            for item in manifest["items"]:
                if item.get("hash") == digest:
                    blob = STORE.get_bytes("manifest.enc") or b""
                    send_json(self, 200, {
                        "ok": True, "dup": True, "item": item,
                        "count": len(manifest["items"]),
                        "manifest": base64.b64encode(blob).decode(),
                    })
                    return

            stamp = _when(meta["date"], taken or datetime.now(KST))
            pid = stamp_id(stamp)
            STORE.put("photos/%s.enc" % pid, seal(mk, stored, "photo:" + pid),
                      "photo: %s" % meta["name"])
            STORE.put("thumbs/%s.enc" % pid, seal(mk, thumb, "thumb:" + pid),
                      "thumb: %s" % meta["name"])
            item = {
                "id": pid,
                "date": stamp.isoformat(timespec="seconds"),
                "w": width,
                "h": height,
                "mime": mime,
                "size": len(stored),
                "hash": digest,
                "name": meta["name"],
                "model": meta["model"],
                "prompt": meta["prompt"],
                "src": "photos/%s.enc" % pid,
                "thumb": "thumbs/%s.enc" % pid,
                "thumbW": 400,
                "thumbH": 400,
            }

            def change(current):
                current["items"].append(item)

            manifest, sealed = update_manifest(change)
            send_json(self, 200, {
                "ok": True,
                "dup": False,
                "item": item,
                "count": len(manifest["items"]),
                "manifest": base64.b64encode(sealed).decode(),
            })
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def log_message(self, *args):
        return
