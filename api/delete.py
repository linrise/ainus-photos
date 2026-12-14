#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POST /api/delete — remove one picture (blobs + manifest entry).

    {"passcode":"…","id":"20261214-154000-c13e23"}

An upload that failed halfway can leave a blob without a manifest entry; posting
the id of such an orphan removes whatever exists and reports what was found.
"""

import base64
import json
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _lib import (  # noqa: E402
    STORE, fail, parse_json, read_manifest, request_body, request_params,
    require_passcode, send_json, update_manifest,
)


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        try:
            _, params = request_params(self)
            body = parse_json(request_body(self))
            require_passcode(self, params, body)
            pid = str(params.get("id") or body.get("id") or "").strip()
            if not pid or any(ch in pid for ch in "/\\?%"):
                raise ValueError("bad photo id")

            manifest, _ = read_manifest()
            known = any(item.get("id") == pid for item in manifest["items"])
            STORE.delete("thumbs/%s.enc" % pid, "delete thumb %s" % pid)
            STORE.delete("photos/%s.enc" % pid, "delete photo %s" % pid)

            def change(current):
                current["items"] = [i for i in current["items"] if i.get("id") != pid]

            manifest, sealed = update_manifest(change)
            send_json(self, 200, {
                "ok": True,
                "deleted": pid,
                "known": known,
                "count": len(manifest["items"]),
                "manifest": base64.b64encode(sealed).decode(),
            })
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def log_message(self, *args):
        return
