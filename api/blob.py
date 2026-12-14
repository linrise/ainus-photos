#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GET /api/blob?id=<photo id>&k=full|thumb — encrypted picture bytes.

Nothing is decrypted here: the browser gets exactly the sealed blob from the
private-ish storage path and opens it with the master key it already holds.
Serving it through the function keeps a freshly uploaded photo visible at once,
without waiting for a static deployment to catch up.
"""

import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _lib import (  # noqa: E402
    STORE, fail, request_params, require_passcode, send_bytes,
)


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        try:
            _, params = request_params(self)
            require_passcode(self, params)
            pid = (params.get("id") or "").strip()
            kind = (params.get("k") or "full").strip().lower()
            if not pid or any(ch in pid for ch in "/\\?%"):
                raise ValueError("bad photo id")
            folder = "thumbs" if kind in ("thumb", "thumbs", "t") else "photos"
            if kind == "path" and params.get("p"):
                path = params["p"]
                if not (path.startswith("photos/") or path.startswith("thumbs/")):
                    raise ValueError("bad path")
            else:
                path = "%s/%s.enc" % (folder, pid)
            blob = STORE.get_bytes(path)
            if blob is None:
                send_bytes(self, 404, b"", "text/plain")
                return
            send_bytes(self, 200, blob)
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def log_message(self, *args):
        return
