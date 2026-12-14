#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POST /api/auth — check a passcode against the server and the crypto files."""

import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _lib import (  # noqa: E402
    fail, master_key, parse_json, read_manifest, request_body, request_params,
    require_passcode, send_json,
)


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        try:
            _, params = request_params(self)
            body = parse_json(request_body(self))
            require_passcode(self, params, body)
            master_key()                      # proves the passcode opens key.enc
            manifest, _ = read_manifest()
            send_json(self, 200, {
                "ok": True,
                "count": len(manifest.get("items", [])),
                "updated": manifest.get("updated"),
            })
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def do_GET(self):
        send_json(self, 405, {"ok": False, "error": "method", "message": "POST only"})

    def log_message(self, *args):             # keep Vercel logs quiet
        return
