#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GET /api/manifest — the encrypted photo index, straight from the repository.

The browser decrypts it with the key it derived from the passcode.  Served by
the function (not as a static file) so it is never a stale deployment copy.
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
            blob = STORE.get_bytes("manifest.enc") or b""
            send_bytes(self, 200, blob)
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def log_message(self, *args):
        return
