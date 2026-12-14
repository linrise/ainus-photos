#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POST /api/favorite — star or unstar a photo, stored in the manifest so it
follows the account instead of one browser's localStorage.

    {"passcode":"…","id":"20261214-154000-c13e23","fav":true}
"""

import base64
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _lib import (  # noqa: E402
    fail, parse_json, read_manifest, request_body, request_params,
    require_passcode, send_json, update_manifest,
)


def _truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        try:
            _, params = request_params(self)
            body = parse_json(request_body(self))
            require_passcode(self, params, body)
            pid = str(params.get("id") or body.get("id") or "").strip()
            if not pid:
                raise ValueError("bad photo id")
            fav = _truthy(params.get("fav", body.get("fav", True)))

            manifest, _ = read_manifest()
            if not any(item.get("id") == pid for item in manifest["items"]):
                raise ValueError("no photo with id %s" % pid)

            def change(current):
                for item in current["items"]:
                    if item.get("id") == pid:
                        if fav:
                            item["fav"] = True
                        else:
                            item.pop("fav", None)

            manifest, sealed = update_manifest(change)
            send_json(self, 200, {
                "ok": True,
                "id": pid,
                "fav": fav,
                "manifest": base64.b64encode(sealed).decode(),
            })
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def log_message(self, *args):
        return
