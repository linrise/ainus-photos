#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POST /api/delete — remove one picture or a whole selection in one commit.

    {"passcode":"…","id":"20261214-154000-c13e23"}
    {"passcode":"…","ids":["20261214-154000-c13e23","20261214-155500-a19b02"]}

Every id removes thumbs/<id>.enc and photos/<id>.enc plus its manifest entry.
The batch goes down as a single Git commit (manifest + blobs), so deleting many
pictures at once cannot leave a half-written manifest or hit one 409 per file.
The single `id` field keeps working exactly as before.

An upload that failed halfway can leave a blob without a manifest entry; posting
the id of such an orphan removes whatever exists and reports what was found.
"""

import base64
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _lib import (  # noqa: E402
    STORE, Conflict, fail, manifest_bytes, master_key, parse_json, read_manifest,
    request_body, request_params, require_passcode, send_json,
)

MAX_IDS = 200


def clean_ids(params: dict, body: dict) -> list:
    """`ids` (list) and the older single `id` -> one de-duplicated list."""
    raw = body.get("ids")
    ids = []
    if isinstance(raw, list):
        ids = [str(x or "").strip() for x in raw]
    single = str(params.get("id") or body.get("id") or "").strip()
    if single:
        ids.insert(0, single)
    out, seen = [], set()
    for pid in ids:
        if not pid or pid in seen:
            continue
        if len(pid) > 120 or any(ch in pid for ch in "/\\?%"):
            raise ValueError("bad photo id")
        seen.add(pid)
        out.append(pid)
    if not out:
        raise ValueError("bad photo id")
    if len(out) > MAX_IDS:
        raise ValueError("too many ids (max %d)" % MAX_IDS)
    return out


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        try:
            _, params = request_params(self)
            body = parse_json(request_body(self))
            require_passcode(self, params, body)
            ids = clean_ids(params, body)
            wanted = set(ids)
            mk = master_key()

            manifest, sealed = {}, b""
            for attempt in range(3):
                manifest, sha = read_manifest()
                known = [item.get("id") for item in manifest["items"] if item.get("id") in wanted]
                manifest["items"] = [i for i in manifest["items"] if i.get("id") not in wanted]
                sealed = manifest_bytes(manifest, mk)
                deletes = []
                for pid in ids:
                    deletes += ["thumbs/%s.enc" % pid, "photos/%s.enc" % pid]
                try:
                    STORE.commit(puts={"manifest.enc": sealed}, deletes=deletes,
                                 expect={"manifest.enc": sha},
                                 message="delete: %d photo(s)" % len(ids))
                    break
                except Conflict:
                    if attempt == 2:
                        raise
                    time.sleep(0.6 * (attempt + 1))

            send_json(self, 200, {
                "ok": True,
                "deleted": ids[0] if len(ids) == 1 else ids,
                "deleted_ids": ids,
                "known": known,
                "count": len(manifest["items"]),
                "manifest": base64.b64encode(sealed).decode(),
            })
        except Exception as exc:              # noqa: BLE001
            fail(self, exc)

    def log_message(self, *args):
        return
