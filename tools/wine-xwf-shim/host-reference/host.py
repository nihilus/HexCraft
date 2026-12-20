#!/usr/bin/env python3
"""Reference HexCraft host for the wine-xwf-shim protocol.

Serves one in-memory document to a shim process over stdin/stdout. It is the
executable specification of the host half of `hexcraft-xwf-shim/1`, which
HexCraft implements in src/wine_xtension.rs, and it runs the sample plugin
under Wine:

    ./build.sh
    python3 host-reference/host.py \\
        target/x86_64-pc-windows-gnu/release/wine-xwf-shim.exe \\
        target/sample/x86_64-pc-windows-gnu/release/sample_plugin.dll

Plugin messages go to stderr, the summary to stdout.
"""

import argparse
import base64
import json
import os
import subprocess
import sys

PROTOCOL = "hexcraft-xwf-shim/1"
MAX_MESSAGE = 64 * 1024 * 1024
DEFAULT_DOCUMENT = b"HexCraft X-Tension evidence\n\x00\x01\x02second line\n"


def windows_path(path):
    """The path as the Windows program sees it (Wine maps / to Z:\\)."""
    path = os.path.abspath(path)
    if path.startswith("/"):
        return "Z:" + path.replace("/", "\\")
    return path


class Host:
    """One evidence item (the active document) and the session state."""

    def __init__(self, document):
        self.document = bytearray(document)
        self.items = {0: "evidence.bin"}
        self.pending = [0]
        self.selection = [0]
        self.handles = {}
        self.next_handle = 0x1000
        self.findings = []
        self.messages = []
        self.exports = []

    def handle(self, request):
        method = request.get("method")
        params = request.get("params") or {}
        handler = getattr(self, "on_" + str(method), None)
        if handler is None:
            return {"id": request.get("id"), "ok": False,
                    "error": "unknown method %r" % (method,)}
        try:
            result = handler(params) or {}
        except Exception as error:  # report, never kill the shim
            return {"id": request.get("id"), "ok": False, "error": str(error)}
        return {"id": request.get("id"), "ok": True, "result": result}

    # -- handshake ---------------------------------------------------------

    def on_hello(self, params):
        if params.get("protocol") != PROTOCOL:
            raise ValueError("unsupported protocol %r" % (params.get("protocol"),))
        message_limit = params.get("message_limit")
        if not isinstance(message_limit, int) or message_limit <= 0 or message_limit > MAX_MESSAGE:
            raise ValueError("bad message_limit %r" % (message_limit,))
        print("hello from %r (pid %s, limit %s)"
              % (params.get("plugin"), params.get("pid"), message_limit), file=sys.stderr)
        # version/flags/op_type are handed to XT_Init; flags 1 is XT_INIT_XWF.
        return {"protocol": PROTOCOL, "host": "hexcraft reference host",
                "xt_init": {"version": 0, "flags": 1, "op_type": 0}}

    def on_loaded(self, params):
        self.exports = list(params.get("exports") or [])
        print("plugin exports: %s" % ", ".join(self.exports), file=sys.stderr)
        return {}

    def on_done(self, params):
        print("done: %s" % json.dumps(params), file=sys.stderr)
        return {}

    def on_abort(self, params):
        print("aborted: %s" % params.get("error"), file=sys.stderr)
        return {}

    # -- shim-driven item loop --------------------------------------------

    def on_next_item(self, params):
        if not self.pending:
            return {"item": None}
        item_id = self.pending.pop(0)
        return {"item": {"id": item_id, "name": self.items[item_id],
                         "size": len(self.document),
                         "selected": item_id in self.selection}}

    def _open(self, item_id):
        if item_id not in self.items:
            raise ValueError("unknown item id %r" % (item_id,))
        handle = self.next_handle
        self.next_handle += 1
        self.handles[handle] = item_id
        return handle

    def on_open_item(self, params):
        return {"handle": self._open(params.get("item"))}

    def on_close(self, params):
        self.handles.pop(params.get("handle"), None)
        return {}

    # -- XWF_* calls -------------------------------------------------------

    def on_XWF_GetItemSize(self, params):
        if params.get("item") not in self.items:
            raise ValueError("unknown item id %r" % (params.get("item"),))
        return {"size": len(self.document)}

    def on_XWF_Read(self, params):
        handle = params.get("handle")
        if handle not in (0, None) and handle not in self.handles:
            raise ValueError("unknown handle %r" % (handle,))
        offset = int(params.get("offset"))
        length = int(params.get("length"))
        if offset < 0 or length < 0 or length > MAX_MESSAGE:
            raise ValueError("bad read range %r+%r" % (offset, length))
        data = bytes(self.document[offset:offset + length])
        return {"data": base64.b64encode(data).decode("ascii")}

    def on_XWF_Write(self, params):
        handle = params.get("handle")
        if handle not in (0, None) and handle not in self.handles:
            raise ValueError("unknown handle %r" % (handle,))
        offset = int(params.get("offset"))
        data = base64.b64decode(params.get("data"), validate=True)
        end = offset + len(data)
        if offset < 0 or end > len(self.document):
            raise ValueError("write %r..%r is outside the %d-byte document"
                             % (offset, end, len(self.document)))
        self.document[offset:end] = data
        return {"written": len(data)}

    def on_XWF_GetItemName(self, params):
        item_id = params.get("item")
        if item_id not in self.items:
            raise ValueError("unknown item id %r" % (item_id,))
        return {"name": self.items[item_id]}

    def on_XWF_OpenItem(self, params):
        return {"handle": self._open(params.get("item"))}

    def on_XWF_Close(self, params):
        self.handles.pop(params.get("handle"), None)
        return {}

    def on_XWF_GetSelectedItems(self, params):
        limit = max(int(params.get("max", 0)), 0)
        return {"items": self.selection[:limit]}

    def on_XWF_OutputMessage(self, params):
        text = str(params.get("message", ""))
        self.messages.append(text)
        print("[plugin] %s" % text, file=sys.stderr, end="" if text.endswith("\n") else "\n")
        return {}

    def on_XWF_ReportCell(self, params):
        finding = {
            "item": params.get("item"),
            "offset": params.get("offset"),
            "column": params.get("column"),
            "text": params.get("text"),
        }
        self.findings.append(finding)
        return {"ok": True}


def run(shim, plugin, document, wine):
    command = [wine, shim, windows_path(plugin)]
    environment = dict(os.environ)
    environment.setdefault("WINEDEBUG", "-all")
    process = subprocess.Popen(command, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, env=environment)
    host = Host(document)
    protocol_error = None
    try:
        while True:
            line = process.stdout.readline(MAX_MESSAGE + 2)
            if not line:
                break
            if len(line) > MAX_MESSAGE + 1 or not line.endswith(b"\n"):
                protocol_error = "oversized or unterminated message from the shim"
                break
            request = json.loads(line)
            response = host.handle(request)
            process.stdin.write(json.dumps(response).encode("utf-8") + b"\n")
            process.stdin.flush()
    finally:
        try:
            process.stdin.close()
        except BrokenPipeError:
            pass
        exit_code = process.wait()

    print("")
    print("exports:  %s" % (", ".join(host.exports) or "-"))
    print("findings: %d" % len(host.findings))
    for finding in host.findings:
        print("  item {item} offset {offset} column {column}: {text}".format(**finding))
    print("messages: %d" % len(host.messages))
    if protocol_error:
        print("protocol error: %s" % protocol_error)
    print("plugin exit code: %d" % exit_code)
    return 0 if exit_code == 0 and protocol_error is None else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("shim", help="wine-xwf-shim.exe")
    parser.add_argument("plugin", help="the X-Tension DLL to load")
    parser.add_argument("--document", help="file whose bytes become the active document")
    parser.add_argument("--wine", default=os.environ.get("WINE", "wine"),
                        help="Wine executable (default: $WINE or wine)")
    arguments = parser.parse_args()

    if arguments.document:
        with open(arguments.document, "rb") as file:
            document = file.read()
    else:
        document = DEFAULT_DOCUMENT
    return run(arguments.shim, arguments.plugin, document, arguments.wine)


if __name__ == "__main__":
    sys.exit(main())
