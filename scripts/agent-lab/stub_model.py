#!/usr/bin/env python3
"""A stand-in for the model API: it makes Claude Code run a fixed list of tool calls. No model is involved and no
credential is needed or checked. It listens on loopback only.

Usage: stub_model.py script.json [port]. The script is [{"tool": name, "input": {...}}, ...].
"""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Read as data only: the script names tools and their inputs.
with open(sys.argv[1]) as f:
    STEPS = json.load(f)


def block_for(body):
    tools = {t.get("name") for t in body.get("tools") or []}
    if "Bash" not in tools:  # a side request, such as a session title
        return {"type": "text", "text": "ok"}
    done = sum(1 for m in body.get("messages", []) if isinstance(m.get("content"), list)
               for c in m["content"] if c.get("type") == "tool_result")
    if done < len(STEPS):
        s = STEPS[done]
        return {"type": "tool_use", "id": "toolu_lab%02d" % done, "name": s["tool"], "input": s["input"]}
    return {"type": "text", "text": "done"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, ctype, data):
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self):
        self.reply(200, "text/plain", b"")

    do_GET = do_HEAD

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if "count_tokens" in self.path:
            return self.reply(200, "application/json", b'{"input_tokens":1}')
        if not self.path.startswith("/v1/messages"):
            return self.reply(404, "application/json", b"{}")
        block = block_for(body)
        stop = "tool_use" if block["type"] == "tool_use" else "end_turn"
        msg = {"id": "msg_lab", "type": "message", "role": "assistant", "model": body.get("model", "stub"),
               "content": [], "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
        if not body.get("stream"):
            msg.update(content=[block], stop_reason=stop)
            return self.reply(200, "application/json", json.dumps(msg).encode())
        if block["type"] == "tool_use":
            start = dict(block, input={})
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            start = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": block["text"]}
        events = [("message_start", {"message": msg}),
                  ("content_block_start", {"index": 0, "content_block": start}),
                  ("content_block_delta", {"index": 0, "delta": delta}),
                  ("content_block_stop", {"index": 0}),
                  ("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 1}}),
                  ("message_stop", {})]
        out = "".join("event: %s\ndata: %s\n\n" % (n, json.dumps(dict(d, type=n))) for n, d in events)
        self.reply(200, "text/event-stream", out.encode())


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2]) if len(sys.argv) > 2 else 8098), H).serve_forever()
