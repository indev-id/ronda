"""Turns Ronda's webhook into one task file per upgrade, for a person or an AI to pick up.

    WEBHOOK_SECRET=... python3 webhook_receiver.py

Needs Python 3.9 and nothing else. Replace `create_task` with your issue tracker or AI.
"""

import hashlib
import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = os.environ["WEBHOOK_SECRET"].encode()
HOST = os.environ.get("HOST", "127.0.0.1")
TASKS = os.path.abspath("tasks")
MAX_BODY = 20_000_000


def create_task(name: str, text: str) -> None:
    # The same name for the same task, so a repeated delivery adds nothing.
    name = re.sub(r"[^A-Za-z0-9.]+", "-", name).strip("-")[:120] + ".md"
    path = os.path.abspath(os.path.join(TASKS, name))
    if not path.startswith(TASKS + os.sep):
        raise ValueError(f"outside the tasks folder: {name}")
    os.makedirs(TASKS, exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)
        print("new task:", path)


def handle(message: dict) -> None:
    findings = [f for f in message["findings"] if "vulnerability" in f]

    for action in message.get("actions", []):
        ids = {fix["id"] for fix in action["fixes"]}
        related = [f for f in findings if f["vulnerability"]["id"] in ids]
        lines = [f"# {action['title']}", "", f"Project: {action.get('project', '-')}"]
        lines.append(f"Change: {action['level']}")
        if "files" in action:
            lines.append(f"Files: {', '.join(action['files'])}")
        if "command" in action:
            lines.append(f"Command: `{action['command']}` in `{action.get('directory') or '.'}`")
        lines += ["", *(f"- {note}" for note in action.get("notes", []))]
        lines += ["", "Fixes:", *(f"- {f['title']} ({f['detail']}) {f['url']}" for f in related)]
        create_task(f"{action.get('project', '')} {action['title']}", "\n".join(lines) + "\n")

    for finding in findings:
        if finding["kind"] == "unpatched":
            text = f"# No patch yet: {finding['component']} {finding['current_version']}\n\n"
            text += f"{finding['title']} ({finding['detail']})\n{finding['url']}\n\n"
            text += "Look for a workaround in the advisory, or for a replacement.\n"
            create_task(f"unpatched {finding['fingerprint']}", text)


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("content-length", 0))
        if not 0 <= length <= MAX_BODY:
            return self.answer(413)
        body = self.rfile.read(length)
        expected = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, self.headers.get("x-ronda-signature-256", "")):
            return self.answer(401)
        message = json.loads(body)
        if message["event"] == "findings":
            handle(message)
        return self.answer(204)

    def answer(self, status: int) -> None:
        self.send_response(status)
        self.end_headers()


if __name__ == "__main__":
    print(f"listening on http://{HOST}:8080")
    HTTPServer((HOST, 8080), Receiver).serve_forever()
