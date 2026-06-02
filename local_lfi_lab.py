#!/usr/bin/env python3
"""
Small local-only web target for testing the file inclusion scanner.

Bind address defaults to 127.0.0.1 so the intentionally vulnerable endpoints
are not exposed to the network.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import parse
import argparse
import html


BASE_DIR = Path(__file__).resolve().parent
LAB_DIR = BASE_DIR / "lab_data"
PUBLIC_DIR = LAB_DIR / "public"
PAGES_DIR = PUBLIC_DIR / "pages"
SECRETS_DIR = LAB_DIR / "secrets"
SECRET_MARKER = "LOCAL_LFI_MARKER_2026"


def ensure_lab_files():
    PAGES_DIR.mkdir(parents=True, exist_ok=True)
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    (PAGES_DIR / "welcome.txt").write_text(
        "Welcome page. This file is safe to include.\n", encoding="utf-8"
    )
    (PAGES_DIR / "about.txt").write_text(
        "About page. This is another safe public page.\n", encoding="utf-8"
    )
    (SECRETS_DIR / "local_secret.txt").write_text(
        "Do not expose this file.\n%s\n" % SECRET_MARKER, encoding="utf-8"
    )


def html_page(title, body):
    return """<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{title}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; line-height: 1.5; }}
    code, pre {{ background: #f4f4f4; padding: 2px 4px; }}
    input {{ margin: 4px 0; }}
  </style>
</head>
<body>
{body}
</body>
</html>""".format(title=html.escape(title), body=body)


def home_page():
    body = """
<h1>Local File Inclusion Test Lab</h1>
<p>This lab contains one vulnerable GET endpoint, one vulnerable POST endpoint,
and one safe endpoint.</p>
<ul>
  <li><a href="/view?file=pages/welcome.txt">Vulnerable GET include</a></li>
  <li><a href="/safe?file=welcome.txt">Safe allow-list include</a></li>
</ul>
<form method="get" action="/view">
  <label>GET file: <input name="file" value="pages/about.txt"></label>
  <input type="submit" value="Open">
</form>
<form method="post" action="/post-view">
  <label>POST template: <input name="template" value="pages/welcome.txt"></label>
  <input type="submit" value="Open">
</form>
"""
    return html_page("Local LFI Lab", body)


def vulnerable_include(value):
    if not value:
        return "Missing file parameter.\n", 400
    target = PUBLIC_DIR / value
    try:
        return target.read_text(encoding="utf-8", errors="replace"), 200
    except OSError as exc:
        return "Include failed: %s\n" % exc, 404


def safe_include(value):
    allowed = {
        "welcome.txt": PAGES_DIR / "welcome.txt",
        "about.txt": PAGES_DIR / "about.txt",
    }
    if value not in allowed:
        return "This file is not allowed.\n", 403
    return allowed[value].read_text(encoding="utf-8", errors="replace"), 200


def parse_query(path):
    parsed = parse.urlparse(path)
    params = parse.parse_qs(parsed.query, keep_blank_values=True)
    return parsed.path, {key: values[0] if values else "" for key, values in params.items()}


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def send_text(self, text, status=200, content_type="text/plain; charset=utf-8"):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, params = parse_query(self.path)
        if path == "/":
            self.send_text(home_page(), 200, "text/html; charset=utf-8")
        elif path == "/view":
            text, status = vulnerable_include(params.get("file", ""))
            self.send_text(text, status)
        elif path == "/safe":
            text, status = safe_include(params.get("file", ""))
            self.send_text(text, status)
        else:
            self.send_text("Not found.\n", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        params = parse.parse_qs(body, keep_blank_values=True)
        flat = {key: values[0] if values else "" for key, values in params.items()}
        if self.path == "/post-view":
            text, status = vulnerable_include(flat.get("template", ""))
            self.send_text(text, status)
        else:
            self.send_text("Not found.\n", 404)


def parse_args():
    parser = argparse.ArgumentParser(description="Run the local LFI test lab.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    return parser.parse_args()


def main():
    args = parse_args()
    ensure_lab_files()
    server = ThreadingHTTPServer((args.host, args.port), LabHandler)
    print("Local LFI lab running at http://%s:%d/" % (args.host, args.port))
    print("Press Ctrl+C to stop.")
    server.serve_forever()


if __name__ == "__main__":
    main()
