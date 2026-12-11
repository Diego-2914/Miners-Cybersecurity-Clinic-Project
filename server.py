#!/usr/bin/env python3
"""server.py -- local web page: upload a CycloneDX SBOM, get the dashboard.

  python server.py
  python server.py --port 8080

Opens on http://127.0.0.1:8000 by default. Stdlib only -- no framework
to install, nothing to configure. Each upload runs in its own temporary
folder; the folder (and the uploaded file) is deleted once the response
is sent, so nothing from an upload is kept on disk afterward.

Uses ThreadingHTTPServer so two uploads handled at once get separate
temp directories and cannot see each other's files.

Why this doesn't use Python's cgi module for the upload form: cgi was
removed from the standard library in Python 3.13. This parses the
multipart/form-data body itself instead (one field, one file -- a small,
bounded problem, not worth a dependency).
"""
import argparse
import html
import shutil
import sys
import tempfile
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import run_pipeline
import build_dashboard

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB: generous for a JSON SBOM, small enough to refuse abuse

PAGE_CSS = """
:root{--bg:#0d1117;--surface:#161b22;--surface-2:#1c2128;--border:#30363d;--border-muted:#21262d;--text:#e6edf3;--muted:#8b949e;--faint:#6e7681;--accent:#58a6ff;--crit:#f85149;color-scheme:dark}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:15px/1.6 "IBM Plex Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased;display:flex;flex-direction:column}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
header{border-bottom:1px solid var(--border)}
.hbar{max-width:1000px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:10px;font-weight:600}
.dot{width:9px;height:9px;border-radius:50%;background:var(--crit);box-shadow:0 0 0 3px rgba(248,81,73,.18)}
.hbar small{color:var(--muted);font-weight:400}
main{flex:1;display:flex;align-items:center;justify-content:center;padding:40px 16px}
.card{width:100%;max-width:520px}
h1{font-family:"IBM Plex Mono",ui-monospace,monospace;font-size:22px;font-weight:600;letter-spacing:-.01em;margin:0 0 8px}
p.lede{color:var(--muted);margin:0 0 24px;font-size:14.5px}
.err{border:1px solid rgba(248,81,73,.3);background:rgba(248,81,73,.08);border-left:3px solid var(--crit);border-radius:8px;padding:12px 15px;margin:0 0 20px;color:#e4b8b0;font-size:14px}
.err b{color:var(--crit)}
.drop{border:1.5px dashed var(--border);border-radius:12px;background:var(--surface);padding:34px 24px;text-align:center}
.drop .hint{color:var(--muted);font-size:14px;margin-bottom:16px}
input[type=file]{margin:0 0 18px;color:var(--muted);font:inherit;font-size:13px}
input[type=file]::file-selector-button{font:inherit;font-size:13px;color:var(--text);background:var(--surface-2);border:1px solid var(--border);border-radius:7px;padding:7px 12px;margin-right:10px;cursor:pointer}
button{background:var(--accent);color:#07121f;border:0;padding:10px 24px;border-radius:8px;font:inherit;font-weight:600;font-size:15px;cursor:pointer}
button:hover{filter:brightness(1.06)}
.note{display:flex;gap:9px;align-items:flex-start;color:var(--muted);font-size:13px;margin-top:20px}
.note svg{width:16px;height:16px;flex:none;color:var(--faint);margin-top:2px}
"""

UPLOAD_FORM = """<!doctype html><html lang="en" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SBOM Blind Spot Scanner - upload</title>
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@500;600&display=swap" rel="stylesheet">
<style>%s</style></head>
<body>
<header><div class="hbar"><span class="dot"></span>SBOM Blind Spot Scanner <small>/ upload</small></div></header>
<main><div class="card">
<h1>Scan an SBOM for blind spots</h1>
<p class="lede">Upload a CycloneDX JSON SBOM. It's scanned for known vulnerabilities, classified by what could actually be checked, and shown to you as a report -- nothing you upload is kept.</p>
%s
<form class="drop" method="post" action="/upload" enctype="multipart/form-data">
  <div class="hint">Choose a CycloneDX JSON file (from Syft or any other tool that exports it)</div>
  <input type="file" name="sbom" accept=".json,application/json" required>
  <div><button type="submit">Scan it</button></div>
</form>
<p class="note"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg><span>Runs Grype locally -- your file isn't sent anywhere else, and each upload is deleted once its report is shown.</span></p>
</div></main></body></html>"""


def render_error(message):
    body = '<div class="err"><b>Couldn\'t process that file.</b><br>%s</div>' % html.escape(message)
    return (UPLOAD_FORM % (PAGE_CSS, body)).encode("utf-8")


def parse_multipart(body, boundary):
    """Minimal multipart/form-data parser for one file field. Returns
    (filename, content_bytes) for the first file part found, or None.

    Strips exactly one leading and one trailing CRLF per part -- the
    multipart spec guarantees exactly those two, as framing around the
    boundary marker. A blind .strip(b"\\r\\n") is wrong here: for an empty
    uploaded file the body between the header blank line and the boundary
    is itself just a lone CRLF, and a blind strip eats that separator too,
    making the part look headerless and silently dropping it."""
    marker = b"--" + boundary
    parts = body.split(marker)
    for part in parts:
        if not part or part.startswith(b"--"):
            continue  # empty preamble, or the final "--" end marker
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if b"\r\n\r\n" not in part:
            continue
        head, _, data = part.partition(b"\r\n\r\n")
        head_text = head.decode("utf-8", "replace")
        if "filename=" not in head_text:
            continue  # a non-file form field; not expected here, skip it
        # pull filename="..." out of the Content-Disposition header
        try:
            fname = head_text.split("filename=", 1)[1].split('"')[1]
        except IndexError:
            fname = "upload"
        if not fname:
            return None  # an <input type=file> submitted with nothing chosen
        return fname, data
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "SBOMCoverage/0.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self):
        if self.path not in ("/", "/index.html"):
            self.send_response(404)
            self.end_headers()
            return
        body = (UPLOAD_FORM % (PAGE_CSS, "")).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/upload":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return self._respond(400, render_error("No file was received."))
        if length > MAX_UPLOAD_BYTES:
            return self._respond(400, render_error(
                "That file is larger than this demo accepts (25 MB limit)."))

        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type or "boundary=" not in content_type:
            return self._respond(400, render_error("Unexpected form submission."))
        boundary = content_type.split("boundary=", 1)[1].strip().strip('"').encode("utf-8")

        body = self.rfile.read(length)
        found = parse_multipart(body, boundary)
        if not found:
            return self._respond(400, render_error("Choose a file before clicking Scan."))
        filename, data = found

        # Each request gets its own temp directory, so two uploads handled
        # at the same time (ThreadingHTTPServer) never share files, and the
        # uploaded file never keeps its original name on disk.
        tmpdir = Path(tempfile.mkdtemp(prefix="sbomcov-"))
        try:
            sbom_path = tmpdir / "upload.json"
            sbom_path.write_bytes(data)
            outdir = tmpdir / "out"
            try:
                result = run_pipeline.run(sbom_path, outdir)
            except run_pipeline.PipelineError as e:
                return self._respond(400, render_error(str(e)))
            except Exception:
                traceback.print_exc()
                return self._respond(500, render_error(
                    "Something went wrong while scanning this file. "
                    "It may be valid JSON but structured in a way this tool doesn't expect."))

            title = Path(filename).stem or "Uploaded SBOM"
            page = build_dashboard.build(outdir, title)
            self._respond(200, page.encode("utf-8"))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _respond(self, code, body_bytes):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)


def main():
    ap = argparse.ArgumentParser(description="Local SBOM-coverage upload page.")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print("SBOM coverage checker running at http://%s:%d  (Ctrl+C to stop)"
          % (args.host, args.port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
        srv.shutdown()


if __name__ == "__main__":
    main()
