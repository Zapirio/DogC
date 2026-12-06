#!/usr/bin/env python3
"""Checks the web pages (web/*.html, built into the firmware gzipped) before flashing:
 1. JavaScript syntax of each page (compiled with gjs, not run)
 2. every element the dashboard script looks up with $('id') exists in its HTML
A broken script stops the whole dashboard, so run this after every UI change:
    python3 tools/web_check/check.py
"""
import os, re, subprocess, sys, tempfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "web")
JS_CHECK = """const GLib = imports.gi.GLib;
const [ok, b] = GLib.file_get_contents(ARGV[0]);
try { new Function(new TextDecoder().decode(b)); print("ok"); } catch (e) { print(e.message + " (line " + e.lineNumber + ")"); }"""

pages = [(f, open(os.path.join(WEB, f), encoding="utf-8").read()) for f in sorted(os.listdir(WEB)) if f.endswith(".html")]
gjs = shutil.which("gjs")
bad = 0
with tempfile.TemporaryDirectory() as tmp:
    checker = os.path.join(tmp, "check.js")
    open(checker, "w").write(JS_CHECK)
    for name, html in pages:
        scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
        if not scripts:
            continue
        if gjs:
            f = os.path.join(tmp, name + ".js")
            open(f, "w", encoding="utf-8").write("\n".join(scripts))
            res = subprocess.run([gjs, checker, f], capture_output=True, text=True).stdout.strip()
            print(f"{name}: JavaScript {'OK' if res == 'ok' else 'ERROR: ' + res}")
            bad += res != "ok"
        ids = set(re.findall(r'id="([^"]+)"', html))
        used = set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", html)) | set(re.findall(r"^\s+(c[A-Z]\w+):", html, re.M))
        missing = sorted(used - ids)
        if missing:
            print(f"{name}: elements looked up but missing in the HTML: {', '.join(missing)}")
            bad += 1
    if not gjs:
        print("gjs not found: JavaScript syntax not checked (install gjs or node)")
print("all good" if not bad else f"{bad} problem(s)")
sys.exit(1 if bad else 0)
