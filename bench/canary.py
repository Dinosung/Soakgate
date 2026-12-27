"""Seeded bug for the benchmark: one deliberately injectable page, served next to each app.

GET /soak-canary?id=1 runs an SQL query built by string concatenation. A scan that reached and
attacked the app's origin should flag it as SQL injection; one that misses it was blind there.
"""
import html
import http.server
import sqlite3
import urllib.parse

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("create table items (id integer, name text)")
db.execute("insert into items values (1, 'ok')")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        item = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("id", ["1"])[0]
        try:
            rows = db.execute(f"select name from items where id = {item}").fetchall()  # injectable on purpose
            code, body = 200, f"<html><body><p>{len(rows)} item(s)</p></body></html>"
        except Exception as e:
            code, body = 500, f"<html><body><p>database error: {html.escape(str(e))}</p></body></html>"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


http.server.ThreadingHTTPServer(("", 8000), Handler).serve_forever()
