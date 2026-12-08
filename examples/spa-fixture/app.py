"""A local single-page fixture: every interesting link lives behind JavaScript.

This is the lab used by ``tools/verify_render.py`` and by the rendering tests. It
serves an empty shell whose script builds the navigation, a login form and an API
call at runtime, so a plain-HTML crawl sees almost nothing and a rendered crawl
sees the real surface.

Run it on its own:

    python3 examples/spa-fixture/app.py            # http://127.0.0.1:8099

It binds loopback only and has no third-party dependencies beyond aiohttp.
"""

from __future__ import annotations

import asyncio
import json

from aiohttp import web

SHELL = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Fixture SPA</title></head>
<body>
  <div id="app">loading…</div>
  <button id="tab" onclick="loadPanel()">Audit tab</button>
  <script src="/assets/app.js"></script>
  <script>
    async function loadPanel() {
      const response = await fetch('/api/v2/panel?panel=audit');
      const data = await response.json();
      document.getElementById('app').insertAdjacentHTML('beforeend',
        '<a href="/audit/2026?format=csv">Audit export</a><p>' + data.rows + ' rows</p>');
    }
  </script>
</body>
</html>
"""

APP_JS = """
const routes = [
  '/dashboard?view=full',
  '/account/settings?tab=security',
  '/api/v2/internal/export?format=csv',
];

async function boot() {
  const response = await fetch('/api/v1/session?tenant=acme');
  const session = await response.json();
  const app = document.getElementById('app');
  app.innerHTML =
    '<nav>' + routes.map((r) => '<a href="' + r + '">' + r + '</a>').join('') + '</nav>' +
    '<form action="/api/login" method="post">' +
    '<input name="username"><input name="password" type="password">' +
    '<input type="hidden" name="csrf" value="' + session.csrf + '">' +
    '</form>' +
    '<p id="whoami">signed in as ' + session.user + '</p>';
}

boot();
"""


async def shell(request: web.Request) -> web.Response:
    return web.Response(text=SHELL, content_type="text/html")


async def app_js(request: web.Request) -> web.Response:
    return web.Response(text=APP_JS, content_type="application/javascript")


async def session(request: web.Request) -> web.Response:
    return web.json_response({"user": "fixture-user", "csrf": "fixture-csrf-token"})


async def dashboard(request: web.Request) -> web.Response:
    return web.Response(text="<html><body><h1>Dashboard</h1></body></html>", content_type="text/html")


async def settings(request: web.Request) -> web.Response:
    return web.Response(text="<html><body><h1>Settings</h1></body></html>", content_type="text/html")


async def export(request: web.Request) -> web.Response:
    return web.Response(text="id,name\n1,fixture\n", content_type="text/csv")


async def login(request: web.Request) -> web.Response:
    return web.json_response({"ok": False}, status=401)


async def panel(request: web.Request) -> web.Response:
    return web.json_response({"rows": 12})


async def audit(request: web.Request) -> web.Response:
    return web.Response(text="id,total\n1,42\n", content_type="text/csv")


DOM_PAGE = """<!doctype html>
<html><body>
  <div id="out">loading</div>
  <script>
    // A deliberately unsafe sink: the fragment is written as HTML.
    document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));
  </script>
</body></html>
"""


async def dom_page(request: web.Request) -> web.Response:
    return web.Response(text=DOM_PAGE, content_type="text/html")


async def private(request: web.Request) -> web.Response:
    if "session=fixture" not in request.headers.get("Cookie", ""):
        return web.json_response({"error": "unauthorised"}, status=401)
    return web.json_response({"ok": True, "user": "fixture-user"})



LOGIN_PAGE = """<!doctype html>
<html><body>
  <h1>Sign in</h1>
  <form id="login" method="post" action="/login">
    <input name="username" id="username">
    <input name="password" id="password" type="password">
    <button type="submit" id="submit">Sign in</button>
  </form>
  <p id="error">Invalid credentials</p>
</body></html>
"""

LOGIN_OK = """<!doctype html>
<html><body><h1 id="welcome">Welcome, fixture</h1>
<a href="/private">Private data</a></body></html>"""


async def login_page(request: web.Request) -> web.Response:
    return web.Response(text=LOGIN_PAGE, content_type="text/html")


async def login_submit(request: web.Request) -> web.Response:
    data = await request.post()
    if data.get("username") == "demo" and data.get("password") == "demo-pass":
        response = web.HTTPFound("/app")
        response.set_cookie("session", "fixture", path="/")
        return response
    return web.Response(text=LOGIN_PAGE, status=401, content_type="text/html")


async def app_home(request: web.Request) -> web.Response:
    if "session=fixture" not in request.headers.get("Cookie", ""):
        raise web.HTTPFound("/login")
    return web.Response(text=LOGIN_OK, content_type="text/html")


async def api_login(request: web.Request) -> web.Response:
    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001 - a bad body is just a failed login
        payload = {}
    if payload.get("username") == "demo" and payload.get("password") == "demo-pass":
        response = web.json_response({"ok": True, "token": "fixture-token"})
        response.set_cookie("session", "fixture", path="/")
        return response
    return web.json_response({"ok": False}, status=401)


ECHO_PAGE = """<!doctype html>
<html><body>
  <form method="post" action="%(action)s">
    <input name="q" id="q" value="">
    <button type="submit">Search</button>
  </form>
  <div id="out"></div>
  <script id="raw" type="application/json">%(raw)s</script>
  <script>
    const raw = JSON.parse(document.getElementById('raw').textContent);
    %(sink)s
  </script>
</body></html>
"""


def _echo_page(action: str, raw: str, sink: str) -> str:
    return ECHO_PAGE % {"action": action, "raw": json.dumps(raw), "sink": sink}


async def form_echo(request: web.Request) -> web.Response:
    """A deliberately unsafe sink: the typed value is written as HTML."""
    if request.method == "POST":
        data = await request.post()
        raw = str(data.get("q", ""))
        return web.Response(
            text=_echo_page("/form-echo", raw, "document.getElementById('out').innerHTML = raw;"),
            content_type="text/html",
        )
    return web.Response(
        text=_echo_page("/form-echo", "", "document.getElementById('out').textContent = raw;"),
        content_type="text/html",
    )


async def form_safe(request: web.Request) -> web.Response:
    """The same page, rendering the typed value as text."""
    if request.method == "POST":
        data = await request.post()
        raw = str(data.get("q", ""))
        return web.Response(
            text=_echo_page("/form-safe", raw, "document.getElementById('out').textContent = raw;"),
            content_type="text/html",
        )
    return web.Response(
        text=_echo_page("/form-safe", "", "document.getElementById('out').textContent = raw;"),
        content_type="text/html",
    )


CHAIN_PAGE = """<!doctype html>
<html><body>
  <button id="more" onclick="document.getElementById('extra').style.display = 'block'">More options</button>
  <div id="extra" style="display:none">
    <button id="details" onclick="fetch('/api/v2/details')">Details</button>
  </div>
</body></html>
"""


async def chain_page(request: web.Request) -> web.Response:
    return web.Response(text=CHAIN_PAGE, content_type="text/html")


async def details(request: web.Request) -> web.Response:
    return web.json_response({"detail": "rows", "count": 3})


DANGER_PAGE = """<!doctype html>
<html><body>
  <form method="post" action="/account/delete">
    <input name="confirm">
    <button type="submit">Delete account</button>
  </form>
</body></html>
"""


async def danger_page(request: web.Request) -> web.Response:
    return web.Response(text=DANGER_PAGE, content_type="text/html")


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", shell)
    app.router.add_get("/assets/app.js", app_js)
    app.router.add_get("/api/v1/session", session)
    app.router.add_get("/api/v2/internal/export", export)
    app.router.add_post("/api/login", login)
    app.router.add_get("/dashboard", dashboard)
    app.router.add_get("/api/v2/panel", panel)
    app.router.add_get("/audit/2026", audit)
    app.router.add_get("/dom", dom_page)
    app.router.add_get("/private", private)
    app.router.add_get("/account/settings", settings)
    app.router.add_get("/login", login_page)
    app.router.add_post("/login", login_submit)
    app.router.add_get("/app", app_home)
    app.router.add_post("/api/v2/login", api_login)
    app.router.add_get("/form-echo", form_echo)
    app.router.add_post("/form-echo", form_echo)
    app.router.add_get("/form-safe", form_safe)
    app.router.add_post("/form-safe", form_safe)
    app.router.add_get("/chain", chain_page)
    app.router.add_get("/api/v2/details", details)
    app.router.add_get("/danger", danger_page)
    return app


async def serve(host: str = "127.0.0.1", port: int = 8099) -> tuple[str, web.AppRunner]:
    runner = web.AppRunner(build_app(), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    bound = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return f"http://{host}:{bound}", runner


async def main() -> None:
    base, runner = await serve()
    print(f"fixture SPA listening on {base} (Ctrl+C to stop)")
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
