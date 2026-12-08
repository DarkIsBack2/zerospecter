"""Demo target and arsenal demo, run in one process."""

from __future__ import annotations


# Running a script from tools/ needs the repository root importable.
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))

import asyncio
import contextlib
import sys
from aiohttp import web
import argparse
from pathlib import Path
from rich.console import Console
from zerospecter.core.runtime import ScanOptions
from zerospecter.core.runtime import ScanEngine, create_context
from zerospecter.report import generate_reports
from zerospecter.ui.dashboard import LiveStream


# -------------------------------------------------------------------------
# from demo_target.py
# -------------------------------------------------------------------------

INDEX = """<!doctype html>
<html lang="en">
<head><title>Acme Portal</title>
  <script src="/static/app.js"></script>
</head>
<body>
  <h1>Acme Portal</h1>
  <p>Welcome to the internal portal.</p>
  <a href="/api/v1/status">Status API</a>
  <a href="/redirect?url=/dashboard">Continue</a>
  <a href="/admin/">Administration</a>
  <form action="/search" method="get"><input name="q" placeholder="search"></form>
  <!-- TODO: remove the staging database password before go-live -->
</body>
</html>
"""

APP_JS = """
var term = location.hash.substring(1);
document.getElementById('results').innerHTML = term;
var token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.";
fetch('/api/v1/users');
"""

ENV_FILE = """APP_ENV=production
DB_HOST=db.internal
DB_USER=portal
DB_PASSWORD=Tr0ub4dor&3
SECRET_KEY=6f1c2b9e4d8a7f3c5b2a1e9d8c7b6a5f
STRIPE_SECRET_KEY=sk-live-4eC39HqLyjWDarjtT1zdp7dc
"""


async def index(request: web.Request) -> web.Response:
    response = web.Response(text=INDEX, content_type="text/html")
    response.headers["Server"] = "nginx/1.18.0"
    response.headers["X-Powered-By"] = "PHP/7.4.3"
    response.headers["Set-Cookie"] = "PHPSESSID=8f2a1c9e5b; Path=/"
    origin = request.headers.get("Origin")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


async def env_file(request: web.Request) -> web.Response:
    return web.Response(text=ENV_FILE, content_type="text/plain")


async def git_config(request: web.Request) -> web.Response:
    return web.Response(
        text="[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@git.acme.internal:portal.git\n",
        content_type="text/plain",
    )


async def admin_dir(request: web.Request) -> web.Response:
    body = (
        "<html><head><title>Index of /admin/</title></head><body><h1>Index of /admin/</h1>"
        "<pre><a href=\"../\">../</a>\n<a href=\"users.csv\">users.csv</a>\n"
        "<a href=\"backup.sql\">backup.sql</a></pre></body></html>"
    )
    return web.Response(text=body, content_type="text/html")


async def api_status(request: web.Request) -> web.Response:
    return web.json_response({"status": "ok", "version": "1.4.2", "uptime": 91234})


async def search(request: web.Request) -> web.Response:
    term = request.query.get("q", "")
    return web.Response(
        text=f"<html><body><h1>Results for {term}</h1><p>No documents matched.</p></body></html>",
        content_type="text/html",
    )


async def redirect(request: web.Request) -> web.Response:
    raise web.HTTPFound(location=request.query.get("url") or "/")


async def swagger(request: web.Request) -> web.Response:
    return web.json_response({"swagger": "2.0", "info": {"title": "Acme API"}, "paths": {"/api/v1/status": {}}})


async def phpinfo(request: web.Request) -> web.Response:
    return web.Response(text="<html><body><h1>PHP Version 7.4.3</h1></body></html>", content_type="text/html")


async def app_js(request: web.Request) -> web.Response:
    return web.Response(text=APP_JS, content_type="application/javascript")


async def debug_page(request: web.Request) -> web.Response:
    return web.Response(
        text="<html><body><h1>Debug</h1><pre>Traceback (most recent call last):\n"
        "  File '/srv/app/views.py', line 88, in index\nKeyError: 'user_id'</pre></body></html>",
        content_type="text/html",
    )


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/.env", env_file)
    app.router.add_get("/.git/config", git_config)
    app.router.add_get("/admin/", admin_dir)
    app.router.add_get("/api/v1/status", api_status)
    app.router.add_get("/search", search)
    app.router.add_get("/redirect", redirect)
    app.router.add_get("/swagger.json", swagger)
    app.router.add_get("/phpinfo.php", phpinfo)
    app.router.add_get("/static/app.js", app_js)
    app.router.add_get("/debug", debug_page)
    return app


async def serve(port: int = 8899) -> None:
    """Serve the deliberately misconfigured demo target."""
    runner = web.AppRunner(build_app(), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    print(f"demo target listening on http://127.0.0.1:{port}")
    await asyncio.Event().wait()





# -------------------------------------------------------------------------
# from demo_arsenal.py
# -------------------------------------------------------------------------

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))



async def arsenal_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tools/demo.py",
        description="Demo target and live arsenal stream, in one process.",
    )
    parser.add_argument("--port", type=int, default=8899)
    parser.add_argument("--sections", default="")
    parser.add_argument("--profile", default="normal")
    parser.add_argument("--rate", type=float, default=300.0)
    parser.add_argument("--threads", type=int, default=24)
    parser.add_argument("--out", default="/scratch/work/reports")
    args = parser.parse_args(argv)

    runner = web.AppRunner(build_app(), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", args.port)
    await site.start()
    target = f"http://127.0.0.1:{args.port}"

    console = Console(width=132)
    options = ScanOptions(
        modules=["arsenal"],
        lab_mode=True,
        rate=args.rate,
        threads=args.threads,
        timeout=6.0,
        retries=0,
        max_requests=20000,
        blind_delay=1.0,
        max_blind_params=2,
        arsenal_profile=args.profile,
        arsenal_sections=[s for s in args.sections.split(",") if s],
        formats=["json", "html", "csv", "sarif"],
        output_dir=args.out,
    )

    ctx = await create_context(target, options)
    try:
        await ctx.calibrate_soft404()
        engine = ScanEngine(ctx, modules=["arsenal"])
        task = asyncio.create_task(engine.run(), name="demo-scan")
        stream = LiveStream(console, ctx.bus)
        await stream.watch(task)
        report = await task
    finally:
        await ctx.http.close()

    paths = generate_reports(report, Path(args.out), formats=options.formats, force=True)
    counts = report.severity_counts
    print("\n=== SUMMARY ===")
    print(f"target      {report.target}")
    print(f"duration    {report.duration_seconds:.1f}s")
    print(f"requests    {report.stats.requests}")
    print(f"findings    {len(report.findings)}  {counts}")
    print(f"reports     {', '.join(sorted(paths))}")
    print("\n=== FINDINGS ===")
    for finding in report.sorted_findings():
        print(f"[{finding.severity.value:8s}] {finding.confidence.value:6s} {finding.check:10s} {finding.title}")
        print(f"           {finding.endpoint}")
        print(f"           {finding.evidence[:200]}")
    await runner.cleanup()
    return 0


def main(argv: list[str] | None = None) -> int:
    """``--arsenal`` streams the arsenal; otherwise the target is just served."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if "--arsenal" in arguments:
        arguments.remove("--arsenal")
        return asyncio.run(arsenal_main(arguments))
    port = 8899
    if "--port" in arguments:
        index = arguments.index("--port")
        if index + 1 < len(arguments):
            port = int(arguments[index + 1])
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve(port))
    return 0


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        raise SystemExit(main())
