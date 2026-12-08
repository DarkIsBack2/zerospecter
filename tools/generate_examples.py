"""Generate the example reports shipped with the repository.

Starts the local demo target in-process, runs a complete assessment against it in
lab mode, and writes the four report formats into ``examples/``.

    python3 tools/generate_examples.py
"""

from __future__ import annotations


# Running a script from tools/ needs the repository root importable.
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))

import asyncio
import io
import sys
from pathlib import Path

from aiohttp import web
from rich.console import Console

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.demo import build_app  # noqa: E402
from zerospecter.core.runtime import ScanOptions  # noqa: E402
from zerospecter.modules import MODULE_ORDER  # noqa: E402
from zerospecter.runner import execute_scan  # noqa: E402

PORT = 8899


async def main() -> int:
    runner = web.AppRunner(build_app(), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", PORT)
    await site.start()
    base = f"http://127.0.0.1:{PORT}/"
    # Remove the previous example set so only one report pair ships.
    for stale in (ROOT / "examples").glob("zerospecter_*"):
        stale.unlink()

    quiet = Console(file=io.StringIO(), width=120)
    options = ScanOptions(
        modules=list(MODULE_ORDER),
        lab_mode=True,
        ports=str(PORT),
        wordlist_tier="small",
        depth=1,
        threads=10,
        rate=150.0,
        timeout=5.0,
        retries=1,
        output_dir=str(ROOT / "examples"),
        formats=["json", "html", "csv", "sarif"],
        source_path=str(ROOT / "examples" / "sample-project"),
        force=True,
    )
    try:
        result = await execute_scan(
            quiet, base, options, modules=list(MODULE_ORDER), show_dashboard=False
        )
    finally:
        await runner.cleanup()

    if result.report is None:
        print(f"scan failed: {result.error}")
        return 1

    report = result.report
    print(f"target      {report.target}")
    print(f"completed   {report.completed} (interrupted={report.interrupted})")
    print(f"requests    {report.stats.requests}")
    print(f"findings    {len(report.findings)}  {report.severity_counts}")
    print(f"coverage    {len(report.executed_modules)} run, {len(report.skipped_modules)} skipped")
    for entry in report.coverage:
        print(f"  {entry.module:<6} {entry.status.value:<9} {entry.findings:>3} findings  {entry.reason}")
    for name, path in sorted(result.paths.items()):
        print(f"{name:<8} {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
