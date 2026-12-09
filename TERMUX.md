# Running ZeroSpecter on Termux (Android)

ZeroSpecter is a Python program that talks to one host: the target you give it.
Nothing else. No telemetry, no update check, no analytics, no cloud service. The
only network traffic a scan produces is the requests it sends to the target (and
the DNS lookups needed to reach it).

This page covers what runs on a phone, what needs a desktop, and how to install it.

## What runs on the phone

| Capability | Termux | Notes |
|---|---|---|
| Crawling, parameter discovery | yes | pure HTTP |
| All 49 web checks | yes | including the timing-based ones |
| Sensitive file discovery (`-m files`) | yes | 181 paths, small wordlists by default |
| Directory discovery (`-m dirs`) | yes | `--wordlist-tier small` is kind to a phone |
| Infrastructure / ports (`-m infra`) | yes | port scan is the heaviest part, keep `--ports top20` |
| Source and dependency review (`--source`) | yes | pure Python |
| Reports (JSON, HTML, CSV, SARIF) + `findings.md` | yes | one folder per scan in `~/storage/downloads/ZeroSpecter` |
| Authenticated scanning (`--auth-file`) | yes | pure HTTP |
| Automated login, form mode and JSON mode | yes | pure HTTP |
| Canary form submission (`--submit-forms`) | yes | writes to the target: authorization only |
| JavaScript rendering (`--js-render`) | only with Chromium | see below |
| Click exploration, click chains (`--js-explore`) | only with Chromium | see below |
| Browser login (`mode: browser`) | only with Chromium | see below |
| DOM XSS probes (`--js-probe`, `--js-probe-typed`) | only with Chromium | see below |

Without Chromium every browser flag still parses, prints one line explaining what
is missing, and the scan continues: the plain-HTTP checks run normally and the
report says which stage was skipped. Nothing crashes, nothing hangs.

## Install

Three commands, no compilers on the happy path:

```bash
pkg update && pkg install -y python
pip install --extra-index-url https://termux-user-repository.github.io/pypi/ pydantic
pip install .
```

`pydantic-core` has no Android wheels on PyPI (it is a Rust extension); the Termux
User Repository publishes prebuilt ones, which is what the extra index pulls in.

If `aiohttp` has to be built and clang rejects `-fno-openmp-implicit-rpath`
(a known Termux/clang 18 issue), run the bundled script instead:

```bash
bash termux-install.sh
```

It installs the build tools, tries the prebuilt index first, patches the Python
sysconfig if it has to compile, and finishes by printing the version.

Then:

```bash
zerospecter --version
zerospecter 127.0.0.1:8000 -m vuln --lab-mode --yes --i-have-authorization
bash start example.com -m vuln --yes --i-have-authorization
```

`start` works from `$PREFIX`: it looks for the interpreter in `$PREFIX/bin`, then
in `$HOME/.zerospecter/venv`, then in `PATH`.

## Browser features on the phone

Termux has no glibc, so Playwright's bundled Chromium cannot run. What can work:

```bash
pkg install x11-repo
pkg install chromium
pkg install termux-x11-nightly      # the X server the browser needs
termux-x11 :0 &                     # start the display
export DISPLAY=:0
export ZEROSPECTER_CHROMIUM_PATH=$PREFIX/bin/chromium-browser
zerospecter https://example.com --js-render --js-probe --yes --i-have-authorization
```

`ZEROSPECTER_CHROMIUM_PATH` tells the renderer to launch Termux's Chromium instead
of Playwright's build. Playwright is still required as the driver
(`pip install playwright`, no `playwright install` needed when the path is set).

Honest status: this is the path that *should* work, and it is wired, but it has
not been verified on a real Android device from here. Chromium under termux-x11
is slow, memory-hungry, and some devices kill it outright. If it does not start,
the scanner prints the line above and keeps going without it.

## Troubleshooting

**Every probe times out at about 5 seconds and nothing is received.** The phone is
dialing an IPv6 address the carrier advertises but drops. 2.4.1 dials IPv4 and IPv6
side by side, so this should not happen any more; if it still does, the scan reports
it as a network problem rather than a finding. Check with:

```bash
python -c "import socket,ssl,time;h='example.com';[print(a[0].name,a[4][0]) for a in socket.getaddrinfo(h,443,type=socket.SOCK_STREAM)]"
```

If `AF_INET6` appears and a plain `ping6` to it goes nowhere, it is the network. A
VPN or Private DNS on the phone can cause the same thing.

**DNS checks say "cannot open /etc/resolv.conf".** Android has no resolv.conf. 2.4.3
builds its resolver from `getprop net.dns1..4` and falls back to a public resolver
only when nothing else exists, so the subdomain-takeover check runs on the phone.
If it still cannot resolve it says so in the notes instead of failing silently.
`ZEROSPECTER_DNS=1.1.1.1` forces a specific resolver.

**Certificate errors on every request.** The phone has no trust store where OpenSSL
looks. Install one: `pkg install ca-certificates`, or `pip install certifi`. The
scanner now finds `$PREFIX/etc/tls/cert.pem` and certifi on its own.

**A slow link where connects take longer than 5 seconds.** Give it room:
`--connect-timeout 15`.

## Retries and concurrency on a phone

Requests that time out, get reset, or come back 5xx/429 are retried with backoff
and jitter, and only counted as dropped once the retries run out. When failures
cluster the client halves its in-flight requests by itself and says so in the run
notes. The phone default is 4 requests in flight with 6 per host; raise them only
on a fast Wi-Fi link with `--threads 8`.

The end of a run separates what the target refused (4xx/5xx - normal, a 404 is an
answer) from what the network dropped after retries (should be zero).

## Practical limits on a phone

- Keep `--threads 4` and `--rate 10` or lower; a phone on mobile data is not a
  workstation, and hammering a host from a phone is exactly the traffic that gets
  a home IP blocked.
- `-m dirs --wordlist-tier small` and `--ports top20` are the sane defaults.
- Reports land in `~/storage/downloads/ZeroSpecter` once you have run
  `termux-setup-storage`, one folder per scan, so any file manager or browser can
  open them. Without shared storage they fall back to `~/.zerospecter/reports`,
  which Android may clear if Termux is uninstalled. `--output-dir` moves the root.
- A full `-m all` run against a real host can take hours. Run `-m vuln` first.

## Proving it does not phone home

Every network call goes through one HTTP client (`zerospecter/core/net.py`), which
checks the target's scope before each request. To see it yourself:

```bash
# scan something local and watch the sockets
python3 - <<'PY'
import socket, sys
seen = []
_c = socket.socket.connect
socket.socket.connect = lambda s, a: (seen.append(a), _c(s, a))[1]
sys.argv = ["zerospecter", "http://127.0.0.1:8000", "-m", "vuln", "--lab-mode",
            "--yes", "--i-have-authorization", "--no-ui", "--no-open"]
from zerospecter.cli import main
main()
print("connections:", sorted({f"{a[0]}:{a[1]}" for a in seen}))
PY
```

It prints one line: the fixture you scanned. Nothing else.
