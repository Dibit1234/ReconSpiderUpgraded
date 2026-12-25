"""Command line entry point and multi-target runner."""

import argparse
import json
import os
import random
import re
import shutil
import signal
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlparse

from . import APP_NAME, APP_VERSION
from .output import color, print_findings_table, target_result, write_summary, write_target

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
UA_POOL = [
    DEFAULT_UA,
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]


class RequestDecorator:
    """Downloader middleware: UA, extra headers, cookies, proxy."""

    def __init__(self, settings):
        self.ua = settings.get("RS_USER_AGENT") or DEFAULT_UA
        self.random_ua = settings.getbool("RS_RANDOM_UA")
        self.headers = settings.getdict("RS_HEADERS")
        self.cookie = settings.get("RS_COOKIE") or ""
        self.proxy = settings.get("RS_PROXY") or ""

        self.crawler = None
        self.waiting = False

    @classmethod
    def from_crawler(cls, crawler):
        mw = cls(crawler.settings)
        mw.crawler = crawler
        return mw

    def _same_site(self, request, spider):
        """Only the target's own site gets the user's cookie and -H headers.

        Off-site redirects, CDN/S3 downloads (--files-any-host) and sitemaps
        on other hosts must never receive a session cookie or bearer token.
        """
        spider = spider or getattr(self.crawler, "spider", None)
        scope = getattr(spider, "scope", None)
        if scope is None:
            return False
        from .detect import registrable_domain

        try:
            host = (urlparse(request.url).hostname or "").lower()
        except ValueError:
            return False
        return host in scope.page_hosts or registrable_domain(host) == scope.site

    def process_request(self, request, spider=None):
        request.headers["User-Agent"] = random.choice(UA_POOL) if self.random_ua else self.ua
        request.headers.setdefault("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        request.headers.setdefault("Accept-Language", "en-US,en;q=0.9")
        if (self.headers or self.cookie) and not self._same_site(request, spider):
            for k in list(self.headers) + (["Cookie"] if self.cookie else []):
                request.headers.pop(k, None)
            if self.proxy:
                request.meta["proxy"] = self.proxy
            return None
        for k, v in self.headers.items():
            request.headers[k] = v
        if self.cookie:
            request.headers["Cookie"] = self.cookie
        if self.proxy:
            request.meta["proxy"] = self.proxy
        return None

    def process_response(self, request, response, spider=None):
        """A server that says when to come back gets that time, for the whole crawl."""
        after = response.headers.get("Retry-After", b"")
        tries = request.meta.get("rs_waited", 0)
        if response.status < 429 or not after.isdigit() or int(after) > 120 or tries >= 3:
            return response
        engine = getattr(self.crawler, "engine", None)
        if engine and not self.waiting:
            from twisted.internet import reactor

            self.waiting = True
            engine.pause()

            def resume():
                self.waiting = False
                engine.unpause()

            reactor.callLater(int(after) + 1, resume)
        again = request.replace(dont_filter=True)
        again.meta["rs_waited"] = tries + 1
        return again


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


def normalize_target(raw):
    """Return (url, scheme_assumed) or None."""
    t = raw.strip()
    if not t or t.startswith("#"):
        return None
    t = t.split()[0].rstrip(",;")
    assumed = not re.match(r"^https?://", t, re.I)
    if assumed:
        if "://" in t:
            return None  # ftp:// etc.
        t = "https://" + t
    p = urlparse(t)
    try:
        p.port
    except ValueError:
        return None
    if not p.hostname:
        return None
    return (t if p.path else t + "/"), assumed


def load_targets(args, merge=True):
    """Return [(primary_url, scheme_assumed, [extra seed urls])].

    URLs on the same host (ignoring www.) and port become ONE target with
    several seed pages, so a list of 30 landing pages on one site is crawled
    once and each finding is reported once.
    """
    raw = [t for t in (args.targets or []) if t != "-"]
    want_stdin = "-" in (args.targets or []) or "-" in (args.list or [])
    for path in args.list or []:
        if path == "-":
            continue
        # utf-8-sig: lists saved by Notepad/PowerShell often start with a BOM,
        # which would otherwise make the first target invalid.
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            raw.extend(fh.read().splitlines())
    if want_stdin:  # read stdin once even if '-' was given twice
        raw.extend(sys.stdin.read().splitlines())
    groups, order = {}, []
    for r in raw:
        nt = normalize_target(r)
        if not nt:
            if r.strip() and not r.strip().startswith("#"):
                print(f"[!] skipping invalid target {r.strip()!r}", file=sys.stderr)
            continue
        t, assumed = nt
        p = urlparse(t)
        host = (p.hostname or "").lower()
        bare = host[4:] if host.startswith("www.") else host
        key = (bare, p.port) if merge else (bare, p.port, p.path.rstrip("/") or "/", p.query)
        g = groups.get(key)
        if g is None:
            groups[key] = g = {"primary": t, "assumed": assumed, "seeds": [], "seen": {p.path.rstrip("/") + "?" + p.query}}
            order.append(key)
            continue
        sig = p.path.rstrip("/") + "?" + p.query
        if sig in g["seen"]:
            continue
        g["seen"].add(sig)
        g["seeds"].append(t)
    return [(groups[k]["primary"], groups[k]["assumed"], groups[k]["seeds"]) for k in order]


# --------------------------------------------------------------------------- #
# Args
# --------------------------------------------------------------------------- #


def command_name():
    """How the user started us: the installed command or the script."""
    base = os.path.basename(sys.argv[0] or "")
    return "python ReconSpiderUpgraded.py" if base.lower().endswith(".py") else "ReconSpiderUpgraded"


BANNER = r"""
  ____                             ____        _     _
 |  _ \ ___  ___ ___  _ __       / ___| _ __ (_) __| | ___ _ __
 | |_) / _ \/ __/ _ \| '_ \ _____\___ \| '_ \| |/ _` |/ _ \ '__|
 |  _ <  __/ (_| (_) | | | |_____|___) | |_) | | (_| |  __/ |
 |_| \_\___|\___\___/|_| |_|     |____/| .__/|_|\__,_|\___|_|
                                        |_|"""

EXAMPLES = [
    ("Light", "quick look: a few pages, no extra requests, done in ~2 min",
     "example.com --max-pages 50 --max-depth 2 --max-time 120"),
    ("Full", "everything: target list, probes, subdomains, sourcemaps, documents and images",
     "-l targets.txt -p 4 --probe --probe-sourcemaps --include-subdomains --files --files-images --max-pages 1000 --max-time 1800"),
]


def examples_text():
    cmd_name = command_name()
    lines = ["examples:"]
    for name, what, cmd in EXAMPLES:
        lines.append(f"  {name} - {what}")
        lines.append(f"    $ {cmd_name} {cmd}")
    lines += [
        "",
        "  Authenticated / through Burp: add -H 'Authorization: Bearer ...' --cookie 'session=...' --proxy http://127.0.0.1:8080",
        "  Results go to ./recon-<timestamp>/ (summary.json, report.md, findings.jsonl). Only scan targets you are authorised to test.",
    ]
    return "\n".join(lines)


def use_color(stream=None):
    stream = stream or sys.stdout
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


_C = {"head": "\033[1;33m", "flag": "\033[1;32m", "meta": "\033[36m", "dim": "\033[2m", "banner": "\033[1;36m",
      "cmd": "\033[96m", "bold": "\033[1m", "reset": "\033[0m"}
_FLAG_LINE = re.compile(r"^(\s{2,})(-\S.*?|[a-z][\w-]*(?: \.\.\.)?)(?=\s{2,}|$)(.*)$")
_FLAG_TOKEN = re.compile(r"(?<![\w-])(--?[A-Za-z][\w-]*)")


def colorize_help(text):
    """ANSI-colour argparse help: banner, section headings, flags, metavars, defaults, examples."""
    c = _C
    out = []
    banner_lines = {ln for ln in BANNER.split("\n") if ln.strip()}
    for line in text.split("\n"):
        if line in banner_lines:
            out.append(c["banner"] + line + c["reset"])
            continue
        if line.startswith("usage:"):
            out.append(c["head"] + "usage:" + c["reset"] + line[6:])
            continue
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            out.append(c["head"] + line + c["reset"])  # section heading
            continue
        if line.startswith(f"{APP_NAME} v"):
            out.append(c["bold"] + line + c["reset"])
            continue
        m = re.match(r"^(\s+)\$ (.*)$", line)
        if m:  # example command
            out.append(f"{m.group(1)}{c['dim']}${c['reset']} {c['cmd']}{m.group(2)}{c['reset']}")
            continue
        m = re.match(r"^(  )(Light|Full)( - .*)$", line)
        if m:
            out.append(f"{m.group(1)}{c['bold']}{m.group(2)}{c['reset']}{m.group(3)}")
            continue
        m = _FLAG_LINE.match(line)
        if m and (m.group(2).startswith("-") or m.group(2) == "targets"):
            flags = _FLAG_TOKEN.sub(lambda t: c["flag"] + t.group(1) + c["reset"], m.group(2))
            flags = re.sub(r"(?<= )([A-Z][A-Z_]*\b|'[^']+'|\{[^}]+\})", lambda t: c["meta"] + t.group(1) + c["reset"], flags)
            if m.group(2) == "targets":
                flags = c["flag"] + "targets" + c["reset"]
            line = m.group(1) + flags + m.group(3)
        line = re.sub(r"(\(default: [^)]*\))", lambda t: c["dim"] + t.group(1) + c["reset"], line)
        out.append(line)
    return "\n".join(out)


class HelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Keeps the banner/examples layout; shows a default only where it means something."""

    def __init__(self, prog):
        width = min(shutil.get_terminal_size((110, 24)).columns, 130)
        super().__init__(prog, max_help_position=34, width=width)

    def _get_help_string(self, action):
        h = action.help or ""
        d = action.default
        if ("%(default)" in h or "default" in h or not action.option_strings or action.nargs == 0
                or d in (None, False, "", [], argparse.SUPPRESS)):
            return h  # nargs == 0: on/off switches; "(default: True)" on --no-x only confuses
        return h + " (default: %(default)s)"


class Parser(argparse.ArgumentParser):
    def format_help(self):
        # Banner and tagline first, then usage and the option groups.
        head = f"{BANNER.lstrip(chr(10))}\n\n{APP_NAME} v{APP_VERSION} - {self.description}\n\n"
        body = super().format_help().replace(self.description + "\n\n", "", 1)
        return head + body

    def print_help(self, file=None):
        file = file or sys.stdout
        text = self.format_help()
        file.write(colorize_help(text) if use_color(file) else text)

    def error(self, message):
        self.print_usage(sys.stderr)
        msg = f"{self.prog}: error: {message}\n"
        if use_color(sys.stderr):
            msg = f"\033[1;31m{msg}\033[0m"
        sys.stderr.write(msg + f"\nRun {command_name()} with no arguments (or -h) to see every option and examples.\n")
        sys.exit(2)


def build_parser():
    extra = {"color": False} if sys.version_info >= (3, 14) else {}  # we colour it ourselves, on every Python
    p = Parser(
        prog=command_name(),
        usage="%(prog)s [options] TARGET [TARGET ...]   |   -l targets.txt   |   - (read stdin)",
        description="find exposed secrets, credentials, tokens, internal IPs and emails in web targets.",
        formatter_class=HelpFormatter,
        epilog=examples_text(),
        **extra,
    )
    p.add_argument("targets", nargs="*", help="Target URLs or hosts (https:// assumed). Use - to read from stdin.")
    p.add_argument("-l", "--list", action="append", metavar="FILE", help="File with one target per line (# comments allowed). Repeatable. '-' = stdin.")
    p.add_argument("-o", "--output", default="", help="Output directory (default: recon-<timestamp>)")

    g = p.add_argument_group("scope and budgets (per target)")
    g.add_argument("--max-pages", type=int, default=300, help="Max HTML pages per target")
    g.add_argument("--max-assets", type=int, default=400, help="Max JS/JSON/sourcemap requests per target")
    g.add_argument("--max-depth", type=int, default=4, help="Max link depth from the start page")
    g.add_argument("--max-time", type=int, default=300, help="Hard time limit per target in seconds (0 = none)")
    g.add_argument("--max-per-template", type=int, default=8, help="Max pages per URL template (/blog/{slug}, /item/{n}) - stops spider traps")
    g.add_argument("--include-subdomains", action="store_true", help="Also crawl other subdomains of the target's domain that are linked or referenced in JS")
    g.add_argument("--max-subdomains", type=int, default=15, help="With --include-subdomains: max extra subdomains seeded per target")
    g.add_argument("--no-merge-hosts", action="store_true", help="Crawl each listed URL as its own target even when several share a host")
    g.add_argument("--no-seed", dest="seed", action="store_false", help="Don't seed the crawl from robots.txt and sitemap.xml")
    g.add_argument("--max-text-bytes", type=int, default=3_000_000, help="Max HTML page size to download")
    g.add_argument("--max-asset-bytes", type=int, default=8_000_000, help="Max JS/JSON size to download")
    g.add_argument("--max-map-bytes", type=int, default=25_000_000, help="Max sourcemap size to download")

    g = p.add_argument_group("discovery extras")
    g.add_argument("--probe", action="store_true", help="Request commonly exposed files and APIs (/.env, /.git, OpenAPI/Swagger, GraphQL, Spring actuator, WP users, config endpoints) with soft-404 detection")
    g.add_argument("--probe-sourcemaps", action="store_true", help="Request <script>.map for first-party JS even when not referenced")
    g.add_argument("--include-vendor", action="store_true", help="Also scan node_modules/vendor sources inside sourcemaps")

    g = p.add_argument_group("file analysis (downloads documents/images for offline parsing; nothing is executed)")
    g.add_argument("--files", action="store_true", help="Download linked documents (PDF, Office, OpenDocument, RTF, CSV, ZIP, SVG) and extract text, metadata and links")
    g.add_argument("--files-images", action="store_true", help="Also download images (JPEG, PNG, TIFF, HEIC, WebP) for EXIF/XMP: GPS, people, devices, software")
    g.add_argument("--max-files", type=int, default=100, help="Max documents downloaded per target")
    g.add_argument("--max-images", type=int, default=150, help="Max images downloaded per target")
    g.add_argument("--max-file-bytes", type=int, default=30_000_000, help="Max size of one downloaded file")
    g.add_argument("--files-any-host", action="store_true", help="Also download files hosted on other domains (CDNs, S3). Off by default: stay in scope")
    g.add_argument("--exiftool", default="", help="Path to exiftool (default: from PATH). Versions older than 12.38 are refused")
    g.add_argument("--no-exiftool", action="store_true", help="Don't use exiftool; built-in parsers only")
    g.add_argument("--delete-files", action="store_true", help="Delete downloaded files after analysis (default: keep them in <out>/<target>/files/ as .quarantine)")

    g = p.add_argument_group("detection")
    g.add_argument("--entropy", action="store_true", help="Also report unnamed high-entropy string literals in JS (noisier, low confidence)")
    g.add_argument("--no-signature-api-keys", dest="signatures", action="store_false", help="Disable provider signature rules")
    g.add_argument("--signature-api-keys", dest="signatures", action="store_true", help=argparse.SUPPRESS)
    g.add_argument("--ignore", action="append", default=[], metavar="REGEX", help="Suppress findings whose value or URL matches REGEX. Repeatable.")
    g.add_argument("--ignore-file", metavar="FILE", help="File of suppression regexes, one per line")
    g.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"], default="low", help="Lowest severity printed to the terminal (all are written to files)")
    g.add_argument("--redact", action="store_true", help="Mask secret values in output files")

    g = p.add_argument_group("HTTP")
    g.add_argument("-c", "--concurrency", type=int, default=16, help="Concurrent requests per target")
    g.add_argument("-p", "--parallel", type=int, default=3, help="Targets crawled at the same time")
    g.add_argument("--delay", type=float, default=0.0, help="Delay between requests to the same target (seconds)")
    g.add_argument("--polite", action="store_true", help="Enable AutoThrottle (slower, gentler on fragile targets)")
    g.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout")
    g.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'", help="Extra request header (e.g. for authenticated crawling). Repeatable.")
    g.add_argument("--cookie", default="", help="Cookie header value for authenticated crawling")
    g.add_argument("--proxy", default="", help="HTTP proxy, e.g. http://127.0.0.1:8080 for Burp")
    g.add_argument("--user-agent", default="", help="Custom User-Agent")
    g.add_argument("--random-user-agent", action="store_true", help="Rotate common browser User-Agents")

    g = p.add_argument_group("output")
    g.add_argument("--no-stream-findings", action="store_true", help="Don't write findings.jsonl while crawling")
    g.add_argument("--include-urls", action="store_true", help="Include crawled URLs and form field names in results.json")
    g.add_argument("--include-comments", action="store_true", help="Include HTML comments in results.json")
    g.add_argument("--include-external", action="store_true", help=argparse.SUPPRESS)
    g.add_argument("-q", "--quiet", action="store_true", help="No progress line")
    g.add_argument("--verbose", action="store_true", help="Scrapy logging")

    g = p.add_argument_group("optional LLM triage (post-crawl, low/medium generic findings only)")
    g.add_argument("-llm", "--llm", default="", help="OpenAI-compatible endpoint or host:port (Ollama /api/generate also supported)")
    g.add_argument("--llm-model", default="", help="Model name (required with --llm)")
    g.add_argument("--llm-timeout", type=float, default=6.0, help="Seconds per LLM request")
    g.add_argument("--llm-max-checks", type=int, default=0, help="0 = unlimited")
    g.add_argument("--llm-validate-all", action="store_true", help="Also check high-confidence and provider findings")
    g.add_argument("--no-llm-relaxed", action="store_true", help=argparse.SUPPRESS)
    g.add_argument("--test", "--llm-debug", dest="llm_debug", action="store_true", help="Print LLM prompts/answers")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    _short_metavars(p)
    return p


_METAVARS = {"output": "DIR", "exiftool": "PATH", "cookie": "'k=v; ...'", "proxy": "URL", "user_agent": "UA",
             "llm": "URL", "llm_model": "NAME"}


def _short_metavars(p):
    """N / SECS / BYTES in the help instead of MAX_PAGES, MAX_TEXT_BYTES ..."""
    for a in p._actions:
        if a.metavar is not None or not a.option_strings or a.nargs == 0:
            continue
        if a.dest in _METAVARS:
            a.metavar = _METAVARS[a.dest]
        elif "bytes" in a.dest:
            a.metavar = "BYTES"
        elif a.dest in {"max_time", "timeout", "delay", "llm_timeout"}:
            a.metavar = "SECS"
        elif a.type in (int, float):
            a.metavar = "N"


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #


def quick_help(parser):
    """No arguments: the full option list plus examples (same as -h)."""
    parser.print_help()


def _safe_console():
    # Windows consoles/redirects using cp1252 can't print '≤' or non-ASCII
    # findings; replace what can't be encoded instead of crashing mid-run.
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    if os.name == "nt" and sys.stdout.isatty():
        os.system("")  # switches older Windows consoles (conhost) to ANSI colour mode


def main(argv=None):
    _safe_console()
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv:
        quick_help(parser)
        return 0
    args = parser.parse_args(argv)
    if args.llm and not args.llm_model:
        parser.error("--llm-model is required when --llm is provided")
    try:
        targets = load_targets(args, merge=not args.no_merge_hosts)
    except OSError as exc:
        parser.error(f"can't read target list: {exc}")
    if not targets:
        parser.error("no targets given (positional, -l FILE, or - for stdin)")

    headers = {}
    for h in args.header:
        if ":" not in h:
            parser.error(f"bad header {h!r}, expected 'Name: value'")
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    ignore = list(args.ignore)
    if args.ignore_file:
        if not os.path.isfile(args.ignore_file):
            parser.error(f"--ignore-file not found: {args.ignore_file}")
        with open(args.ignore_file, encoding="utf-8-sig") as fh:
            ignore += [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
    for rx in ignore:
        try:
            re.compile(rx)
        except re.error as exc:
            parser.error(f"bad --ignore regex {rx!r}: {exc}")
    # Never report the credentials we were given ourselves.
    suppress = [v for v in headers.values()] + [c.split("=", 1)[-1] for c in args.cookie.split(";") if "=" in c]
    suppress += [v.split()[-1] for v in headers.values() if " " in v]

    out_dir = args.output or time.strftime("recon-%Y%m%d-%H%M%S")
    os.makedirs(out_dir, exist_ok=True)

    opts = SimpleNamespace(
        max_pages=max(1, args.max_pages), max_assets=max(0, args.max_assets), max_depth=max(0, args.max_depth),
        max_per_template=max(1, args.max_per_template), include_subdomains=args.include_subdomains, seed=args.seed,
        max_text_bytes=args.max_text_bytes, max_asset_bytes=args.max_asset_bytes, max_map_bytes=args.max_map_bytes,
        probe=args.probe, probe_sourcemaps=args.probe_sourcemaps, include_vendor=args.include_vendor,
        max_subdomains=max(0, args.max_subdomains),
        entropy=args.entropy, signatures=args.signatures, ignore_patterns=ignore, suppress_values=suppress,
        redact=args.redact, include_urls=args.include_urls, include_comments=args.include_comments,
        files=args.files, files_images=args.files_images, max_files=max(0, args.max_files), max_images=max(0, args.max_images),
        max_file_bytes=max(1000, args.max_file_bytes), files_any_host=args.files_any_host, files_root=os.path.abspath(out_dir),
    )
    if args.files_images and not args.files:
        opts.files = False  # images only
    return run(targets, opts, args, headers, out_dir)


def run(targets, opts, args, headers, out_dir):
    from scrapy.utils.reactor import install_reactor

    install_reactor("twisted.internet.asyncioreactor.AsyncioSelectorReactor")
    from scrapy.crawler import CrawlerProcess

    from .crawl import TargetSpider

    tty = sys.stdout.isatty() and not args.quiet
    settings = {
        "DOWNLOADER_MIDDLEWARES": {"reconspider.cli.RequestDecorator": 560},  # sees an answer before the retry middleware (550) does
        "RS_USER_AGENT": args.user_agent,
        "RS_RANDOM_UA": args.random_user_agent,
        "RS_HEADERS": headers,
        "RS_COOKIE": args.cookie,
        "RS_PROXY": args.proxy,
        "USER_AGENT": args.user_agent or DEFAULT_UA,
        "ROBOTSTXT_OBEY": False,
        "COOKIES_ENABLED": True,
        # Per crawler (= per target): -c is the cap for each target, also across
        # its subdomains/CDN hosts. Was c*parallel per target.
        "CONCURRENT_REQUESTS": max(1, args.concurrency),
        "CONCURRENT_REQUESTS_PER_DOMAIN": max(1, args.concurrency),
        "DOWNLOAD_DELAY": args.delay,
        "RANDOMIZE_DOWNLOAD_DELAY": True,
        "AUTOTHROTTLE_ENABLED": args.polite,
        "AUTOTHROTTLE_START_DELAY": 0.5,
        "AUTOTHROTTLE_TARGET_CONCURRENCY": 4.0,
        "DOWNLOAD_TIMEOUT": args.timeout,
        "RETRY_TIMES": 1,
        "REDIRECT_MAX_TIMES": 5,
        "DOWNLOAD_MAXSIZE": max(args.max_text_bytes, args.max_asset_bytes, args.max_map_bytes),
        "DOWNLOAD_WARNSIZE": 0,
        "DOWNLOAD_FAIL_ON_DATALOSS": False,
        "DEPTH_LIMIT": 0,
        "DEPTH_PRIORITY": 0,
        "CLOSESPIDER_TIMEOUT": max(0, args.max_time),
        "TELNETCONSOLE_ENABLED": False,
        "MEMUSAGE_ENABLED": False,  # needs 'resource' (POSIX) or psutil; on Windows it only printed a warning
        "LOGSTATS_INTERVAL": 0,
        "DNSCACHE_ENABLED": True,
        "REACTOR_THREADPOOL_MAXSIZE": 20,
        "LOG_ENABLED": args.verbose,
        "LOG_LEVEL": "INFO" if args.verbose else "ERROR",
        "REQUEST_FINGERPRINTER_IMPLEMENTATION": "2.7",
    }
    settings["LOG_INSTALL_ROOT_HANDLER"] = args.verbose
    settings["TWISTED_REACTOR"] = "twisted.internet.asyncioreactor.AsyncioSelectorReactor"
    if not args.verbose:
        import logging
        import warnings

        warnings.filterwarnings("ignore", module="scrapy")
        logging.getLogger("scrapy").setLevel(logging.ERROR)
        logging.getLogger("twisted").setLevel(logging.ERROR)
        logging.getLogger("py.warnings").setLevel(logging.ERROR)

    started = time.time()
    stream = None if args.no_stream_findings else open(os.path.join(out_dir, "findings.jsonl"), "w", encoding="utf-8")
    from .output import prepare

    streamed = set()

    def sink(spider, finding):
        key = (finding["rule"], finding["value"])
        if key in streamed:
            return  # same finding already written for another target
        streamed.add(key)
        if stream:
            row = prepare([finding], opts.redact)[0]
            row = {k: v for k, v in row.items() if k not in {"occurrences", "locations"}}
            row["target"] = spider.target
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            stream.flush()

    process = CrawlerProcess(settings)
    from twisted.internet import defer, reactor, task

    sem = defer.DeferredSemaphore(max(1, args.parallel))
    state = {"stopping": False, "active": [], "done": 0, "results": [], "raw": {}}

    if tty:
        print(color(f"{APP_NAME} v{APP_VERSION}", "bold"), f"| {len(targets)} target(s) | parallel={args.parallel} c={args.concurrency} "
              f"| per-target: pages≤{opts.max_pages} assets≤{opts.max_assets} depth≤{opts.max_depth} time≤{args.max_time}s | out={out_dir}")

    def finish_target(result, crawler):
        from twisted.python.failure import Failure

        if isinstance(result, Failure):
            print(f"\n[!] crawl error: {result.getErrorMessage()}", file=sys.stderr)
            if args.verbose:
                print(result.getTraceback(), file=sys.stderr)
        spider = getattr(crawler, "spider", None)
        if spider in state["active"]:
            state["active"].remove(spider)
        state["done"] += 1
        if spider is None:
            return
        reason = (crawler.stats.get_value("finish_reason") if crawler.stats else None) or "finished"
        if spider.downloads:
            from twisted.internet.threads import deferToThread

            d = deferToThread(analyze_files, spider, args)
            d.addCallback(lambda out: apply_file_results(spider, out))
            d.addErrback(lambda f: print(f"\n[!] file analysis failed for {spider.target}: {f.getErrorMessage()}", file=sys.stderr))
            d.addBoth(lambda _: write_done(spider, reason))
            return d
        write_done(spider, reason)

    def write_done(spider, reason):
        res = target_result(spider, opts, reason)
        if args.llm:
            state["raw"][spider.target] = list(spider.findings.values())
        write_target(out_dir, res)
        state["results"].append(res)
        s = res["summary"]["by_severity"]
        line = (f"[{state['done']}/{len(targets)}] {spider.target}  pages={spider.stats['pages_fetched']} assets={spider.stats['assets_fetched']} "
                f"{res['stats']['elapsed_seconds']}s  crit={s['critical']} high={s['high']} med={s['medium']} low={s['low']} info={s['info']}"
                + (f"  (redirected off-site to {spider.redirected_to})" if spider.redirected_to else "")
                + (f"  UNREACHABLE: {spider.start_error}" if not spider.start_ok and spider.start_error else "")
                + (f"  [{reason}]" if reason not in {"finished"} else ""))
        if tty:
            sys.stdout.write("\r\033[2K")
        print(line)
        sys.stdout.flush()

    def analyze_files(spider, args):
        from .files import FileAnalyzer

        fa = FileAnalyzer(target_host=spider.scope.host, exiftool=False if args.no_exiftool else args.exiftool,
                          detector_kwargs={"signatures": opts.signatures, "ignore_patterns": opts.ignore_patterns, "suppress_values": opts.suppress_values})
        if not state.get("exif_noted"):
            state["exif_noted"] = True
            print(f"\n[files] {fa.exif_status}")
        findings, records, inv = fa.analyze(spider.downloads)
        return findings, records, inv, fa.exif_status

    def apply_file_results(spider, out):
        findings, records, inv, status = out
        for rec in records:  # all URLs that served the same file
            src = next((d for d in spider.downloads if d["path"] == rec["saved_as"]), None)
            if src:
                rec["urls"] = src["urls"]
        spider.record(findings)  # reactor thread: safe for the stream writer
        spider.file_records = records
        spider.file_inventory = inv
        spider.stats["files_exiftool"] = status
        if args.delete_files:
            for d in spider.downloads:
                try:
                    os.remove(d["path"])
                except OSError:
                    pass

    def crawl_one(target):
        if state["stopping"]:
            return defer.succeed(None)
        url, assumed, seeds = target
        crawler = process.create_crawler(TargetSpider)
        d = process.crawl(crawler, target=url, opts=opts, sink=sink, scheme_assumed=assumed, extra_seeds=seeds)
        # spider exists once crawl() has started
        reactor.callLater(0, lambda: state["active"].append(crawler.spider) if getattr(crawler, "spider", None) else None)
        d.addBoth(finish_target, crawler)
        return d

    def progress():
        if not tty:
            return
        act = [s for s in state["active"] if s is not None]
        parts = [f"{urlparse(s.target).hostname}:{s.stats['pages_fetched']}p/{s.stats['assets_fetched']}a/{len(s.findings)}f" for s in act[:4]]
        line = f"  {state['done']}/{len(targets)} done | {int(time.time() - started)}s | " + "  ".join(parts)
        try:
            width = os.get_terminal_size().columns
        except OSError:
            width = 120
        sys.stdout.write("\r\033[2K" + line[: width - 1])
        sys.stdout.flush()

    ticker = task.LoopingCall(progress)

    def all_done(_):
        if ticker.running:
            ticker.stop()
        reactor.callWhenRunning(lambda: reactor.running and reactor.stop())

    def launch():
        deferreds = [sem.run(crawl_one, t) for t in targets]
        defer.DeferredList(deferreds, consumeErrors=True).addBoth(all_done)

    reactor.callWhenRunning(launch)

    def on_sigint(signum, frame):
        if not state["stopping"]:
            state["stopping"] = True
            sys.stdout.write("\nCtrl+C: stopping crawls and writing results (press again to abort)...\n")
            sys.stdout.flush()
            reactor.callFromThread(lambda: [c.stop() for c in list(process.crawlers)])
        else:
            reactor.callFromThread(reactor.stop)

    prev = signal.signal(signal.SIGINT, on_sigint)
    try:
        if tty:
            reactor.callWhenRunning(ticker.start, 0.5, False)
        process.start(stop_after_crawl=False, install_signal_handlers=False)
    finally:
        signal.signal(signal.SIGINT, prev)
        if stream:
            stream.close()

    results = state["results"]
    if args.llm and results:
        from .llm import triage

        print(f"LLM triage via {args.llm} ({args.llm_model}) ...")
        from .output import counts

        for res in results:
            # Triage the real values: with --redact, res["findings"] are masked
            # ("****") and the LLM would wrongly reject them.
            raw = state["raw"].get(res["target"], [])
            try:
                kept, st = triage(raw, args.llm, args.llm_model, args.llm_timeout, args.llm_max_checks, args.llm_validate_all, args.llm_debug)
            except Exception as exc:  # noqa: BLE001 - never lose the scan results over triage
                print(f"  {res['target']}: LLM triage failed ({exc}); findings kept unfiltered", file=sys.stderr)
                continue
            res["findings"] = prepare(kept, opts.redact)
            res["llm"] = st
            by_sev, by_cat = counts(kept)
            res["summary"] = {"by_severity": by_sev, "by_category": by_cat, "total": len(kept)}
            write_target(out_dir, res)
            print(f"  {res['target']}: checked={st['checked']} confirmed={st['yes']} dropped={st['no']} errors={st['errors']} kept={len(kept)}")

    from .domains import inventory, lookalike_findings

    extra = lookalike_findings(results)
    inv = inventory(results)
    summary = write_summary(out_dir, results, started, opts, extra_findings=extra, inventory=inv)
    if inv["shared_bundles"]:
        top = inv["shared_bundles"][0]
        print(f"Shared build: {top[0]} served by {len(top[1])} hosts (see report.md)")
    if inv["subdomains"]:
        print(f"Discovered {len(inv['subdomains'])} other host(s) on target domains (summary.json -> inventory.subdomains)")
    print()
    print(color("Findings", "bold"), f"(≥{args.min_severity}; everything is in {out_dir}/summary.json and report.md)")
    print_findings_table(summary["findings"], min_sev=args.min_severity)
    sev = summary["by_severity"]
    print(f"\nTotal: crit={sev['critical']} high={sev['high']} med={sev['medium']} low={sev['low']} info={sev['info']} "
          f"| {len(results)}/{len(targets)} targets | {summary['elapsed_seconds']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
