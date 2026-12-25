"""Requests a script makes, read from its source: method, path, field names.

Works on minified bundles. A part of a path that is only known at run time
becomes ``{}``: ``axios.post(`/orders/${id}/refund`, {reason:e})`` gives
``POST /orders/{}/refund`` with the field ``reason``.
"""

import re

_STR = r"""(?:"[^"\\\n]{0,300}"|'[^'\\\n]{0,300}'|`[^`\\]{0,300}`)"""
_EXPR = r"""[\w$.!?]{1,60}(?:\([^()]{0,60}\)|\[[^\[\]]{0,40}\])?"""
# "/a/"+id+"/b", `/a/${id}`, "/a/".concat(id,"/b"), base+"/a"
_PATH = rf"""(?:{_EXPR}\s*\+\s*)?{_STR}(?:\s*\+\s*(?:{_STR}|{_EXPR})|\.concat\([^()]{{0,200}}\))*"""
_VERB = r"get|post|put|patch|delete|head"

MEMBER_RE = re.compile(rf"""\.({_VERB})\s*(?:<[^<>()]{{0,80}}>)?\(\s*({_PATH})""", re.I)
FETCH_RE = re.compile(rf"""(?<![\w$])(?:window\.)?(fetch|\$fetch|ofetch|axios|request|useFetch|ky|\$\.ajax|\$\.getJSON)\(\s*({_PATH})""")
OPEN_RE = re.compile(rf"""\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*({_PATH})""", re.I)
URL_RE = re.compile(rf"""(?<![\w$])url\s*:\s*({_PATH})""")
METHOD_RE = re.compile(rf"""(?<![\w$])(?:method|type)\s*:\s*["']({_VERB})["']""", re.I)
BASE_RE = re.compile(rf"""(?<![\w$])(?:base_?(?:url|path)|api_?(?:url|base|root|host))["']?\s*[:=]\s*({_STR})""", re.I)
BODY_RE = re.compile(r"""(?<![\w$])(?:body|data|params|json|variables)\s*:\s*(?:JSON\.stringify\(\s*)?\{""")

_PIECE_RE = re.compile(rf"""{_STR}|{_EXPR}""")
_GOOD_PATH = re.compile(r"^/(?!/)[\w.{}~%@:;,=+-]*(?:/[\w.{}~%@:;,=+-]*)*$")
_NOT_API = re.compile(r"(?i)\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|html?|mp4|webm|pdf|txt|xml|wasm|d\.ts)$")
_NAME = re.compile(r"""\s*(?:\.\.\.[^,{}]{0,60}|["']?([A-Za-z_$][\w$-]{0,60})["']?\s*(?=[:,}]))""")


def _join(expr):
    """The text of a path expression, with {} for what is not known."""
    out = []
    concat = expr.find(".concat(")
    if concat > 0 and expr[concat - 1] in "\"'`":
        expr = expr[:concat] + "+" + expr[concat + 8 :].rstrip(") ").replace(",", "+")
    for m in _PIECE_RE.finditer(expr):
        piece = m.group(0)
        if piece[0] in "\"'":
            out.append(piece[1:-1])
        elif piece[0] == "`":
            out.append(re.sub(r"\$\{[^{}]*\}", "{}", piece[1:-1]))
        else:
            out.append("{}")
    return re.sub(r"(?:\{\})+", "{}", "".join(out))


def _clean(expr):
    """(path, query names) of an expression, or None when it is no address."""
    text = _join(expr).strip()
    m = re.match(r"(?i)https?://[^/{}\s]+", text)
    host = m.group(0) if m else ""
    text = text[len(host) :]
    if text.startswith("{}/"):  # base address kept in a variable
        text = text[2:]
    path, _, query = text.partition("?")
    path = path.split("#", 1)[0]
    if not _GOOD_PATH.match(path) or len(path) < 3 or _NOT_API.search(path) or not re.search(r"[A-Za-z]{2}", path):
        return None
    names = [n for n in (p.partition("=")[0] for p in query.split("&")) if re.fullmatch(r"[A-Za-z_][\w.\[\]-]{0,60}", n)]
    return host + path, names


def _fields(text, at):
    """Names in the object literal that opens at a position, not in nested ones."""
    names, depth, i, end = [], 0, at, min(len(text), at + 1500)
    expect = False
    while i < end:
        c = text[i]
        if c in "\"'`" and not expect:
            j = text.find(c, i + 1, end)
            i = end if j < 0 else j + 1
            continue
        if c in "{[(":
            depth += 1
            expect = c == "{" and depth == 1
        elif c in "}])":
            depth -= 1
            if depth <= 0:
                break
        elif c == "," and depth == 1:
            expect = True
        elif expect and not c.isspace():
            m = _NAME.match(text, i)
            if m and m.group(1):
                names.append(m.group(1))
                i = m.end()
            elif m:
                i = m.end()
            expect = False
            continue
        i += 1
    return names[:40]


def find_calls(text):
    """Yields (method, path, sorted field names) for each request in a script."""
    seen = {}

    def add(method, expr, fields=()):
        got = _clean(expr)
        if got:
            seen.setdefault((method.upper(), got[0]), set()).update(got[1], fields)

    def options(at):
        """Method and fields of the options that follow an address."""
        rest = text[at : at + 700]
        # They end with the call; a method of the next one is not theirs.
        depth = 1
        for i, c in enumerate(rest):
            depth += (c in "({[") - (c in ")}]")
            if depth <= 0:
                rest = rest[:i]
                break
        m, body = METHOD_RE.search(rest), BODY_RE.search(rest)
        return (m.group(1) if m else ""), (_fields(rest, body.end() - 1) if body else [])

    lower = text.lower()
    if any("." + v + "(" in lower or "." + v + "<" in lower for v in _VERB.split("|")):
        for m in MEMBER_RE.finditer(text):
            fields = []
            follow = re.compile(r"\s*,\s*(?:JSON\.stringify\(\s*)?\{").match(text, m.end())
            if follow and m.group(1).lower() in ("post", "put", "patch"):
                fields = _fields(text, follow.end() - 1)
            elif follow:
                fields = options(m.end())[1]
            add(m.group(1), m.group(2), fields)
    for m in FETCH_RE.finditer(text):
        method, fields = options(m.end())
        add(method or "GET", m.group(2), fields)
    if ".open(" in text:
        for m in OPEN_RE.finditer(text):
            add(m.group(1), m.group(2))
    for m in URL_RE.finditer(text):
        # The options of a request in any order: {method:"POST",url:"/x",data:{...}}
        start = text.rfind("{", max(0, m.start() - 250), m.start())
        before = text[start : m.start()] if start >= 0 else ""
        after_method, fields = options(m.end())
        method = METHOD_RE.search(before)
        body = BODY_RE.search(before)
        if method or after_method or fields or body:
            add((method.group(1) if method else after_method) or "GET", m.group(1), fields or (_fields(before, body.end() - 1) if body else []))
    for (method, path), fields in seen.items():
        yield method, path, sorted(fields)


def find_bases(text):
    """Base addresses a script puts before its paths."""
    out = set()
    for m in BASE_RE.finditer(text):
        value = _join(m.group(1))
        if re.match(r"(?i)(?:https?://[\w.:-]+(?:/[\w./-]*)?|/[\w./-]{2,80})$", value):
            out.add(value)
    return out
