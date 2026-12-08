# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "cmarkgfm==2024.11.20",
# ]
# ///
"""Repository hygiene, secret-scan, and GitHub-Flavored Markdown link/anchor verifier."""

import fnmatch
import html
import html.entities
import html.parser
import inspect
import ipaddress
import math
import os
import posixpath
import re
import subprocess
import sys
import urllib.parse

import cmarkgfm


def list_tree(rev: str):
    raw_tree = subprocess.check_output(["git", "ls-tree", "-r", "-z", rev])
    entries = []
    for record in raw_tree.split(b"\x00"):
        if not record:
            continue
        meta, path_bytes = record.split(b"\t", 1)
        mode, obj_type, sha = meta.decode("ascii").split(" ")
        rel_path = path_bytes.decode("utf-8", errors="surrogateescape")
        entries.append((mode, obj_type, sha, rel_path))
    return entries


def read_blob(sha: str) -> bytes:
    return subprocess.check_output(["git", "cat-file", "blob", sha])


def commit_exists(rev: str) -> bool:
    return (
        subprocess.run(
            ["git", "cat-file", "-e", f"{rev}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


FORBIDDEN_DIRS = frozenset(("sessions", "projected", "tmp", "temp", "scratch"))
FORBIDDEN_PATTERNS = (
    "host.toml",
    "host.*.toml",
    "auth.json",
    "auth.*.json",
    "trust.json",
    "models-store.json",
    ".env",
    ".env.*",
    "*.secret",
    "*.secret.*",
    "*.key",
    "*.pem",
    "*.crt",
    "*.age",
    "*.local",
    "*.local.*",
    "*.tmp",
    ".sheba-tmp-*",
    "*.temp",
    "*.bak",
    "*.bak.*",
    "*.orig",
    "*.rej",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.db-journal",
    "*.sqlite",
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.sqlite-journal",
    "*.sqlite3",
    "*.sqlite3-wal",
    "*.sqlite3-shm",
    "*.sqlite3-journal",
    "*.pid",
    "*.sock",
    "*.log",
)

BYTE_RULES = (
    ("private-key-header", re.compile(rb"-----BEGIN (ENCRYPTED |(RSA |EC |DSA |OPENSSH |PGP )?)PRIVATE KEY( BLOCK)?-----")),
    ("sk-api-token", re.compile(rb"(^|[^A-Za-z0-9_-])sk-(proj-|ant-api[0-9]{2}-)?[A-Za-z0-9_-]{20,}")),
    ("github-token", re.compile(rb"(^|[^A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws-access-key", re.compile(rb"(^|[^A-Za-z0-9])AKIA[0-9A-Z]{16}([^A-Za-z0-9]|$)")),
    ("slack-token", re.compile(rb"(^|[^A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{16,}")),
    ("google-api-key", re.compile(rb"(^|[^A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}([^A-Za-z0-9_-]|$)")),
    ("basic-auth-url", re.compile(rb"(https?|socks5h?)://[^\s:/@<>]+:[^\s@<>]{6,}@")),
    ("bearer-token", re.compile(rb"authorization:\s*bearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE)),
)


def scan_blob_bytes(raw: bytes):
    """Scan raw bytes plus supported text encodings; return `(matched_rules, encoding_kind)`."""
    matched = {name for name, pat in BYTE_RULES if pat.search(raw)}
    decoded_text = None
    kind = "raw-byte-only"

    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            decoded_text = raw.decode("utf-32")
            kind = "utf-32"
        except UnicodeDecodeError:
            decoded_text = None
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            decoded_text = raw.decode("utf-16")
            kind = "utf-16"
        except UnicodeDecodeError:
            decoded_text = None
    elif b"\x00" not in raw:
        try:
            decoded_text = raw.decode("utf-8")
            kind = "utf-8"
        except UnicodeDecodeError:
            decoded_text = None
    elif len(raw) >= 4 and len(raw) % 2 == 0:
        odd_zeros = raw[1::2].count(0)
        even_zeros = raw[0::2].count(0)
        threshold = len(raw) // 4
        for enc, zeros in (("utf-16-le", odd_zeros), ("utf-16-be", even_zeros)):
            if zeros >= threshold:
                try:
                    candidate = raw.decode(enc)
                except UnicodeDecodeError:
                    continue
                if "\x00" not in candidate:
                    decoded_text = candidate
                    kind = enc
                    break

    if decoded_text is not None:
        utf8_bytes = decoded_text.encode("utf-8", errors="replace")
        for name, pat in BYTE_RULES:
            if pat.search(utf8_bytes):
                matched.add(name)
    if b"\x00" in raw:
        # Always probe UTF-16LE/BE views (aligned & 1-byte shifted) on NUL-bearing blobs
        # independent of primary text classification so alternate views cannot evade detection.
        for offset in (0, 1):
            chunk = raw[offset : len(raw) - ((len(raw) - offset) % 2)]
            if len(chunk) < 4:
                continue
            for enc in ("utf-16-le", "utf-16-be"):
                probe = chunk.decode(enc, errors="ignore").encode("utf-8", errors="replace")
                for name, pat in BYTE_RULES:
                    if pat.search(probe):
                        matched.add(name)

    return sorted(matched), kind


# Strict HTML5 semicolon-terminated character reference decoder:
# - Arbitrary-length numeric references (`&#000000233;`, `&#x000000e9;`) per WHATWG HTML §13.2.5.78-80;
# - Exact named references in `html.entities.html5` (never partially decoding `&copycat;` or `&copy=2`).
STRICT_HTML5_ENTITY_RE = re.compile(r"&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]{1,31});")


def decode_html5_numeric_charref(spec: str) -> str:
    """Decode HTML5 decimal/hex numeric charref spec (without leading `&#` or trailing `;`) safely."""
    if not spec:
        return "\ufffd"
    if spec[0] in ("x", "X"):
        digits = spec[1:].lstrip("0") or "0"
        if len(digits) > 6:
            return "\ufffd"
        cp = int(digits, 16)
    else:
        digits = spec.lstrip("0") or "0"
        if len(digits) > 7:
            return "\ufffd"
        cp = int(digits, 10)
    return html.unescape(f"&#{cp};").replace("\x00", "\ufffd")


def decode_strict_html5_entities(text: str) -> str:
    if "&" not in text:
        return text

    def _replace(match: re.Match) -> str:
        token = match.group(0)
        body = token[1:]
        if body.startswith("#"):
            return decode_html5_numeric_charref(body[1:-1])
        return html.entities.html5.get(body, token)

    return STRICT_HTML5_ENTITY_RE.sub(_replace, text)


SRCSET_WIDTH_RE = re.compile(r"\A[0-9]+w\Z")
SRCSET_HEIGHT_RE = re.compile(r"\A[0-9]+h\Z")
SRCSET_DENSITY_RE = re.compile(r"\A-?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?x\Z")


def parse_srcset(value: str):
    """Parse valid HTML5 `srcset` candidate URLs per WHATWG HTML §4.8.4.2.1 (discarding invalid descriptors)."""
    urls = []
    n = len(value)
    pos = 0
    ws = " \t\n\r\f"
    while pos < n:
        while pos < n and value[pos] in ws + ",":
            pos += 1
        if pos >= n:
            break
        u_start = pos
        while pos < n and value[pos] not in ws:
            pos += 1
        raw_url = value[u_start:pos]
        if raw_url.endswith(","):
            url = raw_url.rstrip(",")
            if url:
                urls.append(url)
            continue

        # Collect descriptor tokens per WHATWG HTML §4.8.4.2.1 state machine (in descriptor / in parens / after descriptor).
        descriptors = []
        state = "in_descriptor"
        cur = []
        while pos < n:
            ch = value[pos]
            if state == "in_descriptor":
                if ch in ws:
                    if cur:
                        descriptors.append("".join(cur))
                        cur.clear()
                        state = "after_descriptor"
                elif ch == ",":
                    pos += 1
                    if cur:
                        descriptors.append("".join(cur))
                        cur.clear()
                    break
                elif ch == "(":
                    cur.append(ch)
                    state = "in_parens"
                else:
                    cur.append(ch)
            elif state == "in_parens":
                if ch == ")":
                    cur.append(ch)
                    state = "in_descriptor"
                else:
                    cur.append(ch)
            else:  # after_descriptor
                if ch not in ws:
                    state = "in_descriptor"
                    continue
            pos += 1
        if cur:
            descriptors.append("".join(cur))

        # Validate descriptors per WHATWG HTML §4.8.4.2.1 Steps 9-10; discard candidate on any error.
        width = None
        density = None
        future_h = None
        error = False
        for tok in descriptors:
            if SRCSET_WIDTH_RE.fullmatch(tok):
                w_digits = tok[:-1].lstrip("0")
                if not w_digits or width is not None or density is not None:
                    error = True
                else:
                    width = w_digits
            elif SRCSET_DENSITY_RE.fullmatch(tok):
                try:
                    d_val = float(tok[:-1])
                except ValueError:
                    error = True
                    continue
                # WHATWG HTML §4.8.4.2.1 Step 9.2 discards density only when < 0 (or non-finite), retaining 0x as a candidate.
                if not math.isfinite(d_val) or d_val < 0 or width is not None or density is not None or future_h is not None:
                    error = True
                else:
                    density = d_val
            elif SRCSET_HEIGHT_RE.fullmatch(tok):
                h_digits = tok[:-1].lstrip("0")
                if not h_digits or future_h is not None or density is not None:
                    error = True
                else:
                    future_h = h_digits
            else:
                error = True
        if future_h is not None and width is None:
            error = True
        if not error and raw_url:
            urls.append(raw_url)
    return urls


CMARK_OPTIONS = cmarkgfm.Options.CMARK_OPT_UNSAFE | cmarkgfm.Options.CMARK_OPT_FOOTNOTES
# Match GitHub GFM §6.11 by enabling `tagfilter` so disallowed raw HTML tags (`plaintext`, `textarea`, `script`, etc.) are escaped.
CMARK_EXTENSIONS = ("table", "autolink", "strikethrough", "tasklist", "tagfilter")
MD_EXTENSIONS = (".md", ".markdown", ".mdown", ".mkd")
HEADING_TAGS = frozenset(("h1", "h2", "h3", "h4", "h5", "h6"))
HTML_HREF_TAGS = frozenset(("a", "link", "area"))
HTML_SRC_TAGS = frozenset(("img", "source", "video", "audio", "embed", "iframe"))
HTML_SRCSET_TAGS = frozenset(("img", "source"))
RAW_SKIP_TAGS = frozenset(("script", "style", "textarea", "title"))


class MarkdownHtmlExtractor(html.parser.HTMLParser):
    """Extract rendered links, custom anchors (`id`/`a[name]`), and heading visible text from cmark-gfm HTML."""

    CDATA_CONTENT_ELEMENTS = ("script", "style")
    RCDATA_CONTENT_ELEMENTS = ("textarea", "title")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._cdata_has_escapable = "escapable" in inspect.signature(self.set_cdata_mode).parameters
        self.targets = []
        self.custom_anchors = set()
        self.headings = []
        self._heading_stack = []
        self._raw_depth = 0

    def parse_starttag(self, i: int) -> int:
        """Override stdlib `parse_starttag` so attribute values use `decode_strict_html5_entities` directly,
        avoiding stdlib `html.unescape` prefix bugs (`&copycat;`) AND Python 3.12 4300-digit `int` DoS on `&#000...233;`.
        """
        self._HTMLParser__starttag_text = None
        endpos = self.check_for_whole_start_tag(i)
        if endpos < 0:
            return endpos
        rawdata = self.rawdata
        self._HTMLParser__starttag_text = rawdata[i:endpos]

        attrs = []
        match = html.parser.tagfind_tolerant.match(rawdata, i + 1)
        assert match, "unexpected call to parse_starttag()"
        k = match.end()
        self.lasttag = tag = match.group(1).lower()
        while k < endpos:
            m = html.parser.attrfind_tolerant.match(rawdata, k)
            if not m:
                break
            attrname, rest, attrvalue = m.group(1, 2, 3)
            if not rest:
                attrvalue = None
            elif attrvalue and (
                (attrvalue[0] == "'" and attrvalue[-1] == "'")
                or (attrvalue[0] == '"' and attrvalue[-1] == '"')
            ):
                attrvalue = attrvalue[1:-1]
            if attrvalue:
                attrvalue = decode_strict_html5_entities(attrvalue)
            attrs.append((attrname.lower(), attrvalue))
            k = m.end()

        end = rawdata[k:endpos].strip()
        if end not in (">", "/>"):
            self.handle_data(rawdata[i:endpos])
            return endpos
        if end.endswith("/>"):
            self.handle_startendtag(tag, attrs)
        else:
            self.handle_starttag(tag, attrs)
            # CPython <= 3.12.11 uses 1-arg `set_cdata_mode(self, elem)`; 3.12.12+ adds keyword `escapable=`.
            if tag in self.CDATA_CONTENT_ELEMENTS or tag == "plaintext":
                if self._cdata_has_escapable:
                    self.set_cdata_mode(tag, escapable=False)
                else:
                    self.set_cdata_mode(tag)
                if tag == "plaintext":
                    self.interesting = re.compile(r"\Z")
            elif tag in self.RCDATA_CONTENT_ELEMENTS:
                if self._cdata_has_escapable:
                    self.set_cdata_mode(tag, escapable=True)
                else:
                    self.set_cdata_mode(tag)
        return endpos

    def handle_starttag(self, tag: str, raw_attrs) -> None:
        t = tag.lower()
        if t in RAW_SKIP_TAGS:
            self._raw_depth += 1
            return
        if self._raw_depth > 0:
            return

        attrs = {}
        for k, v in raw_attrs:
            if k not in attrs:
                attrs[k] = v or ""

        aid = attrs.get("id", "").strip()
        if aid:
            self.custom_anchors.add(aid)
        if t == "a":
            aname = attrs.get("name", "").strip()
            if aname:
                self.custom_anchors.add(aname)

        if t in HTML_HREF_TAGS:
            href = attrs.get("href", "").strip()
            if href:
                self.targets.append(href)
        if t in HTML_SRC_TAGS:
            src = attrs.get("src", "").strip()
            if src:
                self.targets.append(src)
        if t in HTML_SRCSET_TAGS:
            srcset = attrs.get("srcset", "").strip()
            if srcset:
                self.targets.extend(parse_srcset(srcset))

        if t in HEADING_TAGS and not aid:
            self._heading_stack.append((t, []))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in RAW_SKIP_TAGS:
            if self._raw_depth > 0:
                self._raw_depth -= 1
            return
        if self._raw_depth > 0:
            return
        if t in HEADING_TAGS and self._heading_stack:
            for idx in range(len(self._heading_stack) - 1, -1, -1):
                if self._heading_stack[idx][0] == t:
                    _, parts = self._heading_stack.pop(idx)
                    text = "".join(parts).strip()
                    if text:
                        self.headings.append(text)
                    break

    def handle_data(self, data: str) -> None:
        if self._raw_depth == 0 and self._heading_stack:
            self._heading_stack[-1][1].append(data)

    def handle_entityref(self, name: str) -> None:
        if self._raw_depth == 0 and self._heading_stack:
            key = f"{name};"
            self._heading_stack[-1][1].append(html.entities.html5.get(key, f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self._raw_depth == 0 and self._heading_stack:
            self._heading_stack[-1][1].append(decode_html5_numeric_charref(name))


# Exact character-strip table compiled from `github-slugger@2.0.0/regex.js` (Unicode 13.0.0):
# matches all 1,112,064 Unicode scalars with zero divergence (keeping ` `, `-`, `_`, `L*`, `M*`, `Nd`, `Nl`, `Pc`,
# and Unicode 13.0.0 `Alphabetic` symbols such as `Ⓐ`/`ⓐ`, while stripping Unicode 14+ unassigned-in-13.0 chars like `U+0870`).
GH_SLUG_STRIP_RE = re.compile(
    "[^"
    " \\-0-9A-Z_a-z\u00aa\u00b5\u00ba\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u02c1\u02c6-\u02d1\u02e0-\u02e4"
    "\u02ec\u02ee\u0300-\u0374\u0376-\u0377\u037a-\u037d\u037f\u0386\u0388-\u038a\u038c\u038e-\u03a1"
    "\u03a3-\u03f5\u03f7-\u0481\u0483-\u052f\u0531-\u0556\u0559\u0560-\u0588\u0591-\u05bd\u05bf"
    "\u05c1-\u05c2\u05c4-\u05c5\u05c7\u05d0-\u05ea\u05ef-\u05f2\u0610-\u061a\u0620-\u0669\u066e-\u06d3"
    "\u06d5-\u06dc\u06df-\u06e8\u06ea-\u06fc\u06ff\u0710-\u074a\u074d-\u07b1\u07c0-\u07f5\u07fa\u07fd"
    "\u0800-\u082d\u0840-\u085b\u0860-\u086a\u08a0-\u08b4\u08b6-\u08c7\u08d3-\u08e1\u08e3-\u0963"
    "\u0966-\u096f\u0971-\u0983\u0985-\u098c\u098f-\u0990\u0993-\u09a8\u09aa-\u09b0\u09b2\u09b6-\u09b9"
    "\u09bc-\u09c4\u09c7-\u09c8\u09cb-\u09ce\u09d7\u09dc-\u09dd\u09df-\u09e3\u09e6-\u09f1\u09fc\u09fe"
    "\u0a01-\u0a03\u0a05-\u0a0a\u0a0f-\u0a10\u0a13-\u0a28\u0a2a-\u0a30\u0a32-\u0a33\u0a35-\u0a36"
    "\u0a38-\u0a39\u0a3c\u0a3e-\u0a42\u0a47-\u0a48\u0a4b-\u0a4d\u0a51\u0a59-\u0a5c\u0a5e\u0a66-\u0a75"
    "\u0a81-\u0a83\u0a85-\u0a8d\u0a8f-\u0a91\u0a93-\u0aa8\u0aaa-\u0ab0\u0ab2-\u0ab3\u0ab5-\u0ab9"
    "\u0abc-\u0ac5\u0ac7-\u0ac9\u0acb-\u0acd\u0ad0\u0ae0-\u0ae3\u0ae6-\u0aef\u0af9-\u0aff\u0b01-\u0b03"
    "\u0b05-\u0b0c\u0b0f-\u0b10\u0b13-\u0b28\u0b2a-\u0b30\u0b32-\u0b33\u0b35-\u0b39\u0b3c-\u0b44"
    "\u0b47-\u0b48\u0b4b-\u0b4d\u0b55-\u0b57\u0b5c-\u0b5d\u0b5f-\u0b63\u0b66-\u0b6f\u0b71\u0b82-\u0b83"
    "\u0b85-\u0b8a\u0b8e-\u0b90\u0b92-\u0b95\u0b99-\u0b9a\u0b9c\u0b9e-\u0b9f\u0ba3-\u0ba4\u0ba8-\u0baa"
    "\u0bae-\u0bb9\u0bbe-\u0bc2\u0bc6-\u0bc8\u0bca-\u0bcd\u0bd0\u0bd7\u0be6-\u0bef\u0c00-\u0c0c"
    "\u0c0e-\u0c10\u0c12-\u0c28\u0c2a-\u0c39\u0c3d-\u0c44\u0c46-\u0c48\u0c4a-\u0c4d\u0c55-\u0c56"
    "\u0c58-\u0c5a\u0c60-\u0c63\u0c66-\u0c6f\u0c80-\u0c83\u0c85-\u0c8c\u0c8e-\u0c90\u0c92-\u0ca8"
    "\u0caa-\u0cb3\u0cb5-\u0cb9\u0cbc-\u0cc4\u0cc6-\u0cc8\u0cca-\u0ccd\u0cd5-\u0cd6\u0cde\u0ce0-\u0ce3"
    "\u0ce6-\u0cef\u0cf1-\u0cf2\u0d00-\u0d0c\u0d0e-\u0d10\u0d12-\u0d44\u0d46-\u0d48\u0d4a-\u0d4e"
    "\u0d54-\u0d57\u0d5f-\u0d63\u0d66-\u0d6f\u0d7a-\u0d7f\u0d81-\u0d83\u0d85-\u0d96\u0d9a-\u0db1"
    "\u0db3-\u0dbb\u0dbd\u0dc0-\u0dc6\u0dca\u0dcf-\u0dd4\u0dd6\u0dd8-\u0ddf\u0de6-\u0def\u0df2-\u0df3"
    "\u0e01-\u0e3a\u0e40-\u0e4e\u0e50-\u0e59\u0e81-\u0e82\u0e84\u0e86-\u0e8a\u0e8c-\u0ea3\u0ea5"
    "\u0ea7-\u0ebd\u0ec0-\u0ec4\u0ec6\u0ec8-\u0ecd\u0ed0-\u0ed9\u0edc-\u0edf\u0f00\u0f18-\u0f19"
    "\u0f20-\u0f29\u0f35\u0f37\u0f39\u0f3e-\u0f47\u0f49-\u0f6c\u0f71-\u0f84\u0f86-\u0f97\u0f99-\u0fbc"
    "\u0fc6\u1000-\u1049\u1050-\u109d\u10a0-\u10c5\u10c7\u10cd\u10d0-\u10fa\u10fc-\u1248\u124a-\u124d"
    "\u1250-\u1256\u1258\u125a-\u125d\u1260-\u1288\u128a-\u128d\u1290-\u12b0\u12b2-\u12b5\u12b8-\u12be"
    "\u12c0\u12c2-\u12c5\u12c8-\u12d6\u12d8-\u1310\u1312-\u1315\u1318-\u135a\u135d-\u135f\u1380-\u138f"
    "\u13a0-\u13f5\u13f8-\u13fd\u1401-\u166c\u166f-\u167f\u1681-\u169a\u16a0-\u16ea\u16ee-\u16f8"
    "\u1700-\u170c\u170e-\u1714\u1720-\u1734\u1740-\u1753\u1760-\u176c\u176e-\u1770\u1772-\u1773"
    "\u1780-\u17d3\u17d7\u17dc-\u17dd\u17e0-\u17e9\u180b-\u180d\u1810-\u1819\u1820-\u1878\u1880-\u18aa"
    "\u18b0-\u18f5\u1900-\u191e\u1920-\u192b\u1930-\u193b\u1946-\u196d\u1970-\u1974\u1980-\u19ab"
    "\u19b0-\u19c9\u19d0-\u19d9\u1a00-\u1a1b\u1a20-\u1a5e\u1a60-\u1a7c\u1a7f-\u1a89\u1a90-\u1a99\u1aa7"
    "\u1ab0-\u1ac0\u1b00-\u1b4b\u1b50-\u1b59\u1b6b-\u1b73\u1b80-\u1bf3\u1c00-\u1c37\u1c40-\u1c49"
    "\u1c4d-\u1c7d\u1c80-\u1c88\u1c90-\u1cba\u1cbd-\u1cbf\u1cd0-\u1cd2\u1cd4-\u1cfa\u1d00-\u1df9"
    "\u1dfb-\u1f15\u1f18-\u1f1d\u1f20-\u1f45\u1f48-\u1f4d\u1f50-\u1f57\u1f59\u1f5b\u1f5d\u1f5f-\u1f7d"
    "\u1f80-\u1fb4\u1fb6-\u1fbc\u1fbe\u1fc2-\u1fc4\u1fc6-\u1fcc\u1fd0-\u1fd3\u1fd6-\u1fdb\u1fe0-\u1fec"
    "\u1ff2-\u1ff4\u1ff6-\u1ffc\u203f-\u2040\u2054\u2071\u207f\u2090-\u209c\u20d0-\u20f0\u2102\u2107"
    "\u210a-\u2113\u2115\u2119-\u211d\u2124\u2126\u2128\u212a-\u212d\u212f-\u2139\u213c-\u213f"
    "\u2145-\u2149\u214e\u2160-\u2188\u24b6-\u24e9\u2c00-\u2c2e\u2c30-\u2c5e\u2c60-\u2ce4\u2ceb-\u2cf3"
    "\u2d00-\u2d25\u2d27\u2d2d\u2d30-\u2d67\u2d6f\u2d7f-\u2d96\u2da0-\u2da6\u2da8-\u2dae\u2db0-\u2db6"
    "\u2db8-\u2dbe\u2dc0-\u2dc6\u2dc8-\u2dce\u2dd0-\u2dd6\u2dd8-\u2dde\u2de0-\u2dff\u2e2f\u3005-\u3007"
    "\u3021-\u302f\u3031-\u3035\u3038-\u303c\u3041-\u3096\u3099-\u309a\u309d-\u309f\u30a1-\u30fa"
    "\u30fc-\u30ff\u3105-\u312f\u3131-\u318e\u31a0-\u31bf\u31f0-\u31ff\u3400-\u4dbf\u4e00-\u9ffc"
    "\ua000-\ua48c\ua4d0-\ua4fd\ua500-\ua60c\ua610-\ua62b\ua640-\ua672\ua674-\ua67d\ua67f-\ua6f1"
    "\ua717-\ua71f\ua722-\ua788\ua78b-\ua7bf\ua7c2-\ua7ca\ua7f5-\ua827\ua82c\ua840-\ua873\ua880-\ua8c5"
    "\ua8d0-\ua8d9\ua8e0-\ua8f7\ua8fb\ua8fd-\ua92d\ua930-\ua953\ua960-\ua97c\ua980-\ua9c0\ua9cf-\ua9d9"
    "\ua9e0-\ua9fe\uaa00-\uaa36\uaa40-\uaa4d\uaa50-\uaa59\uaa60-\uaa76\uaa7a-\uaac2\uaadb-\uaadd"
    "\uaae0-\uaaef\uaaf2-\uaaf6\uab01-\uab06\uab09-\uab0e\uab11-\uab16\uab20-\uab26\uab28-\uab2e"
    "\uab30-\uab5a\uab5c-\uab69\uab70-\uabea\uabec-\uabed\uabf0-\uabf9\uac00-\ud7a3\ud7b0-\ud7c6"
    "\ud7cb-\ud7fb\uf900-\ufa6d\ufa70-\ufad9\ufb00-\ufb06\ufb13-\ufb17\ufb1d-\ufb28\ufb2a-\ufb36"
    "\ufb38-\ufb3c\ufb3e\ufb40-\ufb41\ufb43-\ufb44\ufb46-\ufbb1\ufbd3-\ufd3d\ufd50-\ufd8f\ufd92-\ufdc7"
    "\ufdf0-\ufdfb\ufe00-\ufe0f\ufe20-\ufe2f\ufe33-\ufe34\ufe4d-\ufe4f\ufe70-\ufe74\ufe76-\ufefc"
    "\uff10-\uff19\uff21-\uff3a\uff3f\uff41-\uff5a\uff66-\uffbe\uffc2-\uffc7\uffca-\uffcf\uffd2-\uffd7"
    "\uffda-\uffdc\U00010000-\U0001000b\U0001000d-\U00010026\U00010028-\U0001003a\U0001003c-\U0001003d"
    "\U0001003f-\U0001004d\U00010050-\U0001005d\U00010080-\U000100fa\U00010140-\U00010174\U000101fd"
    "\U00010280-\U0001029c\U000102a0-\U000102d0\U000102e0\U00010300-\U0001031f\U0001032d-\U0001034a"
    "\U00010350-\U0001037a\U00010380-\U0001039d\U000103a0-\U000103c3\U000103c8-\U000103cf"
    "\U000103d1-\U000103d5\U00010400-\U0001049d\U000104a0-\U000104a9\U000104b0-\U000104d3"
    "\U000104d8-\U000104fb\U00010500-\U00010527\U00010530-\U00010563\U00010600-\U00010736"
    "\U00010740-\U00010755\U00010760-\U00010767\U00010800-\U00010805\U00010808\U0001080a-\U00010835"
    "\U00010837-\U00010838\U0001083c\U0001083f-\U00010855\U00010860-\U00010876\U00010880-\U0001089e"
    "\U000108e0-\U000108f2\U000108f4-\U000108f5\U00010900-\U00010915\U00010920-\U00010939"
    "\U00010980-\U000109b7\U000109be-\U000109bf\U00010a00-\U00010a03\U00010a05-\U00010a06"
    "\U00010a0c-\U00010a13\U00010a15-\U00010a17\U00010a19-\U00010a35\U00010a38-\U00010a3a\U00010a3f"
    "\U00010a60-\U00010a7c\U00010a80-\U00010a9c\U00010ac0-\U00010ac7\U00010ac9-\U00010ae6"
    "\U00010b00-\U00010b35\U00010b40-\U00010b55\U00010b60-\U00010b72\U00010b80-\U00010b91"
    "\U00010c00-\U00010c48\U00010c80-\U00010cb2\U00010cc0-\U00010cf2\U00010d00-\U00010d27"
    "\U00010d30-\U00010d39\U00010e80-\U00010ea9\U00010eab-\U00010eac\U00010eb0-\U00010eb1"
    "\U00010f00-\U00010f1c\U00010f27\U00010f30-\U00010f50\U00010fb0-\U00010fc4\U00010fe0-\U00010ff6"
    "\U00011000-\U00011046\U00011066-\U0001106f\U0001107f-\U000110ba\U000110d0-\U000110e8"
    "\U000110f0-\U000110f9\U00011100-\U00011134\U00011136-\U0001113f\U00011144-\U00011147"
    "\U00011150-\U00011173\U00011176\U00011180-\U000111c4\U000111c9-\U000111cc\U000111ce-\U000111da"
    "\U000111dc\U00011200-\U00011211\U00011213-\U00011237\U0001123e\U00011280-\U00011286\U00011288"
    "\U0001128a-\U0001128d\U0001128f-\U0001129d\U0001129f-\U000112a8\U000112b0-\U000112ea"
    "\U000112f0-\U000112f9\U00011300-\U00011303\U00011305-\U0001130c\U0001130f-\U00011310"
    "\U00011313-\U00011328\U0001132a-\U00011330\U00011332-\U00011333\U00011335-\U00011339"
    "\U0001133b-\U00011344\U00011347-\U00011348\U0001134b-\U0001134d\U00011350\U00011357"
    "\U0001135d-\U00011363\U00011366-\U0001136c\U00011370-\U00011374\U00011400-\U0001144a"
    "\U00011450-\U00011459\U0001145e-\U00011461\U00011480-\U000114c5\U000114c7\U000114d0-\U000114d9"
    "\U00011580-\U000115b5\U000115b8-\U000115c0\U000115d8-\U000115dd\U00011600-\U00011640\U00011644"
    "\U00011650-\U00011659\U00011680-\U000116b8\U000116c0-\U000116c9\U00011700-\U0001171a"
    "\U0001171d-\U0001172b\U00011730-\U00011739\U00011800-\U0001183a\U000118a0-\U000118e9"
    "\U000118ff-\U00011906\U00011909\U0001190c-\U00011913\U00011915-\U00011916\U00011918-\U00011935"
    "\U00011937-\U00011938\U0001193b-\U00011943\U00011950-\U00011959\U000119a0-\U000119a7"
    "\U000119aa-\U000119d7\U000119da-\U000119e1\U000119e3-\U000119e4\U00011a00-\U00011a3e\U00011a47"
    "\U00011a50-\U00011a99\U00011a9d\U00011ac0-\U00011af8\U00011c00-\U00011c08\U00011c0a-\U00011c36"
    "\U00011c38-\U00011c40\U00011c50-\U00011c59\U00011c72-\U00011c8f\U00011c92-\U00011ca7"
    "\U00011ca9-\U00011cb6\U00011d00-\U00011d06\U00011d08-\U00011d09\U00011d0b-\U00011d36\U00011d3a"
    "\U00011d3c-\U00011d3d\U00011d3f-\U00011d47\U00011d50-\U00011d59\U00011d60-\U00011d65"
    "\U00011d67-\U00011d68\U00011d6a-\U00011d8e\U00011d90-\U00011d91\U00011d93-\U00011d98"
    "\U00011da0-\U00011da9\U00011ee0-\U00011ef6\U00011fb0\U00012000-\U00012399\U00012400-\U0001246e"
    "\U00012480-\U00012543\U00013000-\U0001342e\U00014400-\U00014646\U00016800-\U00016a38"
    "\U00016a40-\U00016a5e\U00016a60-\U00016a69\U00016ad0-\U00016aed\U00016af0-\U00016af4"
    "\U00016b00-\U00016b36\U00016b40-\U00016b43\U00016b50-\U00016b59\U00016b63-\U00016b77"
    "\U00016b7d-\U00016b8f\U00016e40-\U00016e7f\U00016f00-\U00016f4a\U00016f4f-\U00016f87"
    "\U00016f8f-\U00016f9f\U00016fe0-\U00016fe1\U00016fe3-\U00016fe4\U00016ff0-\U00016ff1"
    "\U00017000-\U000187f7\U00018800-\U00018cd5\U00018d00-\U00018d08\U0001b000-\U0001b11e"
    "\U0001b150-\U0001b152\U0001b164-\U0001b167\U0001b170-\U0001b2fb\U0001bc00-\U0001bc6a"
    "\U0001bc70-\U0001bc7c\U0001bc80-\U0001bc88\U0001bc90-\U0001bc99\U0001bc9d-\U0001bc9e"
    "\U0001d165-\U0001d169\U0001d16d-\U0001d172\U0001d17b-\U0001d182\U0001d185-\U0001d18b"
    "\U0001d1aa-\U0001d1ad\U0001d242-\U0001d244\U0001d400-\U0001d454\U0001d456-\U0001d49c"
    "\U0001d49e-\U0001d49f\U0001d4a2\U0001d4a5-\U0001d4a6\U0001d4a9-\U0001d4ac\U0001d4ae-\U0001d4b9"
    "\U0001d4bb\U0001d4bd-\U0001d4c3\U0001d4c5-\U0001d505\U0001d507-\U0001d50a\U0001d50d-\U0001d514"
    "\U0001d516-\U0001d51c\U0001d51e-\U0001d539\U0001d53b-\U0001d53e\U0001d540-\U0001d544\U0001d546"
    "\U0001d54a-\U0001d550\U0001d552-\U0001d6a5\U0001d6a8-\U0001d6c0\U0001d6c2-\U0001d6da"
    "\U0001d6dc-\U0001d6fa\U0001d6fc-\U0001d714\U0001d716-\U0001d734\U0001d736-\U0001d74e"
    "\U0001d750-\U0001d76e\U0001d770-\U0001d788\U0001d78a-\U0001d7a8\U0001d7aa-\U0001d7c2"
    "\U0001d7c4-\U0001d7cb\U0001d7ce-\U0001d7ff\U0001da00-\U0001da36\U0001da3b-\U0001da6c\U0001da75"
    "\U0001da84\U0001da9b-\U0001da9f\U0001daa1-\U0001daaf\U0001e000-\U0001e006\U0001e008-\U0001e018"
    "\U0001e01b-\U0001e021\U0001e023-\U0001e024\U0001e026-\U0001e02a\U0001e100-\U0001e12c"
    "\U0001e130-\U0001e13d\U0001e140-\U0001e149\U0001e14e\U0001e2c0-\U0001e2f9\U0001e800-\U0001e8c4"
    "\U0001e8d0-\U0001e8d6\U0001e900-\U0001e94b\U0001e950-\U0001e959\U0001ee00-\U0001ee03"
    "\U0001ee05-\U0001ee1f\U0001ee21-\U0001ee22\U0001ee24\U0001ee27\U0001ee29-\U0001ee32"
    "\U0001ee34-\U0001ee37\U0001ee39\U0001ee3b\U0001ee42\U0001ee47\U0001ee49\U0001ee4b"
    "\U0001ee4d-\U0001ee4f\U0001ee51-\U0001ee52\U0001ee54\U0001ee57\U0001ee59\U0001ee5b\U0001ee5d"
    "\U0001ee5f\U0001ee61-\U0001ee62\U0001ee64\U0001ee67-\U0001ee6a\U0001ee6c-\U0001ee72"
    "\U0001ee74-\U0001ee77\U0001ee79-\U0001ee7c\U0001ee7e\U0001ee80-\U0001ee89\U0001ee8b-\U0001ee9b"
    "\U0001eea1-\U0001eea3\U0001eea5-\U0001eea9\U0001eeab-\U0001eebb\U0001f130-\U0001f149"
    "\U0001f150-\U0001f169\U0001f170-\U0001f189\U0001fbf0-\U0001fbf9\U00020000-\U0002a6dd"
    "\U0002a700-\U0002b734\U0002b740-\U0002b81d\U0002b820-\U0002cea1\U0002ceb0-\U0002ebe0"
    "\U0002f800-\U0002fa1d\U00030000-\U0003134a\U000e0100-\U000e01ef"
    "]+"
)


def gh_slug(visible_text: str) -> str:
    """GitHub heading slug matching `github-slugger@2.0.0` (Unicode 13.0.0) character rules."""
    s = visible_text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").strip().lower()
    return GH_SLUG_STRIP_RE.sub("", s).replace(" ", "-")

WINDOWS_DRIVE_RE = re.compile(r"\A[A-Za-z]:")
URI_SCHEME_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]+):(.*)\Z", re.DOTALL)
DISALLOWED_URI_SCHEMES = frozenset(("javascript", "vbscript", "data", "file"))
AUTHORITY_REQUIRED_SCHEMES = frozenset(("http", "https", "ws", "wss", "ftp", "ftps", "irc", "ircs", "ssh"))
EMPTY_REST_ALLOWED_SCHEMES = frozenset(("mailto",))
DNS_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
PCT_BAD_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
IPV6_CHARS_RE = re.compile(r"\A[0-9A-Fa-f:.]+\Z")
IPVFUTURE_RE = re.compile(r"\A[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+\Z")
USERINFO_RE = re.compile(r"\A(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*\Z")
LINE_ANCHOR_RE = re.compile(
    r"\AL([1-9][0-9]*)(?:C([1-9][0-9]*))?(?:-L([1-9][0-9]*)(?:C([1-9][0-9]*))?)?\Z"
)
LINE_LIKE_RE = re.compile(r"\AL[0-9]", re.IGNORECASE)


def _check_line_anchor_bounds(m_line: re.Match, max_ln: int) -> bool:
    s_ln_tok, s_col_tok, e_ln_tok, e_col_tok = m_line.groups()
    for tok in (s_ln_tok, s_col_tok, e_ln_tok, e_col_tok):
        if tok is not None and len(tok) > 9:
            return False
    start_ln = int(s_ln_tok)
    end_ln = int(e_ln_tok) if e_ln_tok is not None else start_ln
    if not (start_ln <= end_ln <= max_ln):
        return False
    if e_ln_tok is not None and start_ln == end_ln and s_col_tok is not None and e_col_tok is not None:
        if int(s_col_tok) > int(e_col_tok):
            return False
    return True


def _is_valid_ascii_port(port_str: str) -> bool:
    if port_str == "":
        return True  # RFC 3986 §3.2.3 allows empty port (`*DIGIT`)
    if not port_str.isascii() or not port_str.isdigit():
        return False
    digits = port_str.lstrip("0") or "0"
    return len(digits) <= 5 and int(digits) <= 65535


def is_valid_rfc3986_netpath(target: str) -> bool:
    """Validate RFC 3986 §4.2 network-path reference (`//authority/...`) with strict §3.2 host & ASCII port validation."""
    if not target.startswith("//") or target.startswith("///"):
        return False
    end = len(target)
    for sep in ("/", "?", "#"):
        idx = target.find(sep, 2)
        if idx != -1 and idx < end:
            end = idx
    authority = target[2:end]
    if not authority or any(c.isspace() for c in authority):
        return False
    if "@" in authority:
        userinfo, host_port = authority.split("@", 1)
        if not USERINFO_RE.fullmatch(userinfo):
            return False
    else:
        host_port = authority
    if not host_port:
        return False

    # Handle both literal `[...]` (raw HTML) and `%5B...%5D` (cmark-gfm percent-encoded Markdown IP literals).
    if host_port.startswith("[") or host_port[:3].lower() == "%5b":
        if host_port.startswith("["):
            close_b = host_port.find("]")
            if close_b <= 1:
                return False
            lit = host_port[1:close_b]
            rest = host_port[close_b + 1 :]
        else:
            lower_hp = host_port.lower()
            close_b = lower_hp.find("%5d", 3)
            if close_b <= 3:
                return False
            lit = host_port[3:close_b]
            rest = host_port[close_b + 3 :]
        if rest:
            if not rest.startswith(":") or not _is_valid_ascii_port(rest[1:]):
                return False
        if IPVFUTURE_RE.fullmatch(lit):
            return True
        if not IPV6_CHARS_RE.fullmatch(lit):
            return False
        try:
            ipaddress.IPv6Address(lit)
            return True
        except ValueError:
            return False

    if ":" in host_port:
        host, port_str = host_port.rsplit(":", 1)
        if ":" in host or not _is_valid_ascii_port(port_str):
            return False
    else:
        host = host_port
    if not host:
        return False

    if PCT_BAD_RE.search(host):
        return False
    try:
        decoded_host = urllib.parse.unquote_to_bytes(host).decode("utf-8")
    except UnicodeDecodeError:
        return False
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in decoded_host):
        return False
    try:
        ipaddress.IPv4Address(decoded_host)
        return True
    except ValueError:
        pass
    fqdn = decoded_host[:-1] if decoded_host.endswith(".") else decoded_host
    if not fqdn or fqdn.startswith(".") or fqdn.endswith(".") or ".." in fqdn:
        return False
    try:
        ascii_fqdn = fqdn.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    if not ascii_fqdn or len(ascii_fqdn) > 253:
        return False
    labels = ascii_fqdn.split(".")
    if any(not DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    if labels[-1].isdigit():
        return False
    return True


def main() -> int:
    event_name = os.environ.get("EVENT_NAME", "")
    pr_base = os.environ.get("PR_BASE_SHA", "").strip()
    push_before = os.environ.get("PUSH_BEFORE_SHA", "").strip()
    zero_sha = "0" * 40

    rev_spec = None
    if event_name == "pull_request" and pr_base and pr_base != zero_sha and commit_exists(pr_base):
        rev_spec = f"{pr_base}..HEAD"
    elif event_name == "push" and push_before and push_before != zero_sha and commit_exists(push_before):
        rev_spec = f"{push_before}..HEAD"

    if rev_spec:
        commits = [c for c in subprocess.check_output(["git", "rev-list", rev_spec]).decode("ascii").splitlines() if c]
    else:
        commits = [c for c in subprocess.check_output(["git", "rev-list", "HEAD"]).decode("ascii").splitlines() if c]
    if not commits:
        commits = [subprocess.check_output(["git", "rev-parse", "HEAD"]).decode("ascii").strip()]

    # 1 & 2. Check forbidden paths and scan ALL unique blobs across every commit in range.
    bad_paths = []
    secret_hits = []
    opaque_blobs = []
    seen_path_checks = set()
    scanned_blobs = {}  # sha -> (list[rule_name], kind)

    for commit in commits:
        short_c = commit[:8]
        for _mode, obj_type, sha, rel in list_tree(commit):
            if "\n" in rel or "\r" in rel:
                bad_paths.append(f"{short_c}:{rel!r} [newline-in-path]")
                continue
            if rel not in seen_path_checks:
                seen_path_checks.add(rel)
                parts = [seg.lower() for seg in rel.split("/")]
                dir_parts = parts[:-1]
                base = parts[-1]
                # Block Sheba runtime state (`v1/{ledger,shims,projections}.json` and rotated variants)
                # and runtime review bridge payloads (`reviews/*.request.json`, `reviews/*.result.json`)
                # strictly on adjacent path segments at any depth.
                is_runtime_state = any(
                    (
                        parts[i] == "v1"
                        and (
                            parts[i + 1] in ("ledger.json", "shims.json", "projections.json")
                            or fnmatch.fnmatchcase(parts[i + 1], "ledger.*.json")
                            or fnmatch.fnmatchcase(parts[i + 1], "shims.*.json")
                            or fnmatch.fnmatchcase(parts[i + 1], "projections.*.json")
                        )
                    )
                    or (
                        parts[i] == "reviews"
                        and (
                            fnmatch.fnmatchcase(parts[i + 1], "*.request.json")
                            or fnmatch.fnmatchcase(parts[i + 1], "*.result.json")
                        )
                    )
                    for i in range(len(parts) - 1)
                )
                if is_runtime_state or any(seg in FORBIDDEN_DIRS or seg.startswith(".sheba-tmp-") for seg in dir_parts):
                    bad_paths.append(f"{short_c}:{rel}")
                elif base != ".env.example" and any(fnmatch.fnmatchcase(base, pat) for pat in FORBIDDEN_PATTERNS):
                    bad_paths.append(f"{short_c}:{rel}")

            if obj_type != "blob":
                continue
            if sha not in scanned_blobs:
                scanned_blobs[sha] = scan_blob_bytes(read_blob(sha))
            hits, kind = scanned_blobs[sha]
            for rule_name in hits:
                secret_hits.append(f"  - {short_c}:{rel} [{rule_name}]")
            if kind == "raw-byte-only":
                opaque_blobs.append(f"  - {short_c}:{rel} [raw-bytes-scanned-only; binary/non-UTF format not unpacked]")

    if bad_paths:
        print("Forbidden temporary, runtime, or sensitive file(s) found in commit history:", file=sys.stderr)
        for p in bad_paths:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(f"Checked {len(commits)} commit(s) and {len(seen_path_checks)} unique path(s): zero forbidden paths.")

    if secret_hits:
        print("Potential secret or credential detected in commit blobs (values redacted):", file=sys.stderr)
        for h in sorted(set(secret_hits)):
            print(h, file=sys.stderr)
        return 1
    text_blob_count = sum(1 for _hits, kind in scanned_blobs.values() if kind != "raw-byte-only")
    binary_blob_count = len(scanned_blobs) - text_blob_count
    print(
        f"Secret scan passed across {text_blob_count} decoded text blob(s) and "
        f"{binary_blob_count} raw-byte-scanned binary blob(s) in {len(commits)} commit(s)."
    )
    if opaque_blobs:
        print(
            "Note: binary/opaque blob(s) below were scanned on raw bytes only "
            "(compressed or opaque internal formats are not unpacked):"
        )
        for entry in sorted(set(opaque_blobs)):
            print(entry)

    # 3. GitHub-Flavored Markdown link & anchor verifier on HEAD committed regular blobs.
    head_entries = list_tree("HEAD")
    tracked_paths = {rel: (mode, obj_type, sha) for mode, obj_type, sha, rel in head_entries}
    tracked_dirs = {"."}
    for rel in tracked_paths:
        parent = posixpath.dirname(rel)
        while parent:
            tracked_dirs.add(parent)
            parent = posixpath.dirname(parent)

    md_targets = {}
    anchors = {}
    for rel, (mode, obj_type, sha) in sorted(tracked_paths.items()):
        if obj_type != "blob" or mode not in ("100644", "100755") or not rel.lower().endswith(MD_EXTENSIONS):
            continue
        text = read_blob(sha).decode("utf-8")
        rendered_html = cmarkgfm.markdown_to_html_with_extensions(
            text,
            options=CMARK_OPTIONS,
            extensions=CMARK_EXTENSIONS,
        )
        extractor = MarkdownHtmlExtractor()
        extractor.feed(rendered_html)
        extractor.close()

        seen = {}
        slugs = set()
        for heading_text in extractor.headings:
            base = gh_slug(heading_text)
            candidate = base
            suffix = seen.get(base, 0)
            if suffix > 0 or candidate in slugs:
                if suffix == 0:
                    suffix = 1
                while True:
                    candidate = f"{base}-{suffix}"
                    suffix += 1
                    if candidate not in slugs:
                        break
                seen[base] = suffix
            else:
                seen[base] = 1
            slugs.add(candidate)
        slugs.update(extractor.custom_anchors)
        anchors[rel] = slugs
        md_targets[rel] = extractor.targets

    # Map each tracked directory (including repo root ".") to its GitHub-rendered Markdown README anchor set.
    dir_readme_anchors = {}  # dir_rel -> (readme_rel, anchors_set)
    for md_rel in sorted(anchors):
        parent = posixpath.dirname(md_rel) or "."
        base_lower = posixpath.basename(md_rel).lower()
        if any(base_lower == f"readme{ext}" for ext in MD_EXTENSIONS):
            prev = dir_readme_anchors.get(parent)
            if prev is None or (posixpath.basename(prev[0]).lower() != "readme.md" and base_lower == "readme.md"):
                dir_readme_anchors[parent] = (md_rel, anchors[md_rel])

    blob_line_counts = {}

    def get_blob_line_count(path_rel: str) -> int:
        if path_rel not in blob_line_counts:
            mode, obj_type, sha = tracked_paths[path_rel]
            if obj_type != "blob" or mode not in ("100644", "100755"):
                blob_line_counts[path_rel] = 0
            else:
                blob_line_counts[path_rel] = len(read_blob(sha).splitlines())
        return blob_line_counts[path_rel]

    errors = []
    for rel, targets in md_targets.items():
        for target in targets:
            # Reject Windows drive-letter local paths (`C:/...`, `C:\...`, `C:...`) before absolute URI scheme dispatch.
            if WINDOWS_DRIVE_RE.match(target):
                errors.append(f"{rel}: machine-local drive path {target!r}")
                continue
            # Classify RFC 3986 §3.1 absolute URIs (`scheme:...`, 2+ chars matching GFM §6.7) BEFORE Git path lookup.
            m_uri = URI_SCHEME_RE.fullmatch(target)
            if m_uri:
                scheme = m_uri.group(1).lower()
                rest = m_uri.group(2)
                if scheme in DISALLOWED_URI_SCHEMES:
                    errors.append(f"{rel}: disallowed URI scheme {scheme!r} in {target!r}")
                elif any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in target):
                    errors.append(f"{rel}: invalid absolute URI {target!r}")
                elif scheme in AUTHORITY_REQUIRED_SCHEMES:
                    if not is_valid_rfc3986_netpath(rest):
                        errors.append(f"{rel}: invalid authority in URI {target!r}")
                elif not rest:
                    if scheme not in EMPTY_REST_ALLOWED_SCHEMES:
                        errors.append(f"{rel}: invalid empty URI {target!r}")
                elif rest.startswith("//") and not rest.startswith("///"):
                    if not is_valid_rfc3986_netpath(rest):
                        errors.append(f"{rel}: invalid authority in URI {target!r}")
                continue
            # RFC 3986 §4.2 network-path reference with strict §3.2.2 host validation.
            if is_valid_rfc3986_netpath(target):
                continue

            raw_path_part, _, frag = target.partition("#")
            raw_no_query, _, query_part = raw_path_part.partition("?")
            query_params = urllib.parse.parse_qs(query_part, keep_blank_values=True) if query_part else {}
            is_plain_view = "1" in query_params.get("plain", ())

            if raw_no_query.startswith("/") and not raw_no_query.startswith("//"):
                root_rel = urllib.parse.unquote(raw_no_query[1:])
                norm = posixpath.normpath(root_rel) if root_rel else "."
                if norm.startswith("./"):
                    norm = norm[2:]
                if norm == ".." or norm.startswith("../"):
                    errors.append(f"{rel}: target escapes repo {target!r}")
                    continue
            else:
                path_part = urllib.parse.unquote(raw_no_query)
                if path_part:
                    norm = posixpath.normpath(posixpath.join(posixpath.dirname(rel), path_part))
                    if norm.startswith("./"):
                        norm = norm[2:]
                    if norm == ".." or norm.startswith("../"):
                        errors.append(f"{rel}: target escapes repo {target!r}")
                        continue
                else:
                    norm = rel

            if norm not in tracked_paths and norm not in tracked_dirs:
                errors.append(f"{rel}: missing tracked target {target!r}")
            elif frag:
                decoded_frag = urllib.parse.unquote(frag)
                # WHATWG HTML §7.4.6.3: ASCII case-insensitive `#top` targets document top in both rendered & `?plain=1` views.
                if decoded_frag.lower() == "top":
                    continue
                if is_plain_view and norm in tracked_paths:
                    # Source/plain view (`?plain=1`) on any tracked blob accepts only strict 1-based line/column ranges (or `#top` above).
                    m_line = LINE_ANCHOR_RE.fullmatch(decoded_frag)
                    if not m_line:
                        errors.append(f"{rel}: invalid plain-view line anchor #{frag!r} in {norm}")
                        continue
                    max_ln = get_blob_line_count(norm)
                    if not _check_line_anchor_bounds(m_line, max_ln):
                        errors.append(
                            f"{rel}: line anchor #{frag!r} out of range for {norm} ({max_ln} line(s))"
                        )
                elif norm in anchors:
                    if frag not in anchors[norm] and decoded_frag not in anchors[norm]:
                        errors.append(f"{rel}: missing anchor #{frag!r} in {norm}")
                elif norm in tracked_dirs:
                    if norm in dir_readme_anchors:
                        readme_rel, readme_anchors = dir_readme_anchors[norm]
                        if frag not in readme_anchors and decoded_frag not in readme_anchors:
                            errors.append(f"{rel}: missing anchor #{frag!r} in directory README {readme_rel}")
                    else:
                        errors.append(f"{rel}: missing anchor #{frag!r} in directory {norm} (no Markdown README)")
                elif norm in tracked_paths and LINE_LIKE_RE.match(decoded_frag):
                    # Any line-like fragment (`#L0`, `#L0-L2`, `#L5`, `#L2-L1`, `#L1%0A`) on a non-Markdown blob must be a valid 1-based range.
                    m_line = LINE_ANCHOR_RE.fullmatch(decoded_frag)
                    if not m_line:
                        errors.append(f"{rel}: invalid line anchor #{frag!r} in {norm}")
                        continue
                    max_ln = get_blob_line_count(norm)
                    if not _check_line_anchor_bounds(m_line, max_ln):
                        errors.append(
                            f"{rel}: line anchor #{frag!r} out of range for {norm} ({max_ln} line(s))"
                        )

    if errors:
        for e in errors:
            print("ERROR:", e, file=sys.stderr)
        return 1
    print(f"Verified {len(md_targets)} committed Markdown blobs on HEAD.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
