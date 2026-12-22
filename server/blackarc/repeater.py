"""Repeater: a Burp-Repeater-style manual HTTP tester. Craft a request (method, URL, headers, body), send it, read the
whole raw response, then edit and resend. Requests are saved as tabs (db.RepeaterRequest) with their last response and a
short history, so an idea can be picked up again later or handed over from a finding's PoC ("send to Repeater").

Everything here is user-driven: the person types the request, exactly like Burp Repeater. send() reuses httpx with
trust_env=False (no ambient proxy/﻿env), caps the body it reads, and reports timing and size. It does not follow redirects
unless asked (Burp does not), and it never rewrites the request — what you send is what you typed.
"""
from __future__ import annotations

import re
import time
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

import httpx

MAX_BODY = 2_000_000           # response bytes read back into the UI
MAX_HISTORY = 25
AGENT = "Mozilla/5.0 (compatible; BlackArc Repeater)"
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"]
HTTP_VERSIONS = ["auto", "2", "1.1"]   # auto = offer HTTP/2 via ALPN, fall back to 1.1
# hop-by-hop headers HTTP/2 forbids — stripped when sending over h2, or h2 rejects the request
HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te"}


def _pairs(headers) -> list[list[str]]:
    """Header list that keeps order and duplicates, as [[name, value], …]."""
    out = []
    for item in headers or []:
        if isinstance(item, dict):
            n, v = item.get("name", ""), item.get("value", "")
        else:
            n, v = item[0], item[1]
        if str(n).strip():
            out.append([str(n), str(v)])
    return out


def send(method: str, url: str, headers=None, body: str = "", follow_redirects: bool = False,
         timeout: float = 20, http_version: str = "auto", verify_tls: bool = False) -> dict:
    """Perform one request and return the full response. Never raises for an HTTP error status; any send failure
    (DNS, refused, timeout, a malformed header, a protocol error) comes back as {error: …} so the UI can show it the
    way Burp shows a failed send.

    http_version: "auto" offers HTTP/2 over TLS (ALPN) and falls back to 1.1; "2" forces an HTTP/2 attempt; "1.1" stays
    on HTTP/1.1. verify_tls validates certificates (off by default — test targets often use self-signed certs).
    Content-Length is always recomputed from the body (httpx/h11 enforce correct framing, so a wrong length can't be
    sent here — true request-smuggling needs a raw-socket sender)."""
    url = (url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        return {"error": "The URL must start with http:// or https://"}
    ver = str(http_version or "auto").lower()
    use_h2 = ver in ("auto", "2", "h2")              # http:// (cleartext) always ends up HTTP/1.1 — ALPN needs TLS
    pairs = _pairs(headers)
    sent = []
    for n, v in pairs:
        ln = n.lower()
        if ln == "content-length":
            continue                                  # httpx sets the correct length from the body
        if use_h2 and ln in HOP_BY_HOP:
            continue                                  # HTTP/2 forbids these; keeping them makes h2 reject the request
        sent.append([n, v])
    has = {n.lower() for n, _ in sent}
    if "user-agent" not in has:
        sent.append(["User-Agent", AGENT])
    started = time.time()
    try:
        with httpx.Client(timeout=min(max(float(timeout or 20), 1), 120), follow_redirects=bool(follow_redirects),
                          trust_env=False, verify=bool(verify_tls), http2=use_h2) as c:
            r = c.request(method.upper(), url, headers=sent, content=(body or "").encode() if body else None)
            raw = r.content or b""
            text = raw[:MAX_BODY].decode(r.encoding or "utf-8", "replace")
            return {
                "status": r.status_code, "reason": r.reason_phrase, "http_version": r.http_version,
                "requested_version": ver, "url": str(r.url),
                "redirects": [f"{h.status_code} {h.headers.get('location', h.url)}" for h in r.history],
                "headers": [[k, v] for k, v in r.headers.multi_items()],
                "content_type": r.headers.get("content-type", ""),
                "body": text, "size": len(raw), "truncated": len(raw) > MAX_BODY,
                "ms": round((time.time() - started) * 1000),
            }
    except Exception as e:   # transport, protocol (h11/h2) and malformed-input errors all surface as a failed send
        return {"error": f"{type(e).__name__}: {e}", "ms": round((time.time() - started) * 1000)}


def summary(resp: dict) -> dict:
    """One line for the history timeline."""
    return {"ts": time.time(), "status": resp.get("status"), "ms": resp.get("ms"),
            "size": resp.get("size"), "error": resp.get("error", "")}


# ---- raw request text <-> fields (paste a request copied from Burp / the browser / curl -v) ----

def parse_raw(raw: str, scheme: str = "https") -> dict:
    """Turn a raw HTTP request into {method, url, headers, body}. The request-line path plus the Host header make the
    URL (an absolute request-line URL is kept as-is). ``scheme`` is used when the text does not imply one."""
    raw = (raw or "").replace("\r\n", "\n").lstrip("\n")
    if not raw.strip():
        return {"error": "Nothing to parse"}
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    m = re.match(r"^([A-Za-z]+)\s+(\S+)\s+HTTP/[\d.]+\s*$", lines[0]) or re.match(r"^([A-Za-z]+)\s+(\S+)\s*$", lines[0])
    if not m:
        return {"error": "The first line is not 'METHOD path HTTP/1.1'"}
    method, target = m.group(1).upper(), m.group(2)
    headers = []
    host = ""
    for ln in lines[1:]:
        if not ln.strip():
            continue
        name, _, value = ln.partition(":")
        name, value = name.strip(), value.strip()
        if not name:
            continue
        headers.append({"name": name, "value": value})
        if name.lower() == "host":
            host = value
    if re.match(r"^https?://", target, re.I):
        url = target
    elif host:
        sch = "https" if (scheme or "").lower() != "http" else "http"
        url = f"{sch}://{host}{target if target.startswith('/') else '/' + target}"
    else:
        return {"error": "No absolute URL and no Host header, so the URL is unknown"}
    # Keep the body exactly as it appears after the first blank line — stripping newlines silently altered any body
    # with significant leading/trailing whitespace, so the raw→fields→raw round-trip on every Send was lossy.
    return {"method": method, "url": url, "headers": headers, "body": body}


def to_raw(method: str, url: str, headers=None, body: str = "") -> str:
    """Build the editable raw-request text from the fields (request-line path + a Host header)."""
    parts = urlsplit(url or "")
    path = urlunsplit(("", "", parts.path or "/", parts.query, "")) or "/"
    pairs = _pairs(headers)
    has_host = any(n.lower() == "host" for n, _ in pairs)
    out = [f"{(method or 'GET').upper()} {path} HTTP/1.1"]
    if not has_host and parts.netloc:
        out.append(f"Host: {parts.netloc}")
    out += [f"{n}: {v}" for n, v in pairs]
    text = "\n".join(out)
    return text + ("\n\n" + body if body else "")
