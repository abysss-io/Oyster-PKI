from __future__ import annotations

import urllib.error
import urllib.request
from http.client import HTTPMessage
from typing import IO
from urllib.parse import urlsplit

from oyster_pki.domain.errors import InputError
from oyster_pki.domain.tls_constants import FETCH_SCHEMES


def check_url(url: str) -> str:
    """URLs come from certificates the user does not control: only plain web schemes."""
    if urlsplit(url).scheme.lower() not in FETCH_SCHEMES or not urlsplit(url).hostname:
        raise InputError(f"Refusing to fetch {url!r}: only http and https URLs are allowed")
    return url


class _WebOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_WebOnlyRedirects)


def fetch_url(
    url: str, limit: int, timeout: float, body: bytes | None = None, kind: str = ""
) -> bytes:
    # check_url has already limited the scheme to http/https.
    method = "POST" if body else "GET"
    request = urllib.request.Request(check_url(url), data=body, method=method)  # noqa: S310
    if kind:
        request.add_header("Content-Type", kind)
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            data: bytes = response.read(limit + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise InputError(f"Cannot fetch {url}: {exc}") from exc
    if len(data) > limit:
        raise InputError(f"{url} returned more than {limit} bytes")
    return data
