from __future__ import annotations

from enum import Enum

PROBE_TIMEOUT_SECONDS = 5.0
HTTP_READ_LIMIT = 16 * 1024
HTTP_PATH = "/"
HSTS_MIN_SECONDS = 180 * 24 * 60 * 60
OCSP_MAX_BYTES = 64 * 1024
CRL_MAX_BYTES = 10 * 1024 * 1024
REVOCATION_TIMEOUT_SECONDS = 10.0
REVOCATION_CLOCK_SKEW_SECONDS = 5 * 60
FETCH_SCHEMES = ("http", "https")
MIN_CIPHER_BITS = 128
HTTPS_PORT = 443
NOTE_MAX_CHARS = 2000
NOTE_PREVIEW_CHARS = 60


class ProbeState(str, Enum):
    ACCEPTED = "accepted"
    REFUSED = "refused"
    UNTESTED = "untested"


class RevocationState(str, Enum):
    GOOD = "good"
    REVOKED = "revoked"
    UNKNOWN = "unknown"
    UNVERIFIED = "unverified"
    FAILED = "failed"
    UNCHECKED = "unchecked"


GRADES = ("A+", "A", "A-", "B", "C", "D", "E", "F")
GRADE_TOP = "A+"
GRADE_DEFAULT = "A"
GRADE_FOR_ERROR = "C"
GRADE_FOR_WARNING = "A-"
GRADE_FAIL = "F"
