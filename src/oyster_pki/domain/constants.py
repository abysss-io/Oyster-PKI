from __future__ import annotations

from datetime import timedelta
from enum import Enum


class KeyAlgo(str, Enum):
    RSA_2048 = "rsa-2048"
    RSA_3072 = "rsa-3072"
    RSA_4096 = "rsa-4096"
    EC_P256 = "ec-p256"
    EC_P384 = "ec-p384"
    EC_P521 = "ec-p521"
    ED25519 = "ed25519"
    ED448 = "ed448"
    ML_DSA_44 = "ml-dsa-44"
    ML_DSA_65 = "ml-dsa-65"
    ML_DSA_87 = "ml-dsa-87"


PQ_ALGOS = frozenset({KeyAlgo.ML_DSA_44, KeyAlgo.ML_DSA_65, KeyAlgo.ML_DSA_87})
RSA_ALGOS = frozenset({KeyAlgo.RSA_2048, KeyAlgo.RSA_3072, KeyAlgo.RSA_4096})
EDDSA_ALGOS = frozenset({KeyAlgo.ED25519, KeyAlgo.ED448})
INTRINSIC_HASH_ALGOS = PQ_ALGOS | EDDSA_ALGOS
PQ_LABEL = "Quantum-safe (ML-DSA, FIPS 204)"
INTRINSIC_HASH_TEXT = "built into the algorithm"


class HashAlgo(str, Enum):
    SHA256 = "sha256"
    SHA384 = "sha384"
    SHA512 = "sha512"


class CertRole(str, Enum):
    ROOT = "root"
    INTERMEDIATE = "intermediate"
    ISSUING_SERVER = "issuing-server"
    ISSUING_CLIENT = "issuing-client"
    SERVER = "server"
    CLIENT = "client"


CA_ROLES = frozenset(
    {CertRole.ROOT, CertRole.INTERMEDIATE, CertRole.ISSUING_SERVER, CertRole.ISSUING_CLIENT}
)
LEAF_ROLES = frozenset({CertRole.SERVER, CertRole.CLIENT})
ISSUING_ROLE_FOR_LEAF = {
    CertRole.SERVER: CertRole.ISSUING_SERVER,
    CertRole.CLIENT: CertRole.ISSUING_CLIENT,
}
ROLE_DIRS = {
    CertRole.ROOT: "root",
    CertRole.INTERMEDIATE: "intermediate",
    CertRole.ISSUING_SERVER: "issuing",
    CertRole.ISSUING_CLIENT: "issuing",
    CertRole.SERVER: "leaves/server",
    CertRole.CLIENT: "leaves/client",
}


class Profile(str, Enum):
    CLASSICAL = "classical"
    PQ = "pq"
    BOTH = "both"


class P12Mode(str, Enum):
    MODERN = "modern"
    LEGACY = "legacy"


class CertStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"


class KeyProtection(str, Enum):
    OWN = "own"
    ISSUER = "issuer"
    NONE = "none"
    OFFLINE = "offline"
    EXTERNAL = "external"
    VAULT = "vault"


class VaultEntryKind(str, Enum):
    FILE = "file"
    SECRET = "secret"  # noqa: S105 - entry kind label
    CA_KEY = "ca-key"
    RECORD = "record"
    ATTACHMENT = "attachment"


class JournalAction(str, Enum):
    CREATED = "created"
    UPDATED = "updated"
    DELETED = "deleted"
    RENAMED = "renamed"
    RESTORED = "restored"
    EXTRACTED = "extracted"
    PROTECTION = "protection"


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"
    OK = "ok"


class StartTls(str, Enum):
    NONE = "none"
    SMTP = "smtp"
    IMAP = "imap"
    POP3 = "pop3"
    FTP = "ftp"
    POSTGRES = "postgres"


class PasswordStrength(str, Enum):
    POOR = "poor"
    WEAK = "weak"
    GOOD = "good"
    EXCELLENT = "excellent"


class RevocationReason(str, Enum):
    UNSPECIFIED = "unspecified"
    KEY_COMPROMISE = "key-compromise"
    CA_COMPROMISE = "ca-compromise"
    AFFILIATION_CHANGED = "affiliation-changed"
    SUPERSEDED = "superseded"
    CESSATION_OF_OPERATION = "cessation-of-operation"


class Source(str, Enum):
    FLAG = "flag"
    PRESET = "preset"
    INHERITED = "inherited from issuer"
    WORKSPACE = "workspace default"
    ROLE = "role profile"
    BUILTIN = "built-in"
    AUTO = "auto"
    DETECTED = "detected"


CLOCK_SKEW = timedelta(minutes=5)
SERIAL_BITS = 159
MAX_VALIDITY_DAYS = 36500
SERVER_MAX_RECOMMENDED_DAYS = 398
CN_MAX_LENGTH = 64
COUNTRY_CODE_LENGTH = 2
MIN_PASSPHRASE_LENGTH = 12
DEFAULT_PASSWORD_LENGTH = 24
MIN_GENERATED_PASSWORD_LENGTH = 12
MIN_P12_PASSWORD_LENGTH = 8
DEFAULT_UNLOCK_TTL_SECONDS = 900
DEFAULT_CRL_DAYS = 30
DEFAULT_EXPIRY_WINDOW_DAYS = 30
MAX_PASSPHRASE_ATTEMPTS = 3

DIR_MODE = 0o700
SECRET_FILE_MODE = 0o600
PUBLIC_FILE_MODE = 0o644

DB_FILE = "oyster.db"
CONFIG_FILE = "oyster.toml"
PRESETS_FILE = "presets.toml"
CERT_FILE = "cert.pem"
KEY_FILE = "key.pem"
META_FILE = "meta.json"
CRL_DIR = "crl"
EXPORTS_DIR = "exports"
ARCHIVE_DIR = "archive"
DEFAULT_WORKSPACE = "default"
VAULT_DIR = "vault"
VAULTS_DIR = "vaults"
DEFAULT_VAULT = "default"
VAULT_NAME_MAX = 32
VAULT_HEADER_FILE = "vault.json"
VAULT_INDEX_FILE = "index.bin"
VAULT_OBJECTS_DIR = "objects"
VAULT_OBJECT_SUFFIX = ".bin"
VAULT_LOCK_FILE = ".lock"
APP_DIR = "oyster"

ENV_STORE = "OYSTER_STORE"
ENV_PASSPHRASE = "OYSTER_PASSPHRASE"  # noqa: S105 - env var name
ENV_ISSUER_PASSPHRASE = "OYSTER_ISSUER_PASSPHRASE"  # noqa: S105 - env var name
ENV_P12_PASSWORD = "OYSTER_P12_PASSWORD"  # noqa: S105 - env var name
ENV_VAULT_PASSPHRASE = "OYSTER_VAULT_PASSPHRASE"  # noqa: S105 - env var name
ENV_VAULT_KEY_FILE = "OYSTER_VAULT_KEY_FILE"

VAULT_FORMAT = "oyster-vault"
VAULT_VERSION = 1
VAULT_SLOT = ":vault"  # ':' cannot appear in a CA slug, so the cache slot never collides
VAULT_LABEL = "vault passphrase"
VAULT_SLOT_SEPARATOR = ":"
VAULT_KEY_BYTES = 32
VAULT_SALT_BYTES = 16
VAULT_ID_BYTES = 16
GCM_NONCE_BYTES = 12
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MIN_N = 2**14
SCRYPT_MAX_N = 2**22
SCRYPT_MAX_R = 32
SCRYPT_MAX_P = 16
VAULT_MAX_ENTRY_BYTES = 64 * 1024 * 1024
VAULT_MAX_NAME_LENGTH = 128
VAULT_MAX_ORIGIN_LENGTH = 4096
VAULT_VERSION_FACTORS = 2
KEK_INFO = b"oyster-vault-kek/v2"
KEY_FILE_HEADER = "OYSTER VAULT KEY FILE v1"
KEY_FILE_ID_LABEL = b"oyster-key-file-id"
KEY_FILE_ID_HEX = 32
KEY_FILE_SUFFIX = ".oysterkey"
MIN_CUSTODIANS = 2
MAX_CUSTODIANS = 16
MIN_THRESHOLD = 2
CUSTODIAN_NAME_MAX = 48
SHARE_BYTES = VAULT_KEY_BYTES + 1
TOTP_SECRET_BYTES = 20
TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_WINDOW_STEPS = 1
TOTP_ISSUER = "Oyster"
RECOVERY_CODE_COUNT = 8
RECOVERY_CODE_GROUP = 5
RECOVERY_CODE_GROUPS = 2
VAULT_JOURNAL_FILE = "journal.bin"
VAULT_JOURNAL_MAX = 2000
VAULT_HISTORY_MAX = 10
RECORD_TEXT_MAX = 1024
RECORD_NOTES_MAX = 65_536
RECORD_FIELDS_MAX = 64
RECORD_TAGS_MAX = 32
RECORD_TAG_MAX = 48
RECORD_ATTACHMENTS_MAX = 64
OTP_ALGORITHMS = ("SHA1", "SHA256", "SHA512")
OTP_DIGITS_RANGE = (6, 8)
OTP_PERIOD_RANGE = (15, 120)
GENERATOR_MIN_LENGTH = 8
GENERATOR_MAX_LENGTH = 128
GENERATOR_SYMBOLS = "!#$%&*+-.:=?@^_~"
GENERATOR_AMBIGUOUS = "Il1O0o"
STRENGTH_POOR_BELOW_BITS = 40
STRENGTH_WEAK_BELOW_BITS = 75
STRENGTH_GOOD_BELOW_BITS = 100
CA_KEY_ENTRY_PREFIX = "ca-key/"
CA_KEY_ARCHIVE_SEPARATOR = "@"

EXIT_ERROR = 1
EXIT_EXPIRING = 3

ANALYSE_DEFAULT_PORT = 443
ANALYSE_TIMEOUT_SECONDS = 10.0
ANALYSE_EXPIRY_WARN_DAYS = 30
ANALYSE_MAX_CHAIN = 12
ANALYSE_READ_BYTES = 4096
STARTTLS_MAX_LINES = 64
ANALYSE_MAX_FILE_BYTES = 4 * 1024 * 1024
AIA_MAX_BYTES = 64 * 1024
PUBLIC_TLS_MAX_DAYS = 398
RSA_MIN_BITS = 2048
RSA_STRONG_BITS = 3072
EC_MIN_BITS = 256
STARTTLS_PORTS = {
    StartTls.SMTP: 587,
    StartTls.IMAP: 143,
    StartTls.POP3: 110,
    StartTls.FTP: 21,
    StartTls.POSTGRES: 5432,
}
