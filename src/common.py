"""Shared helpers for the Connect OTP Lambdas. Never logs or returns an OTP."""
import hashlib, hmac, json, os, time
import boto3

OTP_TTL_SECONDS = int(os.environ.get("OTP_TTL_SECONDS", "300"))
MAX_ATTEMPTS = int(os.environ.get("MAX_ATTEMPTS", "3"))
MAX_RESENDS = int(os.environ.get("MAX_RESENDS", "2"))          # sends per call = 1 + MAX_RESENDS
MAX_OTP_PER_HOUR = int(os.environ.get("MAX_OTP_PER_HOUR", "5"))
KEY_CACHE_SECONDS = int(os.environ.get("KEY_CACHE_SECONDS", "300"))

_clients = {}
def client(name):
    if name not in _clients:
        _clients[name] = boto3.client(name)
    return _clients[name]

def table():
    return os.environ["TABLE_NAME"]

# ---- HMAC key handling (rotation-safe) -------------------------------------
# Each OTP item records the secret VersionId it was hashed with, and verify
# fetches exactly that version. Rotation therefore never breaks a live code,
# whichever warm Lambda environment handles each step.
_by_version = {}
_current = {"version": None, "fetched": 0.0}

def current_key():
    now = time.time()
    if _current["version"] is None or now - _current["fetched"] > KEY_CACHE_SECONDS:
        r = client("secretsmanager").get_secret_value(SecretId=os.environ["HMAC_SECRET_ARN"])
        _by_version[r["VersionId"]] = r["SecretString"].encode()
        _current.update(version=r["VersionId"], fetched=now)
    return _current["version"], _by_version[_current["version"]]

def key_for(version):
    if version not in _by_version:
        r = client("secretsmanager").get_secret_value(
            SecretId=os.environ["HMAC_SECRET_ARN"], VersionId=version)
        _by_version[version] = r["SecretString"].encode()
    return _by_version[version]

def otp_hash(key: bytes, contact_id: str, otp: str) -> str:
    return hmac.new(key, f"{contact_id}:{otp}".encode(), hashlib.sha256).hexdigest()

# ---- misc ------------------------------------------------------------------
def now() -> int:
    return int(time.time())

def contact_params(event):
    d = (event or {}).get("Details", {}) or {}
    return (d.get("ContactData", {}) or {}).get("ContactId"), d.get("Parameters", {}) or {}

def audit(event_type, contact_id, **kw):
    print(json.dumps({"audit": event_type, "contactId": contact_id, **kw}))
