"""End-to-end behaviour tests for GenerateOtp / VerifyOtp against mocked AWS (moto).
Run:  pip install "moto[dynamodb,secretsmanager,sesv2]" pytest && pytest -q tests
"""
import os, sys, importlib, threading
import boto3, pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.update(AWS_DEFAULT_REGION="us-west-2", AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x",
                  TABLE_NAME="otp", HMAC_SECRET_ARN="otp-hmac", FROM_ADDRESS="otp@example.com",
                  PROFILES_DOMAIN="dom", BRAND_NAME="Acme Support")

PROFILES = {"+15550100000": [{"ProfileId": "p1", "FirstName": "Alex", "EmailAddress": "s@example.com"}],
            "+19990000000": [{"ProfileId": "a", "EmailAddress": "a@example.com"},
                             {"ProfileId": "b", "PersonalEmailAddress": "b@example.com"}],
            "+17770000000": [{"ProfileId": "auto-created"},
                             {"ProfileId": "real", "FirstName": "Sam", "BusinessEmailAddress": "r@example.com"}],
            "+18880000000": [{"ProfileId": "p3", "FirstName": "NoMail"}]}


class FakeProfiles:
    def search_profiles(self, DomainName, KeyName, Values):
        return {"Items": PROFILES.get(Values[0], [])}


@pytest.fixture
def env(monkeypatch):
    with mock_aws():
        ddb = boto3.client("dynamodb")
        ddb.create_table(TableName="otp", BillingMode="PAY_PER_REQUEST",
                         AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                         KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
        sm = boto3.client("secretsmanager")
        sm.create_secret(Name="otp-hmac", SecretString="k" * 64)
        boto3.client("ses").verify_email_identity(EmailAddress="otp@example.com")
        import common, generate_otp, verify_otp
        for m in (common, generate_otp, verify_otp):
            importlib.reload(m)
        common._clients["customer-profiles"] = FakeProfiles()
        clock = {"t": 1_800_000_000}
        monkeypatch.setattr(generate_otp, "now", lambda: clock["t"])
        monkeypatch.setattr(verify_otp, "now", lambda: clock["t"])
        codes = iter(range(111111, 999999, 7919))
        last = {}
        def fake_randbelow(n):
            last["code"] = next(codes)
            return last["code"]
        monkeypatch.setattr(generate_otp.secrets, "randbelow", fake_randbelow)

        class E:
            pass
        e = E()
        e.common, e.sm, e.clock, e.last = common, sm, clock, last
        e.gen = lambda cid, phone="+15550100000": generate_otp.lambda_handler(
            {"Details": {"ContactData": {"ContactId": cid}, "Parameters": {"phone": phone}}}, None)
        e.ver = lambda cid, otp: verify_otp.lambda_handler(
            {"Details": {"ContactData": {"ContactId": cid}, "Parameters": {"otp": otp}}}, None)
        e.code = lambda: f"{last['code']:06d}"
        e.wrong = lambda: f"{(last['code'] + 1) % 1_000_000:06d}"
        yield e


def test_happy_path(env):
    r = env.gen("c1")
    assert r["status"] == "SENT" and r["profileId"] == "p1" and r["emailDomain"] == "example.com"
    assert "code" not in str(r) and env.code() not in str(r)          # OTP never returned to Connect
    assert env.ver("c1", env.code())["status"] == "VALID"

def test_single_use(env):
    env.gen("c1"); assert env.ver("c1", env.code())["status"] == "VALID"
    assert env.ver("c1", env.code())["status"] == "LOCKED"

def test_three_wrong_then_locked(env):
    env.gen("c1")
    assert [env.ver("c1", env.wrong())["status"] for _ in range(3)] == ["INVALID", "INVALID", "LOCKED"]
    assert env.ver("c1", env.code())["status"] == "LOCKED"

def test_attempts_left_reported(env):
    env.gen("c1")
    assert env.ver("c1", env.wrong())["attemptsLeft"] == "2"

def test_malformed_input_costs_attempt(env):
    env.gen("c1")
    for bad in ["", "12", "abcdef", "1234567"]:
        env.ver("c1", bad)
    assert env.ver("c1", env.code())["status"] == "LOCKED"

def test_expiry_and_reissue(env):
    env.gen("c1"); old = env.code()
    env.clock["t"] += 301
    assert env.ver("c1", old)["status"] == "EXPIRED"
    assert env.gen("c1")["status"] == "SENT"
    assert env.ver("c1", old)["status"] == "INVALID"                  # old code dead after reissue
    assert env.ver("c1", env.code())["status"] == "VALID"

def test_resend_limit(env):
    assert [env.gen("c1")["status"] for _ in range(4)] == ["SENT", "SENT", "SENT", "RESEND_LIMIT"]

def test_resend_does_not_refill_attempts(env):
    env.gen("c1"); env.ver("c1", env.wrong()); env.ver("c1", env.wrong())
    env.gen("c1")
    assert env.ver("c1", env.wrong())["status"] == "LOCKED"

def test_no_resend_after_lock_or_success(env):
    env.gen("c1")
    for _ in range(3): env.ver("c1", env.wrong())
    assert env.gen("c1")["status"] == "RESEND_LIMIT"
    env.gen("c2"); env.ver("c2", env.code())
    assert env.gen("c2")["status"] == "RESEND_LIMIT"

def test_hourly_rate_limit_and_reset(env):
    assert [env.gen(f"c{i}")["status"] for i in range(6)] == ["SENT"] * 5 + ["RATE_LIMITED"]
    env.clock["t"] += 3600                                              # next hour: quota available again
    assert env.gen("c99")["status"] == "SENT"

def test_rejected_resend_does_not_burn_quota(env):
    for _ in range(3): env.gen("c1")
    for _ in range(5): assert env.gen("c1")["status"] == "RESEND_LIMIT"
    assert [env.gen(f"x{i}")["status"] for i in range(3)] == ["SENT"] * 2 + ["RATE_LIMITED"]

def test_code_bound_to_call(env):
    env.gen("c1"); code1 = env.code(); env.gen("c2")
    assert env.ver("c2", code1)["status"] == "INVALID"

def test_parallel_guessing_capped(env):
    env.gen("c1"); results = []
    ts = [threading.Thread(target=lambda: results.append(env.ver("c1", env.wrong())["status"])) for _ in range(20)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(r in ("INVALID",) for r in results) + sum(r == "LOCKED" for r in results) == 20
    item = boto3.client("dynamodb").get_item(TableName="otp", Key={"pk": {"S": "OTP#c1"}})["Item"]
    assert int(item["attempts"]["N"]) == 3                               # never more than 3 compares

def test_parallel_correct_only_one_valid(env):
    env.gen("c1"); results = []
    ts = [threading.Thread(target=lambda: results.append(env.ver("c1", env.code())["status"])) for _ in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert results.count("VALID") == 1

def test_key_rotation_mid_call(env):
    env.gen("c1"); code = env.code()
    env.sm.put_secret_value(SecretId="otp-hmac", SecretString="n" * 64)  # rotate
    env.common._current["version"] = None                               # a fresh Lambda environment
    env.common._by_version.clear()
    assert env.ver("c1", code)["status"] == "VALID"
    env.gen("c2")
    assert env.ver("c2", env.code())["status"] == "VALID"

def test_profile_cases(env):
    assert env.gen("c1", "+10000000000")["status"] == "NOT_FOUND"
    assert env.gen("c2", "+19990000000")["status"] == "MULTIPLE_FOUND"
    assert env.gen("c3", "+18880000000")["status"] == "NO_EMAIL"

def test_ses_failure_leaves_no_usable_code(env, monkeypatch):
    from botocore.exceptions import ClientError
    class BadSes:
        def send_email(self, **kw):
            raise ClientError({"Error": {"Code": "MessageRejected", "Message": "x"}}, "SendEmail")
    env.common._clients["sesv2"] = BadSes()
    assert env.gen("c1")["status"] == "ERROR"
    assert env.ver("c1", env.code())["status"] == "NOT_FOUND"

def test_bad_requests(env):
    import verify_otp, generate_otp
    assert generate_otp.lambda_handler({}, None)["status"] == "BAD_REQUEST"
    assert verify_otp.lambda_handler({}, None)["status"] == "BAD_REQUEST"
    assert env.gen("c1", "")["status"] == "BAD_REQUEST"
    assert env.ver("never-issued", "123456")["status"] == "NOT_FOUND"

def test_duplicate_profile_without_email_is_ignored(env):
    r = env.gen("c1", "+17770000000")
    assert r["status"] == "SENT" and r["profileId"] == "real"
    assert env.ver("c1", env.code())["status"] == "VALID"
