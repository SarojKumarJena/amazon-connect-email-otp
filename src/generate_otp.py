"""GenerateOtp — invoked by Amazon Connect.

Parameters: phone  (or profileId + email when the caller is already identified)
Returns status: SENT | NOT_FOUND | MULTIPLE_FOUND | NO_EMAIL | RATE_LIMITED |
                RESEND_LIMIT | BAD_REQUEST | ERROR
"""
import os, secrets
from botocore.exceptions import ClientError
from common import (client, table, current_key, otp_hash, now, contact_params, audit,
                    OTP_TTL_SECONDS, MAX_ATTEMPTS, MAX_RESENDS, MAX_OTP_PER_HOUR)

FROM = os.environ.get("FROM_ADDRESS", "")
BRAND = os.environ.get("BRAND_NAME", "Customer Support")
DOMAIN = os.environ.get("PROFILES_DOMAIN", "")


def mask(email):
    user, _, domain = email.partition("@")
    return f"{user[:2]}***@{domain}"


def email_of(profile):
    return (profile.get("EmailAddress") or profile.get("PersonalEmailAddress")
            or profile.get("BusinessEmailAddress") or "").strip()


def lookup_by_phone(phone):
    """Find the caller's profile. Connect can auto-create extra, empty profiles for a
    caller, so when several match we use the single one that has an email address.
    Two or more with an email is genuinely ambiguous and is refused."""
    items = client("customer-profiles").search_profiles(
        DomainName=DOMAIN, KeyName="_phone", Values=[phone]).get("Items", [])
    if not items:
        return "NOT_FOUND", None
    with_email = [i for i in items if "@" in email_of(i)]
    if len(with_email) == 1:
        return "FOUND", with_email[0]
    if len(with_email) > 1:
        return "MULTIPLE_FOUND", None
    return "NO_EMAIL", items[0]


def reserve(contact_id, profile_id, h, key_version, t):
    """Atomically: (a) issue/reissue the call's OTP within resend + lockout rules,
    (b) consume one unit of the customer's hourly quota. Both or neither."""
    bucket = t // 3600
    try:
        client("dynamodb").transact_write_items(TransactItems=[
            {"Update": {
                "TableName": table(),
                "Key": {"pk": {"S": f"OTP#{contact_id}"}},
                "UpdateExpression": ("SET otpHash = :h, keyVersion = :kv, profileId = :p, expiresAt = :exp, "
                                     "used = :f, attempts = if_not_exists(attempts, :z), "
                                     "sendCount = if_not_exists(sendCount, :z) + :one"),
                "ConditionExpression": ("attribute_not_exists(pk) OR "
                                        "(sendCount <= :maxr AND used = :f AND attempts < :maxa)"),
                "ExpressionAttributeValues": {
                    ":h": {"S": h}, ":kv": {"S": key_version}, ":p": {"S": profile_id},
                    ":exp": {"N": str(t + OTP_TTL_SECONDS)}, ":f": {"BOOL": False},
                    ":z": {"N": "0"}, ":one": {"N": "1"},
                    ":maxr": {"N": str(MAX_RESENDS)}, ":maxa": {"N": str(MAX_ATTEMPTS)}}}},
            {"Update": {
                "TableName": table(),
                # One item per customer per clock hour: the window resets by construction.
                "Key": {"pk": {"S": f"RATE#{profile_id}#{bucket}"}},
                "UpdateExpression": "SET #c = if_not_exists(#c, :z) + :one, expiresAt = :exp",
                "ConditionExpression": "attribute_not_exists(#c) OR #c < :max",
                "ExpressionAttributeNames": {"#c": "count"},
                "ExpressionAttributeValues": {
                    ":z": {"N": "0"}, ":one": {"N": "1"}, ":max": {"N": str(MAX_OTP_PER_HOUR)},
                    ":exp": {"N": str((bucket + 2) * 3600)}}}},
        ])
        return "OK"
    except ClientError as e:
        if e.response["Error"]["Code"] != "TransactionCanceledException":
            raise
        reasons = [r.get("Code") for r in e.response.get("CancellationReasons", [])]
        if reasons and reasons[0] == "ConditionalCheckFailed":
            return "RESEND_LIMIT"
        if len(reasons) > 1 and reasons[1] == "ConditionalCheckFailed":
            return "RATE_LIMITED"
        raise


def lambda_handler(event, _ctx):
    contact_id, p = contact_params(event)
    if not contact_id:
        return {"status": "BAD_REQUEST"}
    profile_id = (p.get("profileId") or "").strip()
    email = (p.get("email") or "").strip()
    first = (p.get("firstName") or "").strip()

    try:
        if not email:
            phone = (p.get("phone") or "").strip()
            if not phone:
                return {"status": "BAD_REQUEST"}
            st, prof = lookup_by_phone(phone)
            if st != "FOUND":
                audit(st, contact_id)
                return {"status": st}
            profile_id = prof["ProfileId"]
            email = email_of(prof)
            first = first or prof.get("FirstName", "")
            if "@" not in email:
                audit("NO_EMAIL", contact_id, profileId=profile_id)
                return {"status": "NO_EMAIL", "profileId": profile_id}
        if not profile_id or "@" not in email:
            return {"status": "BAD_REQUEST"}

        t = now()
        otp = f"{secrets.randbelow(1_000_000):06d}"
        kv, key = current_key()
        res = reserve(contact_id, profile_id, otp_hash(key, contact_id, otp), kv, t)
        if res != "OK":
            audit(res, contact_id, profileId=profile_id)
            return {"status": res}
    except ClientError as e:
        audit("LOOKUP_OR_STORE_FAILED", contact_id, error=e.response["Error"]["Code"])
        return {"status": "ERROR"}

    mins = OTP_TTL_SECONDS // 60
    name = first or "there"
    try:
        client("sesv2").send_email(
            FromEmailAddress=FROM,
            Destination={"ToAddresses": [email]},
            Content={"Simple": {
                "Subject": {"Data": f"{BRAND} verification code: {otp}"},
                "Body": {
                    "Text": {"Data": f"Hi {name},\n\nYour verification code is {otp}. It expires in {mins} minutes.\n\n"
                                     f"Only enter this code on your phone keypad during your call with {BRAND}. "
                                     f"We will never ask you to read it out. If you are not on a call with us, ignore this email."},
                    "Html": {"Data": f"<p>Hi {name},</p><p>Your verification code is</p>"
                                     f"<p style='font-size:28px;letter-spacing:6px'><b>{otp}</b></p>"
                                     f"<p>It expires in {mins} minutes. Only enter it on your phone keypad during your call with "
                                     f"{BRAND}. We will never ask you to read it out.</p>"}}}})
    except ClientError as e:
        # Make the stored hash unusable: nobody received this code.
        client("dynamodb").update_item(
            TableName=table(), Key={"pk": {"S": f"OTP#{contact_id}"}},
            UpdateExpression="REMOVE otpHash")
        audit("SEND_FAILED", contact_id, profileId=profile_id, error=e.response["Error"]["Code"])
        return {"status": "ERROR"}

    audit("OTP_SENT", contact_id, profileId=profile_id)
    return {"status": "SENT", "maskedEmail": mask(email), "emailDomain": email.split("@")[1],
            "profileId": profile_id, "firstName": first, "expiresInMinutes": str(mins)}
