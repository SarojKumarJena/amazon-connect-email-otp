"""VerifyOtp — invoked by Amazon Connect.

Parameter: otp (from Store customer input)
Returns status: VALID | INVALID | EXPIRED | LOCKED | NOT_FOUND | BAD_REQUEST, attemptsLeft
"""
import hmac
from botocore.exceptions import ClientError
from common import client, table, key_for, otp_hash, now, contact_params, audit, MAX_ATTEMPTS


def classify_failure(contact_id, t):
    item = client("dynamodb").get_item(TableName=table(), Key={"pk": {"S": f"OTP#{contact_id}"}},
                                       ConsistentRead=True).get("Item")
    if not item or "otpHash" not in item:
        return {"status": "NOT_FOUND", "attemptsLeft": "0"}
    if item["used"]["BOOL"] or int(item["attempts"]["N"]) >= MAX_ATTEMPTS:
        audit("OTP_LOCKED", contact_id, profileId=item.get("profileId", {}).get("S"))
        return {"status": "LOCKED", "attemptsLeft": "0"}
    if int(item["expiresAt"]["N"]) <= t:
        audit("OTP_EXPIRED", contact_id)
        return {"status": "EXPIRED", "attemptsLeft": str(MAX_ATTEMPTS - int(item["attempts"]["N"]))}
    return {"status": "LOCKED", "attemptsLeft": "0"}


def lambda_handler(event, _ctx):
    contact_id, p = contact_params(event)
    if not contact_id:
        return {"status": "BAD_REQUEST", "attemptsLeft": "0"}
    otp = (p.get("otp") or "").strip()
    t = now()
    key = {"pk": {"S": f"OTP#{contact_id}"}}

    # 1. Consume one attempt atomically BEFORE comparing. Malformed input also costs an attempt.
    try:
        item = client("dynamodb").update_item(
            TableName=table(), Key=key,
            UpdateExpression="SET attempts = attempts + :one",
            ConditionExpression="attribute_exists(otpHash) AND used = :f AND attempts < :max AND expiresAt > :now",
            ExpressionAttributeValues={":one": {"N": "1"}, ":f": {"BOOL": False},
                                       ":max": {"N": str(MAX_ATTEMPTS)}, ":now": {"N": str(t)}},
            ReturnValues="ALL_NEW")["Attributes"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        return classify_failure(contact_id, t)

    left = MAX_ATTEMPTS - int(item["attempts"]["N"])
    profile_id = item.get("profileId", {}).get("S", "")
    well_formed = otp.isdigit() and len(otp) == 6
    expected = item["otpHash"]["S"]
    actual = otp_hash(key_for(item["keyVersion"]["S"]), contact_id, otp) if well_formed else ""

    if well_formed and hmac.compare_digest(expected, actual):
        # 2. Single use: only one concurrent correct entry can win.
        try:
            client("dynamodb").update_item(
                TableName=table(), Key=key,
                UpdateExpression="SET used = :t, verifiedAt = :now",
                ConditionExpression="used = :f",
                ExpressionAttributeValues={":t": {"BOOL": True}, ":f": {"BOOL": False}, ":now": {"N": str(t)}})
        except ClientError as e:
            if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            return {"status": "LOCKED", "attemptsLeft": "0"}
        audit("OTP_VERIFIED", contact_id, profileId=profile_id)
        return {"status": "VALID", "attemptsLeft": str(left), "profileId": profile_id}

    audit("OTP_INVALID", contact_id, profileId=profile_id, attemptsLeft=left)
    return {"status": "LOCKED" if left <= 0 else "INVALID", "attemptsLeft": str(max(left, 0))}
