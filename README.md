# Amazon Connect email OTP for voice callers

[![CI](https://github.com/SarojKumarJena/amazon-connect-email-otp/actions/workflows/ci.yml/badge.svg)](https://github.com/SarojKumarJena/amazon-connect-email-otp/actions/workflows/ci.yml)

Verify inbound callers with a one-time code sent to the email on their Amazon Connect Customer Profile. Built only on AWS services: no Twilio or other third-party OTP provider.

<img width="1279" height="493" alt="image" src="https://github.com/user-attachments/assets/2a783912-333d-460b-8e6a-5aecb7eb6adc" />

```
Caller ──▶ Amazon Connect ──▶ GenerateOtp ──▶ Customer Profiles (lookup by caller number)
                │                 ├──▶ DynamoDB (OTP hash, counters)
                │                 └──▶ Amazon SES ──▶ customer inbox
                └──(keyed code)─▶ VerifyOtp ──▶ DynamoDB + Secrets Manager (HMAC key)
```

One SAM stack deploys everything, including the contact flow.

![Amazon Connect OTP architecture with Lambda, DynamoDB and SES](docs/architecture.png)

![Call sequence](docs/call-sequence.png)

An editable version is in `docs/architecture.drawio` ([diagrams.net](https://app.diagrams.net)).

## AWS architecture

Each AWS service in the solution, shown with its official icon. The numbers follow one call from start to finish.

![AWS architecture with service icons](docs/aws-architecture.png)

## What the caller experiences

1. Calls your number. The flow looks up their profile by caller ID.
2. Hears: *"We have sent a 6-digit verification code to your registered email address at gmail.com."*
3. Keys the code and presses `#`.
4. Outcome:
   - Correct code: hears a confirmation, and the contact attribute `authenticated=true` is set.
   - Wrong code: hears how many attempts are left.
   - Expired code: a new code is sent automatically.
   - Too many wrong codes, or no profile found: the call ends with `authenticated=false`.

## Security properties

| Control | Value |
|---|---|
| Code | 6 digits from a CSPRNG, single use |
| Lifetime | 5 minutes (`OtpTtlSeconds`) |
| Attempts | 3 per call, then locked; resends do not refill attempts |
| Resends | 2 per call |
| Rate limit | 5 codes per customer per clock hour |
| Storage | `HMAC-SHA256(key, contactId:code)` only; key in Secrets Manager |
| Binding | A code from one call is useless on any other call |
| Concurrency | Attempts are consumed atomically before comparing; only one correct entry can win |
| Key rotation | Each code records its key version, so rotation never breaks a live code |
| Logging | Flow logging is turned off during the OTP steps; audit logs never contain codes |

Email OTP is a moderate-assurance factor. Use it for account servicing, and add step-up checks for high-risk changes.

## Prerequisites

- An Amazon Connect instance with **Customer Profiles enabled**.
- An **SES identity in production mode** in the same Region. If your instance has the email channel enabled, its `<alias>.email.connect.aws` domain is already verified and works as the sender domain.
- Customer profiles with phone numbers in **E.164 format** (`+15550100000`) and an email in **Email address**, **Personal email** or **Business email**.
- AWS CLI and [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html). AWS CloudShell has both preinstalled.

## Deploy

```bash
git clone https://github.com/SarojKumarJena/amazon-connect-email-otp.git
cd amazon-connect-email-otp

# Values for your account
REGION=us-east-1
INSTANCE_ARN=arn:aws:connect:$REGION:<account-id>:instance/<instance-id>
DOMAIN=<your Customer Profiles domain name>     # Connect console → your instance → Customer profiles
FROM=otp@<your SES-verified domain>
KEY=$(aws customer-profiles get-domain --region $REGION --domain-name $DOMAIN \
      --query DefaultEncryptionKey --output text)

sam build
sam deploy --guided --region $REGION --stack-name connect-email-otp --capabilities CAPABILITY_IAM \
  --parameter-overrides ConnectInstanceArn=$INSTANCE_ARN FromAddress=$FROM \
  BrandName="Acme Support" ProfilesDomainName=$DOMAIN ProfilesKmsKeyArn=$KEY
```

If `get-domain` returns `None`, the domain uses an AWS-owned key. In that case pass any key ARN you own, or remove the KMS statement from `template.yaml`.

The stack creates the following:

- a DynamoDB table and a Secrets Manager HMAC key;
- the two Lambda functions, each with a least-privilege role;
- the Connect integrations;
- the **`OTP-Voice-Auth` contact flow**, which is published and ready to use.

Last step: in the Connect admin website, go to **Channels → Phone numbers**, choose a number and set its flow to **OTP-Voice-Auth**.

## Test

**From the CLI**, before making any calls:

```bash
FN=$(aws cloudformation describe-stacks --stack-name connect-email-otp --region $REGION \
  --query "Stacks[0].Outputs[?OutputKey=='GenerateOtpFunctionArn'].OutputValue" --output text)
sed -i 's/+15550100000/<a phone on a real profile>/' events/generate.json
aws lambda invoke --region $REGION --function-name "$FN" --cli-binary-format raw-in-base64-out \
  --payload file://events/generate.json out.json && cat out.json
```

The output should show `"status": "SENT"`, and the email should arrive. Put the code into `events/verify.json` and invoke `VerifyOtpFunctionArn` the same way.

**Automated tests** (against mocked AWS, no account needed):

```bash
pip install -r requirements-dev.txt
pytest -q tests
```

There are 19 tests. They cover the happy path, single use, lockout, malformed input, expiry and reissue, resend limits, the hourly rate window and its reset, cross-call replay, parallel guessing, parallel correct entries, key rotation mid-call, the profile edge cases (including auto-created duplicate profiles) and SES failure.

## Lambda contracts

| Function | Input | `status` values | Other outputs |
|---|---|---|---|
| GenerateOtp | `phone`, or `profileId` + `email` | `SENT` `NOT_FOUND` `MULTIPLE_FOUND` `NO_EMAIL` `RATE_LIMITED` `RESEND_LIMIT` `BAD_REQUEST` `ERROR` | `maskedEmail` `emailDomain` `profileId` `firstName` `expiresInMinutes` |
| VerifyOtp | `otp` | `VALID` `INVALID` `EXPIRED` `LOCKED` `NOT_FOUND` `BAD_REQUEST` | `attemptsLeft` `profileId` |

The functions never return the code to Connect. They can be reused for chat by passing the typed code as `otp`.

## DynamoDB items

| Key | Purpose | Expires |
|---|---|---|
| `OTP#<contactId>` | `otpHash`, `keyVersion`, `attempts`, `sendCount`, `used` | 5 minutes (also enforced in code, since TTL deletion lags) |
| `RATE#<profileId>#<hour>` | Send counter for one clock hour | After 2 hours |

## Customise

- **Hand off to an agent:** in the flow, replace the final **Disconnect** with **Set working queue** → **Transfer to queue**, and show the `authenticated` attribute to agents.
- **Limits:** change `OtpTtlSeconds` (a parameter) or `MAX_ATTEMPTS`, `MAX_RESENDS` and `MAX_OTP_PER_HOUR` (environment variables in `template.yaml`).
- **Wording:** edit the prompts in `template.yaml` (`OtpContactFlow`) and the email text in `src/generate_otp.py`.
- **Transcripts:** enable Contact Lens redaction so no digits appear in them.

`flow/contact-flow-otp-voice.template.json` holds the same flow for manual import. Replace the `${...}` placeholders with your function ARNs and brand name before importing.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `NOT_FOUND` for a number that exists | The profile phone number isn't in E.164 format |
| `MULTIPLE_FOUND` | Two or more profiles with this phone number have an email; merge or delete the extra profiles |
| `ERROR`, with `AccessDeniedException` in the logs | Wrong `ProfilesKmsKeyArn`, or the key policy doesn't delegate to IAM |
| `ERROR`, with `MessageRejected` | `FromAddress` isn't on a verified SES identity, or SES is still in sandbox |
| Email lands in spam | You're sending from a free-mail address; use a domain you control |

Diagnose with:

```bash
aws logs tail /aws/lambda/<function-name> --since 10m | grep audit
```

## Clean up

```bash
sam delete --stack-name connect-email-otp --region $REGION
```

## Cost

Each verified call uses roughly the following: two Lambda invocations, a few DynamoDB writes, one Customer Profiles search and one SES email. That is negligible next to Connect telephony charges. Check current pricing for your Region.

## License

MIT. See [LICENSE](LICENSE).
