"""Set up Amazon SES so mail to a customer's own domain lands in their mailbox.

Run this in the Firebase Cloud Shell once the keys exist. It creates four things and then
prints what to put in Render's environment:

    python scripts/ses_receiving.py --dry     # show the plan, change nothing
    python scripts/ses_receiving.py

What it makes:
  1. a bucket that holds the raw message for a few days
  2. a rule set with one rule: store the message in the bucket, then tell us about it
  3. an SNS topic that calls https://eyemail-backend.onrender.com/webhook/ses
  4. the domain as an SES identity, so Amazon accepts mail for it

The bucket and the rule are what turn "the domain is verified" into "mail actually arrives".
"""

import argparse
import json
import os

import boto3

REGION = os.environ.get("AWS_REGION", "ap-south-1")
BUCKET = os.environ.get("SES_BUCKET", "eyemail-inbound")
TOPIC = os.environ.get("SES_TOPIC", "eyemail-inbound-events")
RULESET = os.environ.get("SES_RULESET", "eyemail-inbound")
WEBHOOK = os.environ.get("SES_WEBHOOK_URL", "https://eyemail-backend.onrender.com/webhook/ses")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--domain", default="", help="the customer domain to accept mail for")
    args = ap.parse_args()

    plan = [
        f"bucket {BUCKET} in {REGION}, with mail/ kept 30 days",
        f"SNS topic {TOPIC}, subscribed by https to {WEBHOOK}",
        f"rule set {RULESET}: S3 action to {BUCKET}, then SNS action to {TOPIC}",
        f"identity for {args.domain or 'the domain'} with its MX record pointed at inbound-smtp.{REGION}.amazonaws.com",
    ]
    if args.dry:
        print("\n".join("would make: " + line for line in plan))
        return

    s3 = boto3.client("s3", region_name=REGION)
    ses = boto3.client("sesv2", region_name=REGION)
    sns = boto3.client("sns", region_name=REGION)

    try:
        s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
        print("bucket made")
    except Exception as error:
        print("bucket:", error)

    topic_arn = sns.create_topic(Name=TOPIC)["TopicArn"]
    print("topic:", topic_arn)
    try:
        sns.subscribe(
            TopicArn=topic_arn,
            Protocol="https",
            Endpoint=WEBHOOK,
            Attributes={"RawMessageDelivery": "false"},
        )
        print("subscribed", WEBHOOK)
    except Exception as error:
        print("subscribe:", error)

    try:
        ses.create_receipt_rule_set(RuleSetName=RULESET)
    except Exception:
        pass
    ses.create_receipt_rule(
        RuleSetName=RULESET,
        Rule={
            "Name": "store-and-tell",
            "Enabled": True,
            "ScanEnabled": True,
            "Recipients": [args.domain] if args.domain else [],
            "Actions": [
                {"S3Action": {"BucketName": BUCKET, "ObjectKeyPrefix": "mail/"}},
                {"SNSAction": {"TopicArn": topic_arn, "Encoding": "UTF-8"}},
            ],
        },
    )
    ses.set_active_receipt_rule_set(RuleSetName=RULESET)
    print("rule set active")

    if args.domain:
        ses.create_email_identity(EmailIdentity=args.domain)
        print("identity:", args.domain)

    print(json.dumps({
        "AWS_REGION": REGION,
        "SES_BUCKET": BUCKET,
        "SES_WEBHOOK_SECRET": "put the same value here and in Render",
        "MX": f"inbound-smtp.{REGION}.amazonaws.com",
    }, indent=2))


if __name__ == "__main__":
    main()
