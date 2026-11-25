"""Auto remediation: if anyone opens an S3 bucket to the public, turn Block Public Access back on.

Triggered by EventBridge on S3 API calls recorded by CloudTrail. Buckets tagged
public-approved=true (an approved exception, e.g. a public website) are left alone and logged.
"""
import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)

EXCEPTION_TAG = "public-approved"
WATCHED_EVENTS = {"PutBucketPolicy", "PutBucketAcl", "DeletePublicAccessBlock", "PutPublicAccessBlock"}
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _clients():
    import boto3  # imported here so unit tests don't need AWS libraries

    return boto3.client("s3"), boto3.client("sns")


def is_approved_exception(s3, bucket):
    try:
        tags = s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except Exception:  # no tags at all raises NoSuchTagSet
        return False
    return any(t["Key"] == EXCEPTION_TAG and t["Value"].lower() == "true" for t in tags)


def already_blocked(detail):
    """PutPublicAccessBlock that turns everything ON is the fix itself, not a problem."""
    if detail.get("eventName") != "PutPublicAccessBlock":
        return False
    config = (detail.get("requestParameters") or {}).get("PublicAccessBlockConfiguration", {})
    return all(config.get(k) is True for k in FULL_BLOCK)


def handler(event, context, s3=None, sns=None):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    bucket = (detail.get("requestParameters") or {}).get("bucketName")
    actor = (detail.get("userIdentity") or {}).get("arn", "unknown")

    if event_name not in WATCHED_EVENTS or not bucket or detail.get("errorCode"):
        return {"action": "ignored", "reason": "not a successful public access change"}
    if already_blocked(detail):
        return {"action": "ignored", "reason": "change already blocks public access"}

    if s3 is None or sns is None:
        s3, sns = _clients()

    if is_approved_exception(s3, bucket):
        logger.info(json.dumps({"bucket": bucket, "action": "skipped", "reason": "approved exception", "actor": actor}))
        return {"action": "skipped", "bucket": bucket}

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=FULL_BLOCK)

    message = (
        f"Bucket '{bucket}' was opened to the public by {actor} ({event_name}). "
        "Block Public Access was turned back on automatically. "
        f"If this bucket must be public, get approval and tag it {EXCEPTION_TAG}=true."
    )
    logger.info(json.dumps({"bucket": bucket, "action": "remediated", "event": event_name, "actor": actor}))
    topic = os.environ.get("ALERT_TOPIC_ARN")
    if topic:
        sns.publish(TopicArn=topic, Subject=f"Auto remediated public S3 bucket: {bucket}", Message=message)
    return {"action": "remediated", "bucket": bucket}
