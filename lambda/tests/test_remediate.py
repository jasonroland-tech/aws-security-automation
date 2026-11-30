import os
import sys
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remediate_public_bucket as r  # noqa: E402


def event(name="PutBucketPolicy", bucket="lakeview-test", error=None, params=None):
    detail = {
        "eventName": name,
        "requestParameters": {"bucketName": bucket, **(params or {})},
        "userIdentity": {"arn": "arn:aws:sts::111111111111:assumed-role/dev/jason"},
    }
    if error:
        detail["errorCode"] = error
    return {"detail": detail}


def clients(tags=None):
    s3, sns = mock.MagicMock(), mock.MagicMock()
    if tags is None:
        s3.get_bucket_tagging.side_effect = Exception("NoSuchTagSet")
    else:
        s3.get_bucket_tagging.return_value = {"TagSet": tags}
    return s3, sns


def test_public_policy_is_blocked_and_alerted():
    s3, sns = clients()
    with mock.patch.dict(os.environ, {"ALERT_TOPIC_ARN": "arn:aws:sns:us-east-2:1:alerts"}):
        out = r.handler(event(), None, s3, sns)
    assert out == {"action": "remediated", "bucket": "lakeview-test"}
    s3.put_public_access_block.assert_called_once_with(Bucket="lakeview-test", PublicAccessBlockConfiguration=r.FULL_BLOCK)
    sns.publish.assert_called_once()
    assert "jason" in sns.publish.call_args.kwargs["Message"]


def test_removing_block_public_access_is_reverted():
    s3, sns = clients()
    assert r.handler(event("DeletePublicAccessBlock"), None, s3, sns)["action"] == "remediated"


def test_approved_exception_is_skipped():
    s3, sns = clients(tags=[{"Key": "public-approved", "Value": "true"}])
    assert r.handler(event(), None, s3, sns)["action"] == "skipped"
    s3.put_public_access_block.assert_not_called()


def test_failed_api_call_is_ignored():
    s3, sns = clients()
    assert r.handler(event(error="AccessDenied"), None, s3, sns)["action"] == "ignored"
    s3.put_public_access_block.assert_not_called()


def test_our_own_fix_does_not_loop():
    s3, sns = clients()
    params = {"PublicAccessBlockConfiguration": dict(r.FULL_BLOCK)}
    assert r.handler(event("PutPublicAccessBlock", params=params), None, s3, sns)["action"] == "ignored"


def test_partial_block_is_fixed():
    s3, sns = clients()
    params = {"PublicAccessBlockConfiguration": {**r.FULL_BLOCK, "BlockPublicPolicy": False}}
    assert r.handler(event("PutPublicAccessBlock", params=params), None, s3, sns)["action"] == "remediated"


def test_unrelated_event_is_ignored():
    s3, sns = clients()
    assert r.handler(event("GetObject"), None, s3, sns)["action"] == "ignored"


def test_remediation_is_written_to_the_audit_table():
    s3, sns = clients()
    ddb = mock.MagicMock()
    with mock.patch.dict(os.environ, {"AUDIT_TABLE": "lakeview-remediation-log"}):
        r.handler(event(), None, s3, sns, ddb)
    ddb.put_item.assert_called_once()
    item = ddb.put_item.call_args.kwargs["Item"]
    assert item["bucket"] == {"S": "lakeview-test"}
    assert item["action"] == {"S": "remediated"}
    assert "jason" in item["actor"]["S"]


def test_approved_exception_is_also_audited():
    s3, sns = clients(tags=[{"Key": "public-approved", "Value": "true"}])
    ddb = mock.MagicMock()
    with mock.patch.dict(os.environ, {"AUDIT_TABLE": "lakeview-remediation-log"}):
        r.handler(event(), None, s3, sns, ddb)
    assert ddb.put_item.call_args.kwargs["Item"]["action"] == {"S": "skipped"}


def test_ignored_events_are_not_audited():
    s3, sns = clients()
    ddb = mock.MagicMock()
    with mock.patch.dict(os.environ, {"AUDIT_TABLE": "lakeview-remediation-log"}):
        r.handler(event(error="AccessDenied"), None, s3, sns, ddb)
    ddb.put_item.assert_not_called()


def test_audit_records_expire_after_a_year():
    from datetime import datetime, timezone
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    item = r.audit_item("b", "remediated", "PutBucketPolicy", "arn", now)
    assert int(item["expires_at"]["N"]) - int(now.timestamp()) == 365 * 86400
    assert item["timestamp"] == {"S": "2026-12-01T00:00:00Z"}
