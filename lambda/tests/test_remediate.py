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
