"""The vault log's copy in its bucket (R8; 08 §7, §8; 04 V1d).

Each `LogEvent` is written to the database in the same transaction as the change it records. The
worker then copies it to the log's bucket (`worker.shipping`), one object per event, and marks it
`shipped_at`. The bucket's copy is the one a database restore replays (08 §8), so it carries every
column a replay needs and nothing else: like the database's, it holds no biometric data.

- **Object key:** `v1/<YYYY>/<MM>/<DD>/<event_id>.json`, dated by the event's `occurred_at` (UTC).
  The event ID names the object, not the row's primary key, since primary keys repeat after a
  restore. Copying an event again writes the same key with the same bytes, so it changes nothing.
- **Body:** compact JSON with sorted keys: `ver` 1; `seq`, the row's primary key, which orders events
  within one database's life; `vault_id`; and the event's columns (`FIELDS`), null when empty.

The bucket has object lock enabled, as `vault_selfcheck` requires, but no default retention yet, so
the objects can still be deleted (D53; 09 item 19).
"""

import json
import logging

from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings

from identity_vault import aws, ids
from identity_vault.core.models import LogEvent

log = logging.getLogger("identity_vault.vault_log")

VERSION = 1
FIELDS = (
    "event_id",
    "occurred_at",
    "kind",
    "action_type",
    "actor_kind",
    "actor_ref",
    "action_id",
    "command_id",
    "flag_id",
    "vault_key",
    "envelope_sha256",
    "case_id",
    "code",
    "reason",
    "decision_id",
)


class LogBucketUnavailable(Exception):
    """The bucket couldn't be reached or refused the object; the event waits for the next pass.
    `code` is S3's error code, or `connection`; never its message, which names the bucket."""

    def __init__(self, code: str):
        self.code = code if ids.matches(ids.SERVICE_ERROR_CODE, code) else "unknown"
        super().__init__("log bucket unavailable")


def object_key(event: LogEvent) -> str:
    day = event.occurred_at.strftime("%Y/%m/%d")
    return f"v{VERSION}/{day}/{event.event_id}.json"


def body(event: LogEvent) -> bytes:
    document = {"ver": VERSION, "seq": event.pk, "vault_id": event.vault.vault_id if event.vault_id else None}
    for name in FIELDS:
        value = getattr(event, name)
        document[name] = value if value is None or isinstance(value, str) else str(value)
    document["occurred_at"] = event.occurred_at.isoformat(timespec="microseconds")
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class LogBucket:
    """The vault log's bucket, by its configured name."""

    def __init__(self, client=None, bucket: str | None = None):
        self._client = client
        self._bucket = bucket or settings.VAULT.log_bucket

    def put(self, event: LogEvent) -> None:
        try:
            self._s3.put_object(
                Bucket=self._bucket,
                Key=object_key(event),
                Body=body(event),
                ContentType="application/json",
                ChecksumAlgorithm="SHA256",
            )
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
        except BotoCoreError:
            code = "connection"
        else:
            return
        # Raised here, outside the handler, so the AWS error (whose message names the bucket) isn't chained.
        raise LogBucketUnavailable(code)

    @property
    def _s3(self):
        if self._client is None:
            self._client = aws.client("s3")
        return self._client
