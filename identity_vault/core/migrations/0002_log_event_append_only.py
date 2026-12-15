"""Makes the vault log append-only in the database, for every client, not just Django.

A row can be inserted, and its `shipped_at` set once, when it reaches the object-locked bucket.
Nothing else: any other update, or any delete, raises. Truncation is left to the database grants
(I1a gives the worker no TRUNCATE or DELETE on this table), since row triggers don't see it.
"""

from django.db import migrations

FORWARD = """
CREATE FUNCTION core_logevent_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'the vault log is append-only' USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.shipped_at IS NOT NULL
       OR (to_jsonb(NEW) - 'shipped_at') IS DISTINCT FROM (to_jsonb(OLD) - 'shipped_at') THEN
        RAISE EXCEPTION 'the vault log is append-only' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER core_logevent_append_only
    BEFORE UPDATE OR DELETE ON core_logevent
    FOR EACH ROW EXECUTE FUNCTION core_logevent_append_only();
"""

REVERSE = """
DROP TRIGGER core_logevent_append_only ON core_logevent;
DROP FUNCTION core_logevent_append_only();
"""


class Migration(migrations.Migration):
    dependencies = [("core", "0001_initial")]

    operations = [migrations.RunSQL(FORWARD, REVERSE)]
