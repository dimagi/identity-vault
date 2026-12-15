"""Makes the vault log append-only in the database, not just in Django.

- **Insert:** the database stamps `occurred_at` with its own clock and clears `shipped_at`, so a
  client can neither backdate an event nor mark it shipped before it is.
- **Update:** only `shipped_at` may change, once, from null. Anything else raises.
- **Delete and truncate** raise.

The functions pin `search_path`, so a login that can create objects in some schema can't shadow
`to_jsonb` or `now` with its own. These triggers bind every login but the table's owner, which can
drop or disable them. So the worker's login must not own the table (04 I1a: separate migration and
worker logins). Tests that need to empty this table (for example `TransactionTestCase`'s flush) have
to switch the triggers off as the owner first.
"""

from django.db import migrations

FORWARD = """
CREATE FUNCTION core_logevent_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.occurred_at := pg_catalog.now();
        NEW.shipped_at := NULL;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE'
       AND OLD.shipped_at IS NULL
       AND NEW.shipped_at IS NOT NULL
       AND (pg_catalog.to_jsonb(NEW) - 'shipped_at') = (pg_catalog.to_jsonb(OLD) - 'shipped_at') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'the vault log is append-only' USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER core_logevent_append_only
    BEFORE INSERT OR UPDATE OR DELETE ON core_logevent
    FOR EACH ROW EXECUTE FUNCTION core_logevent_append_only();

CREATE FUNCTION core_logevent_no_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'the vault log is append-only' USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER core_logevent_no_truncate
    BEFORE TRUNCATE ON core_logevent
    FOR EACH STATEMENT EXECUTE FUNCTION core_logevent_no_truncate();
"""

REVERSE = """
DROP TRIGGER core_logevent_no_truncate ON core_logevent;
DROP FUNCTION core_logevent_no_truncate();
DROP TRIGGER core_logevent_append_only ON core_logevent;
DROP FUNCTION core_logevent_append_only();
"""


class Migration(migrations.Migration):
    dependencies = [("core", "0001_initial")]

    operations = [migrations.RunSQL(FORWARD, REVERSE)]
