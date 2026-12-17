from django.db import migrations


def verify_and_enforce_ac_tehsil_mapping(apps, schema_editor):
    """Verifies and ensures the user-approved AC-Tehsil mapping is accurately configured:

    - AC Mirpur: Tehsil Mirpur, Tehsil Khari
    - AC Dadyal: Tehsil Dadyal
    - AC Islamgarh: Tehsil Islamgarh, Tehsil Chakswari
    """
    AssistantCommissioner = apps.get_model("core", "AssistantCommissioner")
    Tehsil = apps.get_model("core", "Tehsil")

    approved_mapping = {
        "Mirpur": ["Mirpur", "Khari"],
        "Dadyal": ["Dadyal"],
        "Islamgarh": ["Islamgarh", "Chakswari"],
    }

    for ac_name, tehsil_names in approved_mapping.items():
        ac, _ = AssistantCommissioner.objects.get_or_create(
            name=ac_name, defaults={"is_active": True}
        )
        if not ac.is_active:
            ac.is_active = True
            ac.save(update_fields=["is_active"])

        for tehsil_name in tehsil_names:
            tehsil, created = Tehsil.objects.get_or_create(
                ac=ac,
                name=tehsil_name,
                defaults={"is_active": True},
            )
            if not created:
                updates = []
                if not tehsil.is_active:
                    tehsil.is_active = True
                    updates.append("is_active")
                if tehsil.ac_id != ac.id:
                    tehsil.ac = ac
                    updates.append("ac")
                if updates:
                    tehsil.save(update_fields=updates)


def apply_postgresql_trigger(apps, schema_editor):
    """Enforce cross-table AC-Tehsil consistency at the PostgreSQL database engine level.

    Prevents contradictory foreign keys (ac_id and tehsil_ref_id) on core_complaint.
    """
    if schema_editor.connection.vendor == "postgresql":
        with schema_editor.connection.cursor() as cursor:
            cursor.execute("""
                CREATE OR REPLACE FUNCTION check_complaint_ac_tehsil_consistency()
                RETURNS TRIGGER AS $$
                DECLARE
                    v_tehsil_ac_id integer;
                BEGIN
                    IF NEW.tehsil_ref_id IS NOT NULL AND NEW.ac_id IS NOT NULL THEN
                        SELECT ac_id INTO v_tehsil_ac_id FROM core_tehsil WHERE id = NEW.tehsil_ref_id;
                        IF v_tehsil_ac_id IS NOT NULL AND v_tehsil_ac_id <> NEW.ac_id THEN
                            RAISE EXCEPTION 'Contradictory jurisdiction: Tehsil ID % belongs to AC ID %, not AC ID %',
                                NEW.tehsil_ref_id, v_tehsil_ac_id, NEW.ac_id;
                        END IF;
                    END IF;
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_check_complaint_ac_tehsil_consistency ON core_complaint;

                CREATE TRIGGER trg_check_complaint_ac_tehsil_consistency
                BEFORE INSERT OR UPDATE OF ac_id, tehsil_ref_id ON core_complaint
                FOR EACH ROW
                EXECUTE FUNCTION check_complaint_ac_tehsil_consistency();
            """)


def remove_postgresql_trigger(apps, schema_editor):
    if schema_editor.connection.vendor == "postgresql":
        with schema_editor.connection.cursor() as cursor:
            cursor.execute("""
                DROP TRIGGER IF EXISTS trg_check_complaint_ac_tehsil_consistency ON core_complaint;
                DROP FUNCTION IF EXISTS check_complaint_ac_tehsil_consistency();
            """)


class Migration(migrations.Migration):

    dependencies = [
        ("core", "0009_alter_complaint_status_and_more"),
    ]

    operations = [
        migrations.RunPython(
            verify_and_enforce_ac_tehsil_mapping,
            reverse_code=migrations.RunPython.noop,
        ),
        migrations.RunPython(
            apply_postgresql_trigger,
            reverse_code=remove_postgresql_trigger,
        ),
    ]
