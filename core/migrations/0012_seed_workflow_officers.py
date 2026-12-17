from django.db import migrations
from django.contrib.auth.hashers import make_password


def seed_workflow_officers(apps, schema_editor):
    import sys
    if "test" in sys.argv:
        # In test suite, test cases create their own users in setUp
        return

    User = apps.get_model("core", "User")
    AssistantCommissioner = apps.get_model("core", "AssistantCommissioner")
    Tehsil = apps.get_model("core", "Tehsil")

    # Ensure AC offices exist
    ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
    ac_islamgarh, _ = AssistantCommissioner.objects.get_or_create(name="Islamgarh", defaults={"is_active": True})
    ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})

    # Ensure Tehsils exist with correct AC foreign keys
    Tehsil.objects.get_or_create(ac=ac_mirpur, name="Mirpur", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_mirpur, name="Khari", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_islamgarh, name="Islamgarh", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_islamgarh, name="Chakswari", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_dadyal, name="Dadyal", defaults={"is_active": True})

    # Hash passwords
    ac_pw = make_password("acmirpur12")
    teh_pw = make_password("tehsildar12")

    # 1. AC Officers
    # AC Mirpur
    ac_m, created = User.objects.get_or_create(
        cnic="8220155555551",
        defaults={
            "full_name": "AC Mirpur Officer",
            "phone": "03005555551",
            "email": "ac.mirpur@mirpur.ajk.gov.pk",
            "role": "AC",
            "tehsil": "Mirpur",
            "password": ac_pw,
            "is_active": True,
            "is_staff": True,
        },
    )
    if not created:
        ac_m.tehsil = "Mirpur"
        ac_m.role = "AC"
        ac_m.is_active = True
        ac_m.save()

    # Update demo AC account to Mirpur if present
    demo_ac = User.objects.filter(cnic="3740533333333").first()
    if demo_ac:
        demo_ac.tehsil = "Mirpur"
        demo_ac.role = "AC"
        demo_ac.is_active = True
        demo_ac.save()

    # AC Dadyal
    ac_d = User.objects.filter(cnic="8220155555555").first()
    if ac_d:
        ac_d.tehsil = "Dadyal"
        ac_d.role = "AC"
        ac_d.is_active = True
        ac_d.save()
    else:
        User.objects.create(
            cnic="8220155555555",
            full_name="Raja Saleem",
            phone="03005555555",
            email="ac.dadyal@mirpur.ajk.gov.pk",
            role="AC",
            tehsil="Dadyal",
            password=ac_pw,
            is_active=True,
            is_staff=True,
        )

    # AC Islamgarh
    ac_i, created = User.objects.get_or_create(
        cnic="8220155555552",
        defaults={
            "full_name": "AC Islamgarh Officer",
            "phone": "03005555552",
            "email": "ac.islamgarh@mirpur.ajk.gov.pk",
            "role": "AC",
            "tehsil": "Islamgarh",
            "password": ac_pw,
            "is_active": True,
            "is_staff": True,
        },
    )
    if not created:
        ac_i.tehsil = "Islamgarh"
        ac_i.role = "AC"
        ac_i.is_active = True
        ac_i.save()

    # 2. Tehsildar Officers
    # Fix existing Salman Khan (Kharii -> Khari)
    sk = User.objects.filter(cnic="8130243491703").first()
    if sk:
        sk.tehsil = "Khari"
        sk.role = "TEHSILDAR"
        sk.is_active = True
        sk.save()
    else:
        User.objects.create(
            cnic="8130243491703",
            full_name="Salman Khan",
            phone="03004349170",
            email="tehsildar.khari@mirpur.ajk.gov.pk",
            role="TEHSILDAR",
            tehsil="Khari",
            password=teh_pw,
            is_active=True,
            is_staff=True,
        )

    # Tehsildar Mirpur
    tm, created = User.objects.get_or_create(
        cnic="8130211111111",
        defaults={
            "full_name": "Tehsildar Mirpur",
            "phone": "03001111111",
            "email": "tehsildar.mirpur@mirpur.ajk.gov.pk",
            "role": "TEHSILDAR",
            "tehsil": "Mirpur",
            "password": teh_pw,
            "is_active": True,
            "is_staff": True,
        },
    )
    if not created:
        tm.tehsil = "Mirpur"
        tm.role = "TEHSILDAR"
        tm.is_active = True
        tm.save()

    # Tehsildar Islamgarh
    ti, created = User.objects.get_or_create(
        cnic="8130222222222",
        defaults={
            "full_name": "Tehsildar Islamgarh",
            "phone": "03002222222",
            "email": "tehsildar.islamgarh@mirpur.ajk.gov.pk",
            "role": "TEHSILDAR",
            "tehsil": "Islamgarh",
            "password": teh_pw,
            "is_active": True,
            "is_staff": True,
        },
    )
    if not created:
        ti.tehsil = "Islamgarh"
        ti.role = "TEHSILDAR"
        ti.is_active = True
        ti.save()

    # Tehsildar Chakswari
    tc, created = User.objects.get_or_create(
        cnic="8130233333333",
        defaults={
            "full_name": "Tehsildar Chakswari",
            "phone": "03003333333",
            "email": "tehsildar.chakswari@mirpur.ajk.gov.pk",
            "role": "TEHSILDAR",
            "tehsil": "Chakswari",
            "password": teh_pw,
            "is_active": True,
            "is_staff": True,
        },
    )
    if not created:
        tc.tehsil = "Chakswari"
        tc.role = "TEHSILDAR"
        tc.is_active = True
        tc.save()

    # Tehsildar Dadyal
    td, created = User.objects.get_or_create(
        cnic="8130244444444",
        defaults={
            "full_name": "Tehsildar Dadyal",
            "phone": "03004444444",
            "email": "tehsildar.dadyal@mirpur.ajk.gov.pk",
            "role": "TEHSILDAR",
            "tehsil": "Dadyal",
            "password": teh_pw,
            "is_active": True,
            "is_staff": True,
        },
    )
    if not created:
        td.tehsil = "Dadyal"
        td.role = "TEHSILDAR"
        td.is_active = True
        td.save()


class Migration(migrations.Migration):

    dependencies = [
        ("core", "0011_complaint_attachment_complaint_attachment_filename_and_more"),
    ]

    operations = [
        migrations.RunPython(seed_workflow_officers, migrations.RunPython.noop),
    ]
