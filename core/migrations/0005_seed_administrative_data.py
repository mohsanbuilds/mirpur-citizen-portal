from django.db import migrations


def seed_administrative_data(apps, schema_editor):
    AssistantCommissioner = apps.get_model("core", "AssistantCommissioner")
    Tehsil = apps.get_model("core", "Tehsil")
    Department = apps.get_model("core", "Department")
    ComplaintCategory = apps.get_model("core", "ComplaintCategory")

    # 1. Seed AC Offices
    # Configuration: 3 ACs (Mirpur, Islamgarh, Dadyal)
    ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
        name="Mirpur", defaults={"is_active": True}
    )
    ac_islamgarh, _ = AssistantCommissioner.objects.get_or_create(
        name="Islamgarh", defaults={"is_active": True}
    )
    ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(
        name="Dadyal", defaults={"is_active": True}
    )

    # 2. Seed Tehsils (5 Tehsils)
    # Under Mirpur: Mirpur, Khari
    Tehsil.objects.get_or_create(
        ac=ac_mirpur, name="Mirpur", defaults={"is_active": True}
    )
    Tehsil.objects.get_or_create(
        ac=ac_mirpur, name="Khari", defaults={"is_active": True}
    )

    # Under Islamgarh: Islamgarh, Chakswari
    Tehsil.objects.get_or_create(
        ac=ac_islamgarh, name="Islamgarh", defaults={"is_active": True}
    )
    Tehsil.objects.get_or_create(
        ac=ac_islamgarh, name="Chakswari", defaults={"is_active": True}
    )

    # Under Dadyal: Dadyal
    Tehsil.objects.get_or_create(
        ac=ac_dadyal, name="Dadyal", defaults={"is_active": True}
    )

    # 3. Seed Departments
    dept_revenue, _ = Department.objects.get_or_create(
        name="Revenue / Tehsildar Office", defaults={"code": "REV", "is_active": True}
    )
    dept_law_order, _ = Department.objects.get_or_create(
        name="Law & Order Administration", defaults={"code": "LND", "is_active": True}
    )
    dept_police, _ = Department.objects.get_or_create(
        name="Police Department", defaults={"code": "POL", "is_active": True}
    )
    dept_roads, _ = Department.objects.get_or_create(
        name="Roads and Infrastructure", defaults={"code": "RDS", "is_active": True}
    )
    dept_municipal, _ = Department.objects.get_or_create(
        name="Municipal Services", defaults={"code": "MUN", "is_active": True}
    )
    dept_sanitation, _ = Department.objects.get_or_create(
        name="Sanitation", defaults={"code": "SAN", "is_active": True}
    )
    dept_water, _ = Department.objects.get_or_create(
        name="Water Supply", defaults={"code": "WTR", "is_active": True}
    )
    dept_admin, _ = Department.objects.get_or_create(
        name="General District Administration", defaults={"code": "DC", "is_active": True}
    )

    # 4. Seed Complaint Categories
    # Exact categories: Land Revenue, Law and Order, Police, Roads and Infrastructure, Municipal Services, Sanitation, Water Supply, Other
    categories_data = [
        {"name": "Land Revenue", "default_dept": dept_revenue, "is_other": False},
        {"name": "Law and Order", "default_dept": dept_law_order, "is_other": False},
        {"name": "Police", "default_dept": dept_police, "is_other": False},
        {"name": "Roads and Infrastructure", "default_dept": dept_roads, "is_other": False},
        {"name": "Municipal Services", "default_dept": dept_municipal, "is_other": False},
        {"name": "Sanitation", "default_dept": dept_sanitation, "is_other": False},
        {"name": "Water Supply", "default_dept": dept_water, "is_other": False},
        {"name": "Other", "default_dept": dept_admin, "is_other": True},
    ]

    for cat in categories_data:
        ComplaintCategory.objects.get_or_create(
            name=cat["name"],
            defaults={
                "default_department": cat["default_dept"],
                "is_other": cat["is_other"],
                "is_active": True,
            },
        )


def remove_administrative_data(apps, schema_editor):
    pass


class Migration(migrations.Migration):

    dependencies = [
        ("core", "0004_assistantcommissioner_complaintcategory_department_and_more"),
    ]

    operations = [
        migrations.RunPython(seed_administrative_data, remove_administrative_data),
    ]
