from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("core", "0012_seed_workflow_officers"),
    ]

    operations = [
        migrations.AddField(
            model_name="user",
            name="exclude_from_public_statistics",
            field=models.BooleanField(
                default=False,
                help_text="Mark test/demo accounts to exclude from public citizen-registration statistics.",
            ),
        ),
    ]
