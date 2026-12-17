import os
import shutil
from pathlib import Path
from django.conf import settings
from django.db import migrations, models
import core.storage


def relocate_existing_private_uploads(apps, schema_editor):
    """Move existing complaint_attachments and investigation_evidence out of public MEDIA_ROOT
    into PRIVATE_MEDIA_ROOT so they can never be served publicly by static/media handlers."""
    base_dir = Path(settings.BASE_DIR)
    pairs = [
        (base_dir / "media", Path(os.getenv("PRIVATE_MEDIA_ROOT", str(base_dir / "private_media")))),
        (Path(settings.MEDIA_ROOT), Path(settings.PRIVATE_MEDIA_ROOT)),
    ]
    seen = set()
    for src_root, dst_root in pairs:
        key = (str(src_root.resolve()), str(dst_root.resolve()))
        if key in seen or key[0] == key[1]:
            continue
        seen.add(key)
        for subdir in ("complaint_attachments", "investigation_evidence"):
            src_dir = src_root / subdir
            if not src_dir.exists():
                continue
            for root, _dirs, files in os.walk(src_dir):
                rel = Path(root).relative_to(src_root)
                target_dir = dst_root / rel
                target_dir.mkdir(parents=True, exist_ok=True)
                for fname in files:
                    src_file = Path(root) / fname
                    dst_file = target_dir / fname
                    if not dst_file.exists():
                        shutil.move(str(src_file), str(dst_file))
                    else:
                        src_file.unlink(missing_ok=True)
            shutil.rmtree(src_dir, ignore_errors=True)


class Migration(migrations.Migration):

    dependencies = [
        ("core", "0017_complaint_unassigned_route_default"),
    ]

    operations = [
        migrations.AlterField(
            model_name="complaint",
            name="attachment",
            field=models.FileField(
                blank=True,
                help_text="Optional supporting attachment submitted by citizen (PDF, PNG, JPG, JPEG only)",
                null=True,
                storage=core.storage.get_private_storage,
                upload_to="complaint_attachments/%Y/%m/",
            ),
        ),
        migrations.AlterField(
            model_name="investigationreport",
            name="attachment",
            field=models.FileField(
                blank=True,
                help_text="Optional documentary evidence or site photos (PDF, PNG, JPG, JPEG only, max 5MB)",
                null=True,
                storage=core.storage.get_private_storage,
                upload_to="investigation_evidence/%Y/%m/",
            ),
        ),
        migrations.RunPython(relocate_existing_private_uploads, migrations.RunPython.noop),
    ]
