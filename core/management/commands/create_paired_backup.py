"""Create a paired PostgreSQL + PRIVATE_MEDIA_ROOT backup bundle with SHA-256 manifest."""

from datetime import datetime
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


def _find_pg_dump() -> str:
    found = shutil.which("pg_dump")
    if found:
        return found
    for ver in ("18", "17", "16", "15", "14"):
        candidate = Path(rf"C:\Program Files\PostgreSQL\{ver}\bin\pg_dump.exe")
        if candidate.is_file():
            return str(candidate)
    raise CommandError("pg_dump executable was not found in PATH or standard PostgreSQL directories.")


def create_paired_backup_bundle(output_root: Path | None = None) -> dict:
    """Create a paired PostgreSQL custom dump and PRIVATE_MEDIA_ROOT zip archive with SHA-256 checksums."""
    db = settings.DATABASES["default"]
    if "postgresql" not in str(db.get("ENGINE", "")):
        raise CommandError("Paired backup command requires the configured PostgreSQL database backend.")

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_dir = Path(output_root or (Path(settings.BASE_DIR) / "backups"))
    bundle_dir = base_dir / f"paired_backup_{ts}"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    pg_dump_bin = _find_pg_dump()
    dump_path = bundle_dir / f"postgres_{ts}.dump"
    env = os.environ.copy()
    if db.get("PASSWORD"):
        env["PGPASSWORD"] = str(db["PASSWORD"])

    subprocess.run(
        [
            pg_dump_bin,
            "-h",
            str(db.get("HOST") or "127.0.0.1"),
            "-p",
            str(db.get("PORT") or "5432"),
            "-U",
            str(db["USER"]),
            "-Fc",
            "-f",
            str(dump_path),
            str(db["NAME"]),
        ],
        env=env,
        check=True,
    )

    priv_root = Path(settings.PRIVATE_MEDIA_ROOT)
    zip_path = bundle_dir / f"private_media_{ts}.zip"
    file_count = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        if priv_root.exists():
            for path in sorted(priv_root.rglob("*")):
                if path.is_file():
                    zf.write(path, path.relative_to(priv_root))
                    file_count += 1

    dump_sha = hashlib.sha256(dump_path.read_bytes()).hexdigest()
    zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    manifest_path = bundle_dir / "MANIFEST.sha256.txt"
    manifest_path.write_text(
        f"{dump_sha}  {dump_path.name}\n{zip_sha}  {zip_path.name}\n",
        encoding="utf-8",
    )
    return {
        "bundle_dir": str(bundle_dir),
        "dump_path": str(dump_path),
        "zip_path": str(zip_path),
        "manifest_path": str(manifest_path),
        "private_file_count": file_count,
    }


class Command(BaseCommand):
    help = "Create a consistent paired backup of PostgreSQL verification data and PRIVATE_MEDIA_ROOT."

    def add_arguments(self, parser):
        parser.add_argument(
            "--output-dir",
            dest="output_dir",
            default=None,
            help="Restricted directory outside Git root where the paired backup bundle will be written.",
        )

    def handle(self, *args, **options):
        result = create_paired_backup_bundle(
            output_root=Path(options["output_dir"]) if options.get("output_dir") else None
        )
        self.stdout.write(
            self.style.SUCCESS(
                f"Paired backup completed cleanly: {result['bundle_dir']} "
                f"(private_files={result['private_file_count']})"
            )
        )
