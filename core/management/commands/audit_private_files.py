from django.core.management.base import BaseCommand

from core.storage import collect_private_file_audit


class Command(BaseCommand):
    help = "Print aggregate-only private storage file audit counts without modifying records or exposing PII."

    def handle(self, *args, **options):
        summary = collect_private_file_audit()
        for label, counts in summary.items():
            self.stdout.write(
                f"{label}: referenced={counts['referenced']}, "
                f"existing={counts['existing_in_private_storage']}, "
                f"missing={counts['missing']}, "
                f"public_fallback={counts['present_in_public_media_root']}"
            )
