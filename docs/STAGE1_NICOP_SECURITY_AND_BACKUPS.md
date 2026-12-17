# Stage 1 Security & Operational Controls — Overseas NICOP Verification

## 1. Git & Sensitive File Hygiene
- Excluded from Git in `.gitignore`:
  - `.env`, `.env.*` (except `.env.example`)
  - `STAFF_CREDENTIALS.txt`, `*CREDENTIALS*.txt`, `*.pem`, `*.key`, `*.p12`
  - `private_media/`, `media/`, `backups/`, `*.sql`
- **Safe SQL Backup Relocation (Outside Project Directory):**
  Database dump files `backup_mirpur_portal_dev_before_ac_tehsil_task.sql` and `backup_mirpur_portal_dev_before_task2.sql` currently reside in the project root, alongside `backups/mirpur_portal_dev_20261120_013750.sql`. Do **not** delete them automatically; relocate the root backups to an encrypted, access-restricted directory outside the application repository (e.g., `D:\Backups\mirpur-citizen-portal\` or an encrypted archive):
  ```powershell
  New-Item -ItemType Directory -Force -Path "D:\Backups\mirpur-citizen-portal"
  Move-Item -Path "backup_mirpur_portal_dev_before_ac_tehsil_task.sql", "backup_mirpur_portal_dev_before_task2.sql" -Destination "D:\Backups\mirpur-citizen-portal\"
  ```
  Apply restrictive NTFS ACLs on the destination folder (`icacls`) so only authorized administrators/backup operators can read them.

## 2. PDF Structural Security & ClamAV Evaluation
- **Active Upload Gate:** `OVERSEAS_NICOP_UPLOADS_ENABLED` defaults to `False` in `config/settings.py` and no citizen/staff upload or serving endpoints exist in Stage 1. Uploads remain disabled until Stage 2 adds authorization-aware serving, forms, and complete audit logging.
- **Maintained PDF Parser (`pypdf`):** `validate_nicop_combined_pdf` in `core/storage.py` parses uploaded PDFs with `pypdf.PdfReader(..., strict=True)`, checking `is_encrypted`, page count bounds (`1` to `10`), page content stream readability, and traversing reachable PDF objects (including decompressed object streams) to reject `/Encrypt`, `/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/AA`, `/RichMedia`, `/EmbeddedFiles`, `/EmbeddedFile`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`, `/Sound`, `/Movie`, `/XFA`, and `/Filespec`.
- **ClamAV Staging/Production Requirement:** Structural PDF parsing alone does **not** prove a PDF is malware-free. Before enabling `OVERSEAS_NICOP_UPLOADS_ENABLED=True` in staging or production, deploy `clamd` (`clamav-daemon`) on the Linux application host (or private scanning sidecar), stream uploaded temp buffers through `clamd` (`INSTREAM`) prior to persisting in `PRIVATE_MEDIA_ROOT`, fail closed if the scanner is unreachable or flags a threat, and keep virus definitions updated via `freshclam`.

## 3. Paired Backup & Recovery Process (PostgreSQL + `PRIVATE_MEDIA_ROOT`)
- SQL dumps alone (`pg_dump`) do **not** capture `OverseasVerificationDocument` files stored on disk under `PRIVATE_MEDIA_ROOT`.
- **Paired Backup Procedure:**
  1. Run `.venv\Scripts\python.exe manage.py create_paired_backup --output-dir <RESTRICTED_BACKUP_ROOT>` (or execute `pg_dump -Fc` + private-media archive in the same maintenance window) to generate a paired `postgres_<ts>.dump`, `private_media_<ts>.zip`, and `MANIFEST.sha256.txt`.
  2. PostgreSQL custom dumps capture `OverseasApplicantProfile`, `OverseasVerificationDocument` metadata/scan results, `OverseasVerificationReviewLog`, `OverseasVerificationAttemptLog`, and `OverseasVerificationNotification`, while the paired ZIP captures all stored identity files from `PRIVATE_MEDIA_ROOT/overseas_nicop_docs/` and complaint attachments.
  3. Store both artifacts off-server in encrypted, access-restricted backup storage with ACLs restricted strictly to authorized administrators/backup operators (`icacls` / `chmod 700`), never inside tracked repository files or `MEDIA_ROOT`.
- **Retention & Non-Deletion Policy:**
  - Superseded or replaced NICOP documents are deactivated (`is_active=False`) and retained; **no automatic document deletion** is implemented without an approved statutory retention policy.
- **Paired Recovery Procedure:**
  1. Verify `MANIFEST.sha256.txt` before restoring.
  2. Restore the PostgreSQL dump into a clean target database (`pg_restore`).
  3. Extract the matching `private_media_<ts>.zip` archive into the target `PRIVATE_MEDIA_ROOT` with owner-only permissions (`chmod 700` on directories, `600` on files; no web-server static alias).
  4. Verify `manage.py check`, `manage.py makemigrations --check --dry-run`, and private file resolution inside `PRIVATE_MEDIA_ROOT` with zero public fallback to `MEDIA_ROOT`.

## 4. NICOP / CNIC Matching Policy Notice
- `normalize_and_verify_citizen_nicop` in `core/models.py` enforces equality between the normalized 13-digit NICOP / Smart NICOP and the authenticated citizen's `User.cnic`.
- This equality rule is a **proposed Version 1 portal policy** and **requires formal Deputy Commissioner (DC) Office confirmation before production deployment**.
