"""Canonical AC, Tehsil, and RDC initial-intake jurisdiction/boundary helpers backed by existing DB records."""

from django.db.models import Q

from .models import AssistantCommissioner, Complaint, Tehsil, User


def initial_intake_complaint_q() -> Q:
    """Query filter matching strictly unassigned, unrouted complaints in initial RDC intake."""
    return Q(
        status=Complaint.Status.PENDING,
        assignment_route=Complaint.AssignmentRoute.UNASSIGNED,
        assigned_ac__isnull=True,
        assigned_tehsildar__isnull=True,
        assigned_officer__isnull=True,
        dc_approved=False,
        current_report__isnull=True,
        responsible_office=Complaint.ResponsibleOffice.DC,
    )


def is_complaint_in_initial_intake(complaint_obj) -> bool:
    """Return True only when a complaint is genuinely in unrouted, unassigned initial intake."""
    return bool(
        complaint_obj is not None
        and complaint_obj.status == Complaint.Status.PENDING
        and complaint_obj.assignment_route == Complaint.AssignmentRoute.UNASSIGNED
        and complaint_obj.assigned_ac_id is None
        and complaint_obj.assigned_tehsildar_id is None
        and complaint_obj.assigned_officer_id is None
        and not complaint_obj.dc_approved
        and complaint_obj.current_report_id is None
        and complaint_obj.responsible_office == Complaint.ResponsibleOffice.DC
    )


def resolve_ac_office(user):
    """Return the active canonical AssistantCommissioner office for an active AC officer, or None."""
    if (
        not user
        or not getattr(user, "is_authenticated", False)
        or not getattr(user, "is_active", False)
        or getattr(user, "is_archived", False)
        or getattr(user, "role", None) != User.Role.AC
    ):
        return None
    raw_office = (getattr(user, "tehsil", "") or "").strip()
    if not raw_office:
        return None
    office_name = raw_office[3:].strip() if raw_office.startswith("AC ") else raw_office
    if not office_name:
        return None
    return AssistantCommissioner.objects.filter(name=office_name, is_active=True).first()


def resolve_ac_eligible_tehsil_names(user) -> list[str]:
    """Return sorted active canonical Tehsil names supervised by the given AC officer."""
    ac_office = resolve_ac_office(user)
    if ac_office is None:
        return []
    return list(
        Tehsil.objects.filter(ac=ac_office, is_active=True)
        .order_by("name")
        .values_list("name", flat=True)
    )


def ac_covers_complaint(user, complaint_obj) -> bool:
    """Canonical AC supervisory access policy:
    - Active, non-archived AC user resolved to an active AssistantCommissioner record.
    - Complaint routed through the Through-AC workflow (never DIRECT, never unrouted PENDING).
    - Canonical complaint office/tehsil records match the AC office and are active.
    - Direct Tehsildar assignment within that AC workflow preserves AC supervisory visibility.
    """
    ac_office = resolve_ac_office(user)
    if ac_office is None:
        return False

    if complaint_obj.assignment_route != Complaint.AssignmentRoute.AC:
        return False
    if not complaint_obj.has_dc_assignment or complaint_obj.status == Complaint.Status.PENDING:
        return False

    has_canonical_target = False
    if complaint_obj.ac_id is not None:
        if not complaint_obj.ac or not complaint_obj.ac.is_active:
            return False
        if complaint_obj.ac_id != ac_office.id:
            return False
        has_canonical_target = True

    if complaint_obj.tehsil_ref_id is not None:
        if not complaint_obj.tehsil_ref or not complaint_obj.tehsil_ref.is_active:
            return False
        if complaint_obj.tehsil_ref.ac_id != ac_office.id:
            return False
        has_canonical_target = True

    if not has_canonical_target:
        legacy_tehsil = (getattr(complaint_obj, "tehsil", "") or "").strip()
        if not legacy_tehsil:
            return False
        return Tehsil.objects.filter(ac=ac_office, name=legacy_tehsil, is_active=True).exists()

    return True

