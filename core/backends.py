from django.contrib.auth.backends import ModelBackend


class VerifiedPortalModelBackend(ModelBackend):
    """Enforce email verification during Django authentication without conflating it with is_active."""

    def user_can_authenticate(self, user):
        if not super().user_can_authenticate(user):
            return False
        if getattr(user, "needs_email_verification", False):
            return False
        return True
