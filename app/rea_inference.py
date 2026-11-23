"""Provider-neutral inference outcomes; exceptions never imply safe redispatch."""
from rea_task_store import RecoveryRequired


class InferenceUnresolved(RecoveryRequired):
    def __init__(self, reason, provenance=None):
        super().__init__(reason)
        self.provenance = provenance or {}


class InferenceNotSent(OSError):
    """Trusted transport proved failure before any inference dispatch began."""
    request_not_sent = True


class ProviderRejected(RecoveryRequired):
    """A definite provider rejection/terminal failure, not a missing response."""
    def __init__(self, reason, provenance=None):
        super().__init__(reason)
        self.provenance = provenance or {}


class ModelUnavailable(ProviderRejected):
    """Verified pre-dispatch unavailability (model not loaded/running, no auto-load)."""
    verified_unavailable = True
