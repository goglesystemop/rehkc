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


class PreDispatchAborted(RuntimeError):
    """Typed proof that a claimed inference stopped synchronously BEFORE any
    subprocess spawn or remote network dispatch began.

    NEVER constructed from process crashes, timeouts, subprocess exit codes, or
    missing telemetry events. Carries the original stop cause (AnalysisStopped,
    BudgetExhausted, SafePauseReached) so RunCoordinator can atomically revert
    the unstarted inference attempt and refund its reserved budget, then re-raise
    the exact original stop exception.
    """
    pre_dispatch_proven = True

    def __init__(self, cause, *, stage='pre_dispatch', metadata=None):
        if not isinstance(cause, Exception):
            raise TypeError('PreDispatchAborted requires an Exception cause')
        super().__init__(str(cause))
        self.cause = cause
        self.stage = str(stage)
        self.metadata = dict(metadata) if isinstance(metadata, dict) else {}
