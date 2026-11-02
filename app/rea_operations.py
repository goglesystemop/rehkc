"""Versioned trusted operations and task-scoped authority; never a script runner."""
from dataclasses import dataclass, field, replace
import hashlib
import inspect
import json
from pathlib import Path
import re
from rea_model_adapter import validate


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


@dataclass(frozen=True)
class Invocation:
    operation: str
    parameters: dict = field(default_factory=dict)
    machine: str = 'local'
    idempotency_key: str = ''
    evidence_refs: tuple = ()

    def document(self):
        return dict(operation=self.operation, parameters=self.parameters, machine=self.machine,
                    idempotency_key=self.idempotency_key, evidence_refs=list(self.evidence_refs))


@dataclass(frozen=True)
class Operation:
    """Only trusted registration supplies execution, discovery and reconciliation code.

    effect: read, compute, temporary, persistent, destructive, sandbox, instrumentation.
    recovery returns retry/complete/wait, with independent receipt evidence when complete.
    A read can still leave a remote session busy: safe retry is NEVER inferred from effect.
    """
    id: str
    version: str
    schema: dict
    handler: object
    privilege: str = 'user'
    effect: str = 'read'
    verification: str = 'target hash and evidence receipt'
    rollback: str = 'none required for local reads'
    resource: str = ''
    max_attempts: int = 2
    discover: object = None
    recover: object = None
    implementation: str = ''

    def document(self):
        return dict(id=self.id, version=self.version, schema=self.schema,
                    privilege=self.privilege, effect=self.effect, verification=self.verification,
                    rollback=self.rollback, resource=self.resource, max_attempts=self.max_attempts,
                    implementation=self.implementation)


class OperationRegistry:
    def __init__(self):
        self.operations = {}

    def register(self, operation):
        if (not re.fullmatch(r'[a-zA-Z0-9_.-]{1,100}', operation.id)
                or not operation.version or operation.id in self.operations
                or operation.effect not in ('read', 'compute', 'temporary', 'persistent', 'destructive', 'sandbox', 'instrumentation')
                or not 1 <= operation.max_attempts <= 4 or operation.discover is None):
            raise ValueError('Invalid, duplicate or undiscoverable operation')
        if not operation.implementation:
            sources={}
            for name in ('handler','discover','recover'):
                callback=getattr(operation,name)
                if callback is None:continue
                source=inspect.getsourcefile(callback)
                if not source or not Path(source).is_file():
                    raise ValueError('Uninspectable callback needs an explicit implementation fingerprint')
                sources[name]=hashlib.sha256(Path(source).read_bytes()).hexdigest()
            operation=replace(operation,implementation=fingerprint(sources))
        self.operations[operation.id] = operation
        return operation

    def resolve(self, invocation):
        operation = self.operations[invocation.operation]
        validate(invocation.parameters, operation.schema)
        if not re.fullmatch(r'[a-zA-Z0-9_.:/-]{1,128}', invocation.machine):
            raise ValueError('Invalid machine identity')
        return operation

    @property
    def manifest(self):
        return {key: value.document() for key, value in sorted(self.operations.items())}


@dataclass(frozen=True)
class Authority:
    """Operator-created grants. Models cannot add machines, operations or privileges.

    A future remote worker must enforce this contract again at its own boundary.
    This local object is not a remote authentication credential.
    """
    principal: str
    grants: dict  # machine -> {operations: [...], privileges: [...]}

    def document(self):
        return dict(principal=self.principal, grants=self.grants)

    def permits(self, invocation, operation):
        grant = self.grants.get(invocation.machine, {})
        if invocation.operation not in grant.get('operations', ()) or operation.privilege not in grant.get('privileges', ()):
            return False
        restriction=grant.get('parameter_schemas',{}).get(invocation.operation)
        if restriction is not None:
            try:validate(invocation.parameters,restriction)
            except ValueError:return False
        return True
