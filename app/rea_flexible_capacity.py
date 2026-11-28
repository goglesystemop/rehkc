"""Role-specific planning targets, separately from verified hard capacity."""
from dataclasses import asdict, dataclass
import math

from rea_model_adapter import LocalModelAdapter
from rea_static_evidence import require

SCHEMA = 'rea.role-capacity-flexible/1'
EFFORTS = ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max')
ROLES = ('planner', 'analyst', 'analyst-review', 'critic')
# Defaults are soft advisories for this opt-in profile. Operator overrides are pinned.
PLANS = {
    'planner': (1024, 120), 'analyst': (4096, 240),
    'analyst-review': (3072, 180), 'critic': (4096, 240),
}


def positive(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Capability:
    provider: str
    model: str
    efforts: tuple
    source: str
    context_tokens: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None

    def __post_init__(self):
        require(self.provider in ('chatgpt', 'lmstudio') and isinstance(self.model, str)
                and 0 < len(self.model) <= 180 and isinstance(self.efforts, tuple)
                and self.efforts and len(self.efforts) == len(set(self.efforts))
                and all(effort in EFFORTS for effort in self.efforts), 'Invalid model capability evidence')
        require(self.source in ('catalogue_only', 'account_verified', 'offline_fixture', 'local_hardware_verified'),
                'Unknown capability evidence scope')
        require((self.source == 'local_hardware_verified') == (self.provider == 'lmstudio'),
                'Capability evidence provider differs')
        for amount in (self.context_tokens, self.input_tokens, self.output_tokens):
            require(amount is None or positive(amount), 'Invalid hard capacity')
        if self.source == 'catalogue_only':
            require(self.context_tokens is self.input_tokens is self.output_tokens is None,
                    'Catalogue identity is not account capacity evidence')
        if self.context_tokens is not None:
            require(all(n is None or n <= self.context_tokens for n in (self.input_tokens, self.output_tokens)),
                    'Contradictory context limits')


@dataclass(frozen=True)
class RoleCapacity:
    role: str
    capability: Capability
    reasoning: str
    complexity: str
    input_target: int
    output_target: int
    time_target_seconds: int
    request_timeout: int
    call_limit: int

    def __post_init__(self):
        require(self.role in ROLES and self.complexity in ('simple', 'bounded', 'complex')
                and isinstance(self.capability, Capability), 'Invalid role capacity')
        require(self.reasoning in self.capability.efforts, 'Requested reasoning is unsupported')
        require(all(positive(x) for x in (self.input_target, self.output_target, self.time_target_seconds,
                                         self.request_timeout, self.call_limit)), 'Invalid planning or execution policy')

    def document(self):
        result = asdict(self)
        result['capability']['efforts'] = list(self.capability.efforts)
        return dict(schema=SCHEMA, **result)


def plan_role(role, capability, *, reasoning, complexity, request_timeout, call_limit,
              input_target=16384, output_target=None, time_target_seconds=None):
    require(role in PLANS and complexity in ('simple', 'bounded', 'complex'), 'Unknown role or workload')
    base_output, base_time = PLANS[role]
    default_output = {'simple': base_output // 2, 'bounded': base_output, 'complex': base_output * 2}[complexity]
    return RoleCapacity(role, capability, reasoning, complexity, input_target,
                        default_output if output_target is None else output_target,
                        base_time if time_target_seconds is None else time_target_seconds, request_timeout, call_limit)


def check_token_capacity(role, input_tokens, output_tokens=0):
    capability = role.capability
    require(all(type(n) is int and n >= 0 for n in (input_tokens, output_tokens)), 'Invalid measured token counts')
    for name, used, hard in (('input', input_tokens, capability.input_tokens),
                             ('output', output_tokens, capability.output_tokens),
                             ('context', input_tokens + output_tokens, capability.context_tokens)):
        require(hard is None or used <= hard, f'Verified provider {name} capacity exceeded')


def report_usage(role, usage, elapsed_seconds, wire_bytes):
    i, o, total = (usage.get(k) for k in ('input_tokens', 'output_tokens', 'total_tokens'))
    reasoning = usage.get('output_tokens_details', {}).get('reasoning_tokens')
    require(all(type(n) is int and n >= 0 for n in (i, o, total)) and total == i + o,
            'Missing or contradictory provider usage')
    require(reasoning is None or (type(reasoning) is int and 0 <= reasoning <= o), 'Invalid reasoning usage')
    require(isinstance(elapsed_seconds, (int, float)) and math.isfinite(elapsed_seconds)
            and elapsed_seconds >= 0 and positive(wire_bytes), 'Invalid usage measurement provenance')
    warnings = [
        label for label, used, expected in (
            ('planned_input_exceeded', i, role.input_target),
            ('planned_output_exceeded', o, role.output_target),
            ('planned_time_exceeded', elapsed_seconds, role.time_target_seconds),
        ) if used > expected
    ]
    return dict(schema=SCHEMA, role=role.role, wire_bytes=wire_bytes, input_tokens=i,
                output_tokens=o, reasoning_tokens=reasoning,
                non_reasoning_output_tokens=None if reasoning is None else o - reasoning,
                total_tokens=total, elapsed_seconds=elapsed_seconds,
                completion='provider_completed', warnings=warnings,
                decision_quality='requires_authoritative_admission')


@dataclass(frozen=True)
class LocalResources:
    loaded_context_tokens: int
    host_available_bytes: int
    host_required_bytes: int
    device_available_bytes: int
    device_required_bytes: int

    def check(self, context):
        numbers = (self.loaded_context_tokens, self.host_available_bytes, self.host_required_bytes,
                   self.device_available_bytes, self.device_required_bytes)
        require(all(type(n) is int and n >= 0 for n in numbers) and positive(context)
                and self.host_required_bytes + self.device_required_bytes > 0,
                'Invalid local resource evidence')
        require(context <= self.loaded_context_tokens, 'Local loaded context is too small')
        require(self.host_available_bytes >= self.host_required_bytes, 'Local host RAM is insufficient')
        require(self.device_available_bytes >= self.device_required_bytes, 'Local accelerator memory is insufficient')


class LocalCapacityAdapter(LocalModelAdapter):
    """Opt-in LM Studio path, with fresh resource checks and legacy wire bounds."""
    def __init__(self, role, base, *, context, output_tokens, resources, decision_binding=None):
        require(role.capability.provider == 'lmstudio' and role.reasoning == 'none',
                'Existing local Chat Completions wire supports only its none setting here')
        require(callable(resources), 'An explicit local resource observation is required')
        self.role_capacity, self.resources = role, resources
        resources().check(context)
        check_token_capacity(role, context - output_tokens, output_tokens)
        super().__init__('lmstudio', base, role.capability.model, max_calls=role.call_limit,
                         context=context, output_tokens=output_tokens, decision_binding=decision_binding)
        self.request_timeout = role.request_timeout

    @property
    def identity(self):
        return dict(super().identity, role_capacity=self.role_capacity.document())

    def complete(self, messages, schema=None, *, tools=None, check=lambda: None, timeout=None):
        require(not tools, 'Capacity profile can submit decisions only')
        check()
        self.resources().check(self.context)
        effective = min(self.request_timeout, timeout) if timeout is not None else self.request_timeout
        return super().complete(messages, schema, check=check, timeout=effective)
