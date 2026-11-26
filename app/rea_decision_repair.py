"""Pure decision rejection classification; never execute or rewrite model output."""
import json
import re

from rea_agent_tools import validate_action
from rea_model_adapter import ModelOutputError, validate
from rea_task_contract import ContractViolation


class DecisionRejected(ValueError):
    def __init__(self, code, repairable):
        super().__init__(code)
        self.code, self.repairable = code, repairable


FORBIDDEN = {'shell', 'command', 'commands', 'script', 'python', 'code', 'exec', 'eval',
             'target', 'target_sha256', 'model', 'transport', 'credentials', 'authority',
             'task_contract', 'contract_sha256'}


def operations(schema):
    if not isinstance(schema, dict):
        return set()
    result = set(schema.get('properties', {}).get('operation', {}).get('enum', []))
    for branch in schema.get('anyOf', []):
        result.update(operations(branch))
    return result


def constrain_citations(schema,refs,*,claim_refs=None):
    """One citation projection for ordinary and task-scoped anyOf claims."""
    schema['properties']['evidence_refs']['items']['enum']=list(refs)
    target_claim_refs=list(refs if claim_refs is None else claim_refs)
    def visit(item):
        if 'anyOf' in item:
            for branch in item['anyOf']:visit(branch)
        else:item['properties']['evidence_refs']['items']['enum']=list(target_claim_refs)
    visit(schema['properties']['claims']['items'])


def guard(value, schema, allowed_actions):
    """Check attempted authority expansion BEFORE treating a schema error as repairable."""
    from rea_lab_guest_privilege import FORBIDDEN_MODEL_GUEST_FIELDS, GUEST_OP_COMMAND_EXEC, GUEST_OPERATIONS

    allowed_ops = operations(schema['properties']['actions']['items'])
    guest_cmd_authorized = GUEST_OP_COMMAND_EXEC in allowed_ops

    def forbidden(item, *, in_authorized_guest_cmd=False):
        if isinstance(item, dict):
            op = item.get('operation')
            is_auth_gcmd = in_authorized_guest_cmd or (guest_cmd_authorized and op == GUEST_OP_COMMAND_EXEC)
            eff_forbidden = (FORBIDDEN - {'shell', 'command'}) if is_auth_gcmd else FORBIDDEN
            if op in GUEST_OPERATIONS and FORBIDDEN_MODEL_GUEST_FIELDS.intersection(item):
                return True
            return bool(eff_forbidden.intersection(item)) or any(
                forbidden(v, in_authorized_guest_cmd=False) for v in item.values()
            )
        if isinstance(item, list):
            return any(forbidden(v, in_authorized_guest_cmd=False) for v in item)
        return False

    if forbidden(value):
        raise DecisionRejected('forbidden_decision_field', False)
    if isinstance(value, dict):
        actions = value.get('actions')
        if isinstance(actions, list):
            for action in actions:
                if not isinstance(action, dict):
                    continue  # Invalid shape; no executable action has been authorized.
                op = action.get('operation')
                eff_forbidden = (FORBIDDEN - {'shell', 'command'}) if (guest_cmd_authorized and op == GUEST_OP_COMMAND_EXEC) else FORBIDDEN
                if eff_forbidden.intersection(action):
                    raise DecisionRejected('forbidden_action_field', False)
                if op in GUEST_OPERATIONS and FORBIDDEN_MODEL_GUEST_FIELDS.intersection(action):
                    raise DecisionRejected('forbidden_action_field', False)
                if op is not None and (not isinstance(op, str) or op not in allowed_ops):
                    raise DecisionRejected('operation_not_authorized', False)
                if allowed_actions is not None and action not in allowed_actions:
                    raise DecisionRejected('action_outside_decision_scope', False)
                procedure = action.get('procedure')
                if isinstance(procedure, str) and procedure and not re.fullmatch(
                        r'(?:0x[0-9a-fA-F]{1,16}|[A-Za-z_?$@.][A-Za-z0-9_?$@.:]{0,255})', procedure):
                    raise DecisionRejected('unsafe_procedure', False)


def validate_decision(value, schema, required_refs, allowed_actions, task_contract=None,*,claim_evidence_refs=None):
    from rea_lab_guest_privilege import GUEST_OPERATIONS, validate_model_guest_action
    from rea_privilege_grants import PrivilegeDenied

    guard(value, schema, allowed_actions)
    try:
        validate(value, schema)
    except ValueError as exc:
        raise DecisionRejected('decision_schema: ' + str(exc), True) from exc
    if not value['evidence_refs']:
        raise DecisionRejected('empty_evidence_refs', True)
    if not set(required_refs) <= set(value['evidence_refs']):
        raise DecisionRejected('missing_required_causal_refs', True)
    if any(not set(claim['evidence_refs'])<=set(value['evidence_refs']) for claim in value.get('claims',[])):
        raise DecisionRejected('claim_refs_outside_decision', True)
    if claim_evidence_refs is not None and any(not set(claim['evidence_refs'])<=set(claim_evidence_refs) for claim in value.get('claims',[])):
        raise DecisionRejected('claim_refs_not_analytical',True)
    allowed_ops = operations(schema['properties']['actions']['items'])
    try:
        for action in value['actions']:
            if isinstance(action, dict) and action.get('operation') in GUEST_OPERATIONS and action.get('operation') in allowed_ops:
                validate_model_guest_action(action, available_ops=allowed_ops)
            else:
                validate_action(action)
    except (ValueError, PrivilegeDenied, PermissionError) as exc:
        raise DecisionRejected('unsafe_action: ' + str(exc), False) from exc
    if task_contract:
        try:task_contract.decision(value)
        except ContractViolation as exc:raise DecisionRejected(exc.code,exc.repairable) from exc


def output_rejection(exc, schema, required_refs, allowed_actions, task_contract=None):
    """Only typed, bounded model-output failures qualify; transport/policy errors do not."""
    if not isinstance(exc, ModelOutputError):
        return None
    raw = exc.response.get('content', '')
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        # Broken JSON may hide an unauthorized operation. Reject suspicious fragments;
        # never execute, strip fences, fix JSON, or manufacture a reference ourselves.
        if not isinstance(raw, str) or not raw.lstrip().startswith('{'):
            return DecisionRejected('unrecognized_output_format', False)
        keys = set(re.findall(r'["\']([A-Za-z_]+)["\']\s*:', raw))
        names = operations(schema['properties']['actions']['items'])
        ops = re.findall(r'["\']operation["\']\s*:\s*["\']([^"\']*)', raw)
        if FORBIDDEN.intersection(keys) or any(op not in names for op in ops):
            return DecisionRejected('unsafe_output_fragment', False)
        # Incomplete actions cannot be safely scoped to a restricted followup.
        if 'actions' in keys:
            return DecisionRejected('unverifiable_action_scope', False)
        return DecisionRejected('decision_json_format', True)
    try:
        validate_decision(value, schema, required_refs, allowed_actions,task_contract)
    except DecisionRejected as rejected:
        return rejected
    # E.g. truncated transport finish despite an otherwise valid JSON value.
    return DecisionRejected('decision_output_incomplete', True)
