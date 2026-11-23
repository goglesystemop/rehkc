"""Two role acceptance prompts; production transport and schemas unchanged."""
import copy,json
from native_planner_prompt import PlannerPromptExperiment,messages_for,PROMPT_ID as BASE
from rea_operations import fingerprint

INSTRUCTIONS={
 'analyst':'Evaluate the latest planner decision and choose actions to execute now. Ground your choices in shared evidence. Cite every required_evidence_ref.',
 'critic':'Independently critique the results against direct observations and goal. Reject unsupported claims. If incomplete, mark insufficient and suggest alternative analyses. Never claim full equivalence.'}
SCOPE=('Assessment applies only to critic_scope.assessment_scope, not whole-program equivalence. '
 'A finite input may be sufficient while general analysis remains unverified. If insufficient, '
 'list concrete missing_requirements and evidence in evidence_refs; distinguish observed gaps from uncertainty. '
 'A missing requirement you propose is an unverified model report, not an independently established fact.')
PROMPT_ID=dict(schema='ankare.native-phase4-prompt/1',sha256=fingerprint(dict(base=BASE,instructions=INSTRUCTIONS,scope=SCOPE)))


def role_messages(role,pin,contract,refs):
    if role not in INSTRUCTIONS:raise ValueError('Unsupported Phase4 role')
    evidence=[dict(id=ref,fact=fact['fact']) for ref,fact in zip(refs,pin['source'])]
    task=dict(role=role,target_sha256=pin['digest'],goal='Determine transform(4) from the supplied prior verified ELF evidence.',
        instruction=INSTRUCTIONS[role]+(' '+SCOPE if role=='critic' else ''),
        task_contract=dict(document=contract.document,sha256=contract.digest),
        critic_scope=dict(assessment_scope='finite_task_contract',general_analysis='unverified',goal_verified=False),
        evidence=evidence,required_evidence_refs=refs,already_attempted=['ghidra_decompile/transform'],
        note='This is decision acceptance only. All actions are proposals; none will execute. Cite every supplied required ID.')
    return messages_for(task)


class RolePromptExperiment(PlannerPromptExperiment):
    def __init__(self,*args,role,**kwargs):
        if role not in INSTRUCTIONS:raise ValueError('Unsupported role')
        self.role=role
        super().__init__(*args,**kwargs)

    @property
    def identity(self):return dict(super().identity,decision_role=self.role,prompt_protocol=copy.deepcopy(PROMPT_ID))
