"""Explicit account/catalogue doubles. No actual credential or network access."""
import copy
from rea_task_store import RecoveryRequired


class Store:
    def __init__(self,model='test'):
        self.model=model
        self.reference=dict(account_id='fixture-account',client_id='fixture-client',issuer='https://auth.openai.com',
            resource='https://api.openai.com/v1',host_id='urn:uuid:fixture',subject_sha256='a'*64)
    def binding(self,account_id=None):return copy.deepcopy(self.reference)
    def assert_binding(self,expected):
        if expected!=self.reference:raise RecoveryRequired('Fixture account identity changed')
    def token(self,account_id,*,expected=None):
        self.assert_binding(expected)
        if account_id!=self.reference['account_id']:raise AssertionError('Wrong account')
        return 'fixture-not-a-real-token'
    def models(self,binding):
        self.assert_binding(binding)
        return [dict(slug=self.model,display_name=self.model,visibility='list')]


def completed(request,model):
    request.actual_model=model
    request.provider_event(dict(response_id='resp_fixture',actual_model=model,
        terminal_event='response.completed',phase='completed'))
