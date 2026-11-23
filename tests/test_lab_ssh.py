"""W1 wire/parser tests. Local subprocess fixtures do not prove Windows execution."""
import base64
import copy
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from lab_inventory_fixtures import profile,value
from rea_lab_ssh import (SSHObserver,TEMPLATE,SESSION_TEMPLATE,ECHO,encoded_template,encode_fixed_template,
                         decode_output,validate_observation,validate_session_observation,InvalidObservation,AccessBlocked,bounded_process)
from rea_lab_registry import canonical

class TransportTests(unittest.TestCase):
    def query(self,section='tools'):return dict(section=section,nonce='nonce',echo=ECHO,catalog=profile()['catalog'])
    def test_utf16le_encoded_fixed_literal_loader(self):
        for section in ('host','tools','services','processes'):
            encoded=encoded_template(TEMPLATE.read_text(),section);self.assertLess(len(encoded),7601)
            loader=base64.b64decode(encoded).decode('utf-16le');compressed=re.search("FromBase64String\\('([^']+)'",loader)[1]
            source=gzip.decompress(base64.b64decode(compressed)).decode('utf-8')
            self.assertIn("if ($request.section -eq '"+section+"')",source);self.assertIn('[Console]::In.ReadToEnd()',source)
            self.assertNotIn('Invoke-Expression',source);self.assertNotIn(ECHO,loader)
    def test_non_registered_section_cannot_be_compiled(self):
        with self.assertRaises(ValueError):encoded_template(TEMPLATE.read_text(),'shell')
    def test_utf8_bom_utf16_bom_and_turkish_paths(self):
        q=self.query();v=value(q);raw=json.dumps(v,ensure_ascii=False)
        for data in (raw.encode('utf-8'),b'\xef\xbb\xbf'+raw.encode('utf-8'),raw.encode('utf-16')):
            self.assertEqual(validate_observation(decode_output(data),q),v)
    def test_malformed_duplicate_nonfinite_extra_stdout_refused(self):
        for raw in (b'{',b'{"x":1,"x":2}',b'{"x":NaN}',b'{}\n{}',b'log\n{}',b'\xff'):
            with self.assertRaises(InvalidObservation):decode_output(raw)
    def test_nonce_echo_and_unexpected_keys_refused(self):
        for key in ('nonce','echo','extra'):
            q=self.query();v=value(q);v[key]='incorrect'
            with self.assertRaises(InvalidObservation):validate_observation(v,q)
    def test_runtime_promotion_and_invented_metadata_state_refused(self):
        for field in ('runtime_verified','state'):
            q=self.query();v=value(q)
            if field=='runtime_verified':v['data'][field]=True
            else:v['data']['items'][0]['state']='probe_verified'
            with self.assertRaises(InvalidObservation):validate_observation(v,q)
    def test_missing_duplicate_or_foreign_candidate_refused(self):
        for kind in ('missing','duplicate','foreign'):
            q=self.query();v=value(q);cs=v['data']['items'][0]['candidates']
            if kind=='missing':cs.clear()
            elif kind=='duplicate':cs.extend(copy.deepcopy(cs))
            else:cs[0]['path']='C:\\Outside\\wrong.exe'
            with self.assertRaises(InvalidObservation):validate_observation(v,q)
    def test_ungrounded_tool_summary_refused(self):
        q=self.query();v=value(q);v['data']['items'][0]['state']='unavailable'
        with self.assertRaises(InvalidObservation):validate_observation(v,q)
    def test_incomplete_coverage_is_blocked(self):
        q=self.query('host');v=value(q);v['coverage']['complete']=False
        with self.assertRaises(AccessBlocked):validate_observation(v,q)
    def test_no_commands_accepted_as_response(self):
        q=self.query('services');v=value(q);v['data']['items'][0]['command']='stop sshd'
        with self.assertRaises(InvalidObservation):validate_observation(v,q)
    def test_command_uses_pinning_existing_endpoint_and_only_fixed_code(self):
        p=profile();p['transport']['identity_file']='/private/key reference';o=SSHObserver(p);commands=[]
        def run(argv,stdin,*args):
            commands.append((argv,stdin));q=json.loads(stdin);return 0,json.dumps(value(q),ensure_ascii=False).encode(),b''
        with patch.object(o,'_pin',return_value=('ssh-ed25519','AAAA')),patch('rea_lab_ssh.bounded_process',side_effect=run):
            result=o.observe('tools',p['catalog'])
        argv,stdin=commands[0];self.assertIn('StrictHostKeyChecking=yes',argv);self.assertIn('BatchMode=yes',argv);self.assertIn('ClearAllForwardings=yes',argv)
        self.assertIn('PermitLocalCommand=no',argv);self.assertIn('ForwardAgent=no',argv)
        self.assertIn('-l',argv);self.assertNotIn('Örnek',argv[-1]);self.assertIn('Örnek',stdin.decode());self.assertFalse(result['runtime_verified'])
    def test_pin_mismatch_stops_before_remote_invocation(self):
        with tempfile.TemporaryDirectory() as d:
            p=profile();f=Path(d)/'known';f.write_text('fixture');p['transport']['known_hosts_file']=str(f);o=SSHObserver(p)
            with patch('rea_lab_ssh.bounded_process',return_value=(0,b'host ssh-ed25519 YQ==\n',b'')) as run:
                with self.assertRaises(AccessBlocked):o.observe('tools',p['catalog'])
                self.assertEqual(run.call_count,1);self.assertEqual(run.call_args.args[0][0],'ssh-keygen')
    def test_real_owned_local_process_timeout(self):
        with self.assertRaises(TimeoutError):bounded_process([sys.executable,'-c','import time;time.sleep(3)'],b'',1024,1024,.05)
    def test_real_owned_local_process_output_budget(self):
        with self.assertRaises(InvalidObservation):bounded_process([sys.executable,'-c','print("x"*20000)'],b'',1024,1024,3)

    def test_fixed_session_template_and_locale_independent_states(self):
        encoded=encode_fixed_template(SESSION_TEMPLATE.read_text(encoding='utf-8'))
        self.assertLess(len(encoded),7601)
        loader=base64.b64decode(encoded).decode('utf-16le')
        compressed=re.search("FromBase64String\\('([^']+)'",loader)[1]
        source=gzip.decompress(base64.b64decode(compressed)).decode('utf-8')
        self.assertIn('rea.lab-session-query/1',source)
        self.assertNotIn('query user',source.lower())
        self.assertNotIn('Invoke-Expression',source)
        query=dict(schema='rea.lab-session-query/1',nonce='n1',echo=ECHO)
        def reply(data,complete=True):
            return dict(schema='rea.lab-session-observation/1',nonce='n1',echo=ECHO,
                observed_utc='2026-11-22T00:00:00Z',powershell_version='5.1',powershell_edition='Desktop',
                data=data,coverage=dict(complete=complete,truncated=False,errors=[]))
        # Active via console_user or interactive_session_ids
        self.assertEqual(validate_session_observation(reply(dict(console_user='HOST\\u',console_observed=True,interactive_session_ids=[1],explorer_observed=True)),query)['session_state'],'active')
        self.assertEqual(validate_session_observation(reply(dict(console_user=None,console_observed=True,interactive_session_ids=[2],explorer_observed=True)),query)['session_state'],'active')
        # Closed ONLY when complete and both queries observed empty
        self.assertEqual(validate_session_observation(reply(dict(console_user=None,console_observed=True,interactive_session_ids=[],explorer_observed=True)),query)['session_state'],'closed')
        # Unknown when coverage incomplete or either probe failed
        self.assertEqual(validate_session_observation(reply(dict(console_user=None,console_observed=False,interactive_session_ids=[],explorer_observed=True),complete=False),query)['session_state'],'unknown')
        self.assertEqual(validate_session_observation(reply(dict(console_user=None,console_observed=True,interactive_session_ids=[],explorer_observed=False),complete=True),query)['session_state'],'unknown')
        # Tampered nonce rejected
        bad=reply(dict(console_user=None,console_observed=True,interactive_session_ids=[],explorer_observed=True))
        bad['nonce']='wrong'
        with self.assertRaises(InvalidObservation):validate_session_observation(bad,query)
        # SSHObserver.observe_session uses pinned SSH + fixed EncodedCommand template
        p=profile();o=SSHObserver(p);calls=[]
        def run(argv,stdin,*args):
            calls.append((argv,stdin));q=json.loads(stdin)
            out=dict(schema='rea.lab-session-observation/1',nonce=q['nonce'],echo=q['echo'],
                observed_utc='2026-11-22T00:00:00Z',powershell_version='5.1',powershell_edition='Desktop',
                data=dict(console_user=None,console_observed=True,interactive_session_ids=[],explorer_observed=True),
                coverage=dict(complete=True,truncated=False,errors=[]))
            return 0,json.dumps(out,ensure_ascii=False).encode(),b''
        with patch.object(o,'_pin',return_value=('ssh-ed25519','AAAA')),patch('rea_lab_ssh.bounded_process',side_effect=run):
            obs=o.observe_session()
        argv,_=calls[0]
        self.assertEqual(obs['session_state'],'closed')
        self.assertIn('StrictHostKeyChecking=yes',argv)
        self.assertIn('ClearAllForwardings=yes',argv)
        self.assertIn('-EncodedCommand',argv[-1])
        self.assertNotIn('query user',argv[-1].lower())

if __name__=='__main__':unittest.main()
