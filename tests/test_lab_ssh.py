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
from rea_lab_ssh import SSHObserver,TEMPLATE,ECHO,encoded_template,decode_output,validate_observation,InvalidObservation,AccessBlocked,bounded_process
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

if __name__=='__main__':unittest.main()
