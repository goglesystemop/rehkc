"""W1 contract/freshness tests; simulated metadata only."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from lab_inventory_fixtures import profile,request,Observer
from rea_lab_registry import validate_profile,validate_request,immutable_request,load_json,assess,freshness

class RegistryTests(unittest.TestCase):
    def test_explicit_endpoint_does_not_require_alias_or_identity_file(self):self.assertEqual(validate_profile(profile())['transport']['mode'],'endpoint')
    def test_alias_exclusive_with_endpoint(self):
        p=profile();p['transport']['ssh_alias']='lab'
        with self.assertRaises(ValueError):validate_profile(p)
        for k in ('host','port','user'):del p['transport'][k]
        p['transport']['mode']='alias';validate_profile(p)
    def test_rejects_command_and_unknown_profile_fields(self):
        for field in ('command','proxy_command','script'):
            p=profile();p['transport'][field]='arbitrary'
            with self.assertRaises(ValueError):validate_profile(p)
    def test_endpoint_option_or_command_injection_refused(self):
        for host in ('-oProxyCommand=calc','host;calc','user@host','host/path'):
            p=profile();p['transport']['host']=host
            with self.assertRaises(ValueError):validate_profile(p)
    def test_literal_root_scope_and_unc_ads_traversal_refused(self):
        for path in ['C:\\Elsewhere\\a.exe','\\\\server\\share\\a.exe','C:\\Tools\\..\\a.exe','C:\\Tools\\x:stream','C:\\Tools\\*.exe']:
            p=profile();p['catalog']['tools'][0]['paths']=[path]
            with self.assertRaises(ValueError):validate_profile(p)
    def test_unicode_space_literal_paths_supported(self):validate_profile(profile())
    def test_unknown_executable_and_disposable_flags_cannot_expand(self):
        for field in ('disposable','unknown_executable_execution'):
            p=profile();p[field]=True
            with self.assertRaises(ValueError):validate_profile(p)
    def test_bounds_and_duplicate_catalog(self):
        p=profile();p['catalog']['tools']*=2
        with self.assertRaises(ValueError):validate_profile(p)
        p=profile();p['budgets']['attempts']=3
        with self.assertRaises(ValueError):validate_profile(p)
    def test_request_lab_unknown_fields_and_section_scope(self):
        for mutation in (dict(lab_id='d'*32),dict(command='shell'),dict(requested_sections=['tools']),dict(requested_sections=['host','host'])):
            r=request();r.update(mutation)
            with self.assertRaises(ValueError):validate_request(r,profile())
    def test_requirement_catalog_must_be_known_and_requested(self):
        r=request();r['requirements']['tools']=['other']
        with self.assertRaises(ValueError):validate_request(r,profile())
    def test_private_profile_and_duplicate_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'p';p.write_text(json.dumps(profile()));p.chmod(0o644)
            with self.assertRaises(ValueError):load_json(p,True)
            p.chmod(0o600);load_json(p,True);p.write_text('{"x":1,"x":2}')
            with self.assertRaises(Exception):load_json(p,True)
    def test_request_canonical_identity_persisted_without_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=immutable_request(request(),Path(d)/'state');self.assertEqual(p,immutable_request(request(),Path(d)/'state'))
            self.assertEqual(p.stat().st_mode&0o777,0o400)
    def test_stale_and_controller_clock_rollback_fail_closed(self):
        s={'received_utc':100}
        self.assertTrue(freshness(s,300,100)['fresh']);self.assertFalse(freshness(s,300,400)['fresh']);self.assertFalse(freshness(s,300,99)['fresh'])
    def test_remote_clock_cannot_extend_snapshot_ttl(self):
        s={'received_utc':100,'observed_utc':'2099-01-01T00:00:00Z'}
        self.assertFalse(freshness(s,300,401)['fresh'])
    def test_metadata_is_not_runtime_and_stale_overrides_suitability(self):
        p=profile();r=request();o=Observer();snapshots=[o.observe(s,p['catalog'],lambda:None) for s in r['requested_sections']]
        a=assess(r,snapshots,p);self.assertEqual(a['status'],'metadata_suitable');self.assertFalse(a['runtime_verified'])
        self.assertEqual(assess(r,snapshots,p,now=snapshots[0]['received_utc']+301)['status'],'indeterminate')
    def test_unavailable_is_missing_but_blocked_unknown_are_indeterminate(self):
        p=profile();r=request();o=Observer();ss=[o.observe(s,p['catalog'],lambda:None) for s in r['requested_sections']]
        for state,expected in [('unavailable','missing'),('blocked','indeterminate'),('unknown','indeterminate')]:
            ss[1]['data']['items'][0]['state']=state;self.assertEqual(assess(r,ss,p)['status'],expected)

if __name__=='__main__':unittest.main()
