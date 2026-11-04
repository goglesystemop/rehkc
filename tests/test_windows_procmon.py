"""Portable contract tests; fixtures below are not Windows kernel evidence."""
from copy import deepcopy
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_procmon import *


def metadata():
    return dict(schema='rea.procmon-metadata/1',runtime_executed=False,errors=[],processes=[],drivers=[],
        os=dict(build='19045',architecture='64 bit',version='10.0.19045',caption='Microsoft Windows 10 Pro'),
        files=[dict(path=r'C:\private\Procmon64.exe',sha256=EXECUTABLE_SHA256,version=VERSION,
                    signature=dict(status='Valid',subject='CN=Microsoft Corporation, O=Microsoft Corporation'))])


class ProcmonPolicy(unittest.TestCase):
    def test_signature_and_hash_do_not_imply_runtime_verification(self):
        result=metadata_admission(metadata())
        self.assertEqual(result['state'],'metadata_approved')
        self.assertFalse(result['runtime_verified'])
        self.assertEqual(result['driver_readiness'],'not_probed')

    def test_current_412_is_not_approved_on_windows10(self):
        row=metadata();row['files'][0].update(version='4.12',sha256='a'*64)
        self.assertEqual(metadata_admission(row)['reason'],'unsupported_windows10_runtime')

    def test_wrong_hash_unsigned_or_non_microsoft_rejected(self):
        for change in (dict(sha256='b'*64),dict(version='4.02'),dict(signature=dict(status='NotSigned',subject='')),
                       dict(signature=dict(status='Valid',subject='CN=Another Publisher'))):
            row=metadata();row['files'][0].update(change)
            self.assertEqual(metadata_admission(row)['state'],'blocked')

    def test_existing_user_collector_or_driver_is_not_owned(self):
        for field in ('processes','drivers'):
            row=metadata();row[field]=[dict(pid=123)]
            self.assertEqual(metadata_admission(row)['reason'],'preexisting_global_collector_or_driver')

    def test_incomplete_inventory_cannot_enable_collection(self):
        row=metadata();row['errors']=['access denied']
        self.assertEqual(metadata_admission(row)['reason'],'incomplete_inventory')

    def test_unenrolled_os_not_assumed_compatible(self):
        for key,value in (('build','22631'),('architecture','32 bit'),('caption','Server')):
            row=metadata();row['os'][key]=value
            self.assertEqual(metadata_admission(row)['state'],'blocked')

    def test_other_procmon_named_utilities_are_not_the_runtime(self):
        row=metadata();row['files'][0]['path']=r'C:\procdot\procmon2dot.exe'
        self.assertEqual(metadata_admission(row)['reason'],'no_verified_pinned_runtime')

    def test_executed_probe_cannot_masquerade_as_metadata(self):
        row=metadata();row['runtime_executed']=True
        with self.assertRaises(ValueError):metadata_admission(row)

    def test_two_candidates_need_explicit_selection(self):
        row=metadata();row['files']*=2
        self.assertEqual(metadata_admission(row)['state'],'blocked')

    def test_global_lease_grant_and_disk_are_required(self):
        good=dict(foreign_processes=[],existing_driver=False,lease_acquired=True,grant_valid=True,free_bytes=1024**3)
        collector_admission(**good)
        for field,value in (('foreign_processes',[1]),('existing_driver',True),('lease_acquired',False),('grant_valid',False),('free_bytes',0)):
            with self.subTest(field=field),self.assertRaises((PermissionError,ValueError)):
                collector_admission(**dict(good,**{field:value}))

    def test_quota_breach_is_not_complete_coverage(self):
        good=dict(elapsed=1,pml_bytes=100,export_bytes=100,events=10,free_bytes=1024**3)
        check_limits(**good)
        for field,value in (('elapsed',36),('pml_bytes',LIMITS['pml_bytes']+1),('export_bytes',LIMITS['export_bytes']+1),('events',LIMITS['events']+1),('free_bytes',1)):
            with self.subTest(field=field),self.assertRaises(ValueError):check_limits(**dict(good,**{field:value}))

    def test_only_generation_pinned_window_close_no_global_terminate(self):
        expected=dict(pid=2,boot_guid='a'*32,created_filetime=10,image_path_sha256='b'*64)
        self.assertEqual(require_owned_close(expected,deepcopy(expected),foreign_processes=[]),'owned_window_close')
        for actual,foreign in ((dict(expected,created_filetime=11),[]),(expected,[dict(pid=9)])):
            with self.assertRaises(PermissionError):require_owned_close(expected,actual,foreign_processes=foreign)

    def test_wrong_embedded_driver_refused(self):
        with self.assertRaises(PermissionError):verify_runtime_files(b'not executable',b'not driver')

    def test_driver_privileges_never_apply_to_normal_executor_or_permanent_service(self):
        name='REA-Test-'+'a'*32+'-Broker'
        self.assertEqual(probe_privileges(name),PROBE_PRIVILEGES)
        for other in ('REA-Lab-Executor','REA-Lab-Broker',name.replace('-Broker','-Executor'),'Other-Broker'):
            with self.assertRaises(PermissionError):probe_privileges(other)
        for params in (dict(automatic=True),dict(control=True)):
            with self.assertRaises(PermissionError):probe_privileges(name,**params)

    def test_driver_system_relative_path_and_no_unc_or_traversal(self):
        expected=r'C:\Windows\System32\drivers\PROCMON24.SYS'
        for path in (expected,'\\??\\'+expected,r'\SystemRoot\System32\drivers\PROCMON24.SYS',r'System32\drivers\PROCMON24.SYS'):
            self.assertEqual(driver_image_path(path,r'C:\Windows'),expected)
        for path in (r'\\server\share\driver.sys',r'C:\Windows\..\other.sys','unrecognized.sys'):
            with self.assertRaises(PermissionError):driver_image_path(path,r'C:\Windows')

    def test_missing_scm_and_imagepath_never_prove_kernel_unload(self):
        self.assertEqual(driver_observation_state(kernel_loaded=True,scm_status=None,image_path=None,sha256=DRIVER_SHA256),'loaded')
        with self.assertRaises(PermissionError):
            collector_admission(foreign_processes=[],existing_driver=True,lease_acquired=True,grant_valid=True,free_bytes=1024**3)

    def test_only_explicit_kernel_absence_makes_known_registry_cache(self):
        args=dict(scm_status=None,image_path=None,sha256=DRIVER_SHA256)
        self.assertEqual(driver_observation_state(kernel_loaded=False,**args),'registry_cache')
        self.assertEqual(driver_observation_state(kernel_loaded=None,**args),'transition_or_unknown')
        self.assertEqual(driver_observation_state(kernel_loaded=False,**dict(args,sha256='a'*64)),'transition_or_unknown')

    def test_scm_start_pending_is_not_loaded_readiness(self):
        self.assertEqual(driver_observation_state(kernel_loaded=False,scm_status=dict(state=2),image_path=r'C:\driver.sys',sha256=DRIVER_SHA256),'registered')

    def test_privileged_compatibility_manifest_has_no_normal_executor_escape(self):
        import test_windows_services as base
        from rea_lab_service_policy import service_names,validate_manifest
        from rea_lab_service_broker_policy import virtual_sid
        value=base.PolicyTests().manifest();value.update(pair='REA-Test-'+'a'*32,analysis_profile=PROBE_PROFILE,automatic=False)
        for role,name in service_names(value['pair'],broker=True).items():
            value['roles'][role].update(name=name,account='NT SERVICE\\'+name,sid=virtual_sid(name))
        value['roles']['executor'].update(account='LocalSystem',sid='S-1-5-18',service_sid=virtual_sid(value['roles']['executor']['name']))
        value['fixture_sid']=virtual_sid(value['pair']+'-Fixture')
        self.assertIs(validate_manifest(value),value)
        for change in (dict(automatic=True),dict(test_profile=False),dict(analysis_profile='frida-owned-v1')):
            with self.assertRaises(ValueError):validate_manifest(dict(value,**change))


if __name__=='__main__':unittest.main()
