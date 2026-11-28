"""Linux import guards are simulations, not Windows API execution."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

TARGETS=['rea_lab_platform','rea_lab_platform_windows','rea_operations','rea_task_store','rea_run_coordinator','rea_orchestrator',
 'rea_lab_store','rea_lab_protocol','rea_lab_client','rea_lab_worker','rea_lab_execution','rea_trace','rea_sandbox','rea_sandbox_providers',
 'rea_ida','rea_mcp_http','rea_mcp','rea_agent_tools','rea_durable_analysis','rea_llm_orchestration','rea_lab_registry','rea_lab_manager','rea_lab_manage']

class ImportTests(unittest.TestCase):
    def test_core_imports_without_fcntl_resource_or_os_probe(self):
        script='''
import sys,importlib,importlib.abc,json,subprocess,socket,ssl,http.client
from pathlib import Path
sys.path.insert(0,'app')
class Guard(importlib.abc.MetaPathFinder):
 def find_spec(self,fullname,path=None,target=None):
  if fullname in ('fcntl','resource'):raise AssertionError('POSIX eager import: '+fullname)
sys.meta_path.insert(0,Guard())
native=Path.read_text
def guarded(self,*a,**k):
 if str(self).startswith(('/proc','/sys')):raise AssertionError('eager OS probe')
 return native(self,*a,**k)
Path.read_text=guarded
def forbidden(*a,**k):raise AssertionError('eager process/socket')
subprocess.Popen=forbidden;socket.socket=forbidden
for name in TARGETS:importlib.import_module(name)
from rea_lab_platform import backend_for
windows=backend_for('win32')
assert not any(windows.capabilities.values())
assert 'rea_analysis_session' not in sys.modules
print(json.dumps({'imported':len(TARGETS),'windows_capabilities':windows.capabilities}))
'''
        p=subprocess.run([sys.executable,'-B','-c','TARGETS='+repr(TARGETS)+'\n'+script],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)['imported'],len(TARGETS))
    def test_core_files_no_direct_posix_primitives(self):
        root=Path(__file__).resolve().parents[1]/'app'
        for name in ('rea_lab_execution','rea_lab_store','rea_lab_protocol','rea_lab_worker','rea_task_store','rea_orchestrator','rea_trace','rea_ida','rea_sandbox','rea_sandbox_providers','rea_lab_registry','rea_lab_ssh','rea_mcp','rea_analysis'):
            source=(root/(name+'.py')).read_text()
            for token in ('import fcntl','os.getuid(','os.killpg(','os.O_NOFOLLOW','os.O_DIRECTORY',"Path('/proc",'socket.AF_UNIX','signal.signal('):
                self.assertNotIn(token,source,(name,token))

if __name__=='__main__':unittest.main()
