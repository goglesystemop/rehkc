"""Windows native SCM and real Frida API proof on the only reviewed fixture."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import traceback
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_client import LabTools
from rea_lab_frida import OPERATION, SCOPE, WHEEL_NAME
from rea_lab_platform import get_platform
from rea_lab_windows_service_install import install, OwnedServices, PartialInstallError
from windows_ida_service_live import permanent_status
from windows_services_live import Client, wait, write


def setup(work, config):
    before=permanent_status()
    owned=None
    try:
        installed=install(ROOT,Path(sys.executable).parent,ROOT/'fixture.exe',pair='REA-Test-'+uuid.uuid4().hex,
                          frida_wheel=ROOT/WHEEL_NAME,drain_seconds=25,
                          debugger_archive=ROOT/'x64dbg.zip' if config.get('debugger') else None)
        owned=OwnedServices(installed['root'])
        owned.start('executor')
        owned.start('control')
        client=Client(installed)
        wait(client.ready)
        client.claim()
        assert client.identity['providers']['input_scope']==SCOPE
        document=client.submit('deterministic/frida','analysis.'+OPERATION,{})
        try:
            packet=client.finish(document)
        except Exception:
            print(json.dumps(client.diagnostics(document)),file=sys.stderr)
            raise
        validator=LabTools.__new__(LabTools)
        validator.capabilities=client.identity
        validator.validate_packet(document,packet)
        client.call('submit',document=document)
        assert client.call('fetch',operation_id=document['operation_id'])==packet
        diagnostics=client.diagnostics(document)
        assert sum(e['event']=='frida_attached' for e in diagnostics['events'])==1
        profile_raw=Path(installed['client_profile']).read_bytes()
        write(work/'state.json',json.dumps(dict(installed=installed,configuration=config,
                                                permanent_before=before)).encode())
        return dict(status='passed',installed=installed,identity=client.identity,document=document,
                    packet=packet,diagnostics=diagnostics,permanent_before=before,permanent_after=permanent_status(),
                    client_profile_sha256=hashlib.sha256(profile_raw).hexdigest(),
                    relay_sha256=hashlib.sha256((ROOT/'app/rea_lab_ssh_relay.py').read_bytes()).hexdigest())
    except BaseException as exc:
        if isinstance(exc,PartialInstallError):
            owned=OwnedServices(exc.root)
        if owned is not None:
            try:
                print(json.dumps(dict(failed_install=owned.status(),root=str(owned.root)),default=str),file=sys.stderr)
            finally:
                owned.uninstall()
        raise


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--work',type=Path,required=True)
    p.add_argument('--config',type=Path,required=True)
    a=p.parse_args()
    get_platform().storage.private_directory(a.work)
    try:
        result=setup(a.work,json.loads(a.config.read_text()))
    except BaseException as exc:
        result=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    write(a.work/'report.json',json.dumps(result,indent=2).encode())
    return 0 if result['status']=='passed' else 2


if __name__=='__main__':
    raise SystemExit(main())
