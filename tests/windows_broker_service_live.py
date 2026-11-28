"""Set up only a disposable W4-B service pair under the existing SSH operator."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'app'), str(ROOT/'tests')]
from rea_lab_platform import get_platform
from rea_lab_service_broker_policy import SCOPE, OPERATIONS, SYSTEM
from rea_lab_windows_service_install import install, OwnedServices, PartialInstallError
from windows_ida_service_live import permanent_status
from windows_services_live import Client, wait, write


def setup(work, config):
    before = permanent_status()
    owned = None
    try:
        target = ROOT/'enrollment.dat'
        write(target,b'REA W4-B enrollment placeholder')
        installed = install(ROOT,Path(sys.executable).parent,target,pair='REA-Test-'+uuid.uuid4().hex,
                            broker_test=config['mode'],drain_seconds=25)
        owned = OwnedServices(installed['root'])
        owned.start('executor')
        owned.start('control')
        client = Client(installed)
        wait(client.ready)
        assert client.identity['providers']['input_scope']==SCOPE
        assert set(client.identity['operations'])==set(OPERATIONS)
        assert client.identity['execution']['service']['sid']==SYSTEM
        assert client.identity['execution']['service']['name'].endswith('-Broker')
        state = dict(installed=installed, mode=config['mode'], permanent_before=before)
        write(work/'state.json',json.dumps(state).encode())
        return dict(status='passed', installed=installed, identity=client.identity, permanent_before=before,
                    client_profile_sha256=hashlib.sha256(Path(installed['client_profile']).read_bytes()).hexdigest(),
                    relay_sha256=hashlib.sha256((ROOT/'app/rea_lab_ssh_relay.py').read_bytes()).hexdigest())
    except BaseException as exc:
        if isinstance(exc,PartialInstallError):
            owned=OwnedServices(exc.root)
        if owned is not None:
            owned.uninstall()
        raise


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args()
    get_platform().storage.private_directory(args.work)
    try:
        result=setup(args.work,json.loads(args.config.read_text()))
    except Exception as exc:
        result=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    write(args.work/'report.json',json.dumps(result).encode())
    return 0 if result['status']=='passed' else 2


if __name__=='__main__':
    raise SystemExit(main())
