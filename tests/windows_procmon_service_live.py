"""Real SCM compatibility gate only; not the W5-C fixture/agent acceptance."""
import argparse,hashlib,json,sys,traceback,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_platform import get_platform
from rea_lab_windows_service_install import install,OwnedServices,PartialInstallError
from rea_procmon import PROBE
from windows_ida_service_live import permanent_status
from windows_services_live import Client,wait,write


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--config',type=Path,required=True);a=p.parse_args()
    get_platform().storage.private_directory(a.work);before=permanent_status();owned=None
    report=dict(schema='rea.procmon-scm-compatibility/1',status='blocked',analysis_verified=False,permanent_before=before)
    try:
        target=ROOT/'enrollment.dat';write(target,b'REA W5-C compatibility enrollment')
        installed=install(ROOT,Path(sys.executable).parent,target,pair='REA-Test-'+uuid.uuid4().hex,
            procmon_probe=ROOT/'procmon',drain_seconds=30)
        owned=OwnedServices(installed['root']);report['installed']=installed
        owned.start('executor');owned.start('control')
        c=Client(installed);wait(c.ready);c.claim();doc=c.submit('compatibility',PROBE)
        report.update(document=doc,capabilities=c.identity)
        packet=c.finish(doc);report.update(document=doc,packet=packet,diagnostics=c.diagnostics(doc),capabilities=c.identity)
        result=packet['body']['result']
        report['status']='passed' if result['status']=='compatibility_observed' and result['cleanup_complete'] else 'blocked'
    except BaseException as exc:
        if isinstance(exc,PartialInstallError):owned=OwnedServices(exc.root)
        report.update(error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    finally:
        if owned:
            try:report['service_cleanup']=owned.uninstall()
            except Exception as exc:report['cleanup_error']=type(exc).__name__+': '+str(exc)
        report['permanent_after']=permanent_status()
        write(a.work/'report.json',json.dumps(report,ensure_ascii=False,indent=2).encode())
    return 0 if report['status']=='passed' else 2


if __name__=='__main__':raise SystemExit(main())
