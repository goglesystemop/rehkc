"""Read-only provider inventory. Does not enroll, start, stop, restore or edit VMs."""
import argparse
import json
import os
from pathlib import Path
from rea_sandbox_providers import VMwareProvider,ProxmoxProvider


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vmware',type=Path,nargs='*',default=[])
    parser.add_argument('--proxmox-origin');parser.add_argument('--proxmox-ca',type=Path)
    args=parser.parse_args(argv)
    report={'version':'rea.sandbox-inventory/1','mutation_allowed':False,'providers':{}}
    vmware=VMwareProvider()
    try:report['providers']['vmware']={'running':vmware.inventory(),'vms':[]}
    except Exception as exc:report['providers']['vmware']={'error':str(exc)[:1000],'vms':[]}
    for path in args.vmware:
        try:item=vmware.inspect(str(path))
        except Exception as exc:item={'vm':str(path),'error':str(exc)[:1000]}
        report['providers']['vmware']['vms'].append(item)
    report['providers']['proxmox']={'configured':False,'connected':False,'reason':'No explicit endpoint and API credential provided'}
    if args.proxmox_origin or os.environ.get('REHKC_PROXMOX_URL'):
        try:
            provider=ProxmoxProvider.from_environment(args.proxmox_origin,ca_file=args.proxmox_ca)
            report['providers']['proxmox']={'configured':True,'connected':True,'resources':provider.inventory()}
        except Exception as exc:report['providers']['proxmox']={'configured':True,'connected':False,'error':str(exc)[:1000]}
    print(json.dumps(report,ensure_ascii=False,indent=2))


if __name__=='__main__':main()
