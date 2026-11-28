"""Fixed SCM fixture. It records readiness, waits, and accepts STOP."""
import argparse
import json
from pathlib import Path
import re
import threading

from rea_lab_platform import get_platform
from rea_lab_service_broker_policy import BUDGET, virtual_sid
from rea_lab_windows_service import ServiceRuntime, ServiceMain, TABLE, Dispatcher, RegisterHandler
from rea_lab_scm import START_PENDING, STOPPED
from rea_lab_windows_service import DeregisterEvent
from rea_win32 import A, DWORD, HANDLE, P, CurrentProcess, GetSecurity, LocalFree, api, c, checked, handle, w


class Trustee(c.Structure):
    _fields_=[('multiple',P),('operation',c.c_int),('form',c.c_int),('type',c.c_int),('name',P)]


class ExplicitAccess(c.Structure):
    _fields_=[('permissions',DWORD),('mode',c.c_int),('inheritance',DWORD),('trustee',Trustee)]


def allow_broker_process_query(broker_sid):
    """Give this fixture's broker only query/synchronize on this process object."""
    parse_sid=api(A,'ConvertStringSidToSidW',w.BOOL,[w.LPCWSTR,c.POINTER(P)])
    merge_acl=api(A,'SetEntriesInAclW',DWORD,[DWORD,c.POINTER(ExplicitAccess),P,c.POINTER(P)])
    set_info=api(A,'SetSecurityInfo',DWORD,[HANDLE,c.c_int,DWORD,P,P,P,P])
    process=CurrentProcess()
    sid=P();old=P();new=P();descriptor=P()
    checked(parse_sid(broker_sid,c.byref(sid)))
    try:
        status=GetSecurity(process,6,4,None,None,c.byref(old),None,c.byref(descriptor))
        if status:raise c.WinError(status)
        if not old:raise PermissionError('Fixture process has no DACL')
        entry=ExplicitAccess(0x101000,1,0,Trustee(None,0,0,0,sid))
        status=merge_acl(1,c.byref(entry),old,c.byref(new))
        if status:raise c.WinError(status)
        status=set_info(process,6,4,None,None,new,None)
        if status:raise c.WinError(status)
    finally:
        for value in (new,descriptor,sid):
            if value:LocalFree(value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--name', required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--manager')
    parser.add_argument('--package-version')
    args = parser.parse_args()
    if (not re.fullmatch(r'REA-Test-[a-f0-9]{32}-Fixture',args.name)
            or args.state.name!='active' or not re.fullmatch(r'REA-Lab-[a-f0-9]{32}',args.state.parent.name)):
        raise ValueError('Only the sealed fixture identity can enter SCM')
    runtime = ServiceRuntime(args.name,'fixture')
    platform = get_platform()
    broker_sid=virtual_sid(args.name.removesuffix('-Fixture')+'-Broker')

    if bool(args.manager) != bool(args.package_version) or (args.manager and (
            not re.fullmatch(r'REA-Test-[a-f0-9]{32}-Executor', args.manager)
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.package_version))):
        raise ValueError('Only sealed management metadata may accompany the fixture')
    manager_sid = virtual_sid(args.manager) if args.manager else None

    def publish(phase, identity):
        value = dict(schema='rea.service-fixture-health/1', phase=phase,
                     generation=args.name.split('-')[2], process=identity,
                     broker_process_acl=dict(sid=broker_sid,mask=0x101000))
        if manager_sid:
            from rea_lab_windows_security import publish_readable
            value.update(manager_process_acl=dict(sid=manager_sid,mask=0x101000), version=args.package_version)
            publish_readable(args.state/'health.json', json.dumps(value,sort_keys=True).encode(),
                             owner=identity['sid'], readers=[manager_sid], replace=True)
            return

        storage=platform.storage
        directory=storage.private_directory(args.state)
        temporary,stream=storage.temporary_file(directory)
        try:
            with stream:
                stream.write(json.dumps(value,sort_keys=True).encode())
                storage.flush_file(stream)
            storage.atomic_replace(temporary,directory/'health.json')
        finally:
            temporary.unlink(missing_ok=True)

    @ServiceMain
    def service_main(count, argv):
        runtime.status_handle=handle(RegisterHandler(args.name,runtime.handler_callback,None))
        runtime.report(START_PENDING)
        stop=threading.Event()
        try:
            identity=platform.processes.identity()
            if identity['sid']!=virtual_sid(args.name) or identity['session_id']!=0:
                raise PermissionError('Fixture must have its private virtual account in Session 0')
            allow_broker_process_query(broker_sid)
            if manager_sid:
                allow_broker_process_query(manager_sid)
            with runtime.stop_handlers(stop):
                publish('ready',identity)
                runtime.notify('ready')
                stop.wait(BUDGET['fixture_lifetime_seconds'])
                publish('stopped',identity)
        except Exception:
            runtime.exit_code=1
        finally:
            runtime.report(STOPPED,runtime.exit_code)

    table=(TABLE*2)(TABLE(args.name,service_main),TABLE(None,ServiceMain()))
    try:
        checked(Dispatcher(table))
    finally:
        DeregisterEvent(runtime.event_handle)
    return runtime.exit_code


if __name__=='__main__':
    raise SystemExit(main())
