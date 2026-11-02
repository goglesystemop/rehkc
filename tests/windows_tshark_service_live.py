"""Real SCM/Job TShark proof using the installed executable and synthetic PCAPNG."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'app'), str(ROOT/'tests')]
from rea_lab_tshark import OPERATION, SCOPE
from rea_lab_windows_service_install import install, OwnedServices, PartialInstallError
from rea_lab_platform import get_platform
from tshark_fixture import capture, SECONDS
from windows_ida_service_live import permanent_status
from windows_services_live import Client, wait, write


def setup(work, config):
    before = permanent_status()
    owned = None
    target = work/'approved.pcapng'
    raw = capture('pcapng', repeats=4096)
    assert hashlib.sha256(raw).hexdigest() == config['target_sha256']
    write(target, raw)
    broken = work/'malformed.pcapng'
    write(broken, raw[:-1])
    try:
        install(ROOT, Path(sys.executable).parent, broken, pair='REA-Test-'+uuid.uuid4().hex,
                tshark_profile=config['tool'])
    except ValueError as exc:
        assert 'PCAPNG block' in str(exc)
        malformed_rejected = str(exc)
    else:
        raise AssertionError('Malformed capture unexpectedly admitted')
    try:
        installed = install(ROOT, Path(sys.executable).parent, target, pair='REA-Test-'+uuid.uuid4().hex,
                            tshark_profile=config['tool'], drain_seconds=30)
        owned = OwnedServices(installed['root'])
        owned.start('executor')
        owned.start('control')
        client = Client(installed)
        wait(client.ready)
        client.claim()
        assert set(client.identity['operations']) == {'lab.file.sha256', 'analysis.'+OPERATION}
        assert client.identity['providers']['input_scope'] == SCOPE
        document = client.submit('deterministic/packets', 'analysis.'+OPERATION, {'filter': 'all'})
        packet = client.finish(document)
        result = packet['body']['result']
        data = result['result']
        assert result['engine'] == 'tshark'
        assert data['packets'] == data['matched_packets'] == 16384
        assert data['protocol_packet_counts']['tcp'] == 4096 and data['protocol_packet_counts']['udp'] == 12288
        assert data['protocol_packet_counts']['ip'] == 12288 and data['protocol_packet_counts']['ipv6'] == 4096
        assert data['capture_time_ns'] == [SECONDS*10**9, SECONDS*10**9 + 16383*1000]
        assert data['samples'][0]['ipv4_src'] == '192.0.2.10' and data['samples'][0]['udp_dstport'] == 65001
        assert data['samples'][1]['tcp_dstport'] == 65002 and data['samples'][2]['ipv6_src'] == '2001:db8::1'
        assert data['samples'][2]['udp_dstport'] == 65003
        client.call('submit', document=document)
        assert client.call('fetch', operation_id=document['operation_id']) == packet
        diagnostics = client.diagnostics(document)
        assert sum(e['event'] == 'tshark_child_started' for e in diagnostics['events']) == 1
        profile_raw = Path(installed['client_profile']).read_bytes()
        state = dict(installed=installed, configuration=config, permanent_before=before)
        write(work/'state.json', json.dumps(state, ensure_ascii=False).encode())
        return dict(status='passed', classification='real Windows SCM and TShark CLI/Job',
                    installed=installed, identity=client.identity, malformed_rejected=malformed_rejected,
                    document=document, packet=packet, diagnostics=diagnostics, permanent_before=before,
                    permanent_after=permanent_status(),
                    client_profile_sha256=hashlib.sha256(profile_raw).hexdigest(),
                    relay_sha256=hashlib.sha256((ROOT/'app/rea_lab_ssh_relay.py').read_bytes()).hexdigest())
    except BaseException as exc:
        if isinstance(exc, PartialInstallError):
            owned = OwnedServices(exc.root)
        if owned is not None:
            owned.uninstall()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    get_platform().storage.private_directory(args.work)
    config = json.loads(args.config.read_text(encoding='utf-8'))
    try:
        report = setup(args.work, config)
    except BaseException as exc:
        report = dict(status='blocked', error=type(exc).__name__+': '+str(exc), traceback=traceback.format_exc())
    write(args.work/'report.json', json.dumps(report, ensure_ascii=False, indent=2).encode())
    return 0 if report['status'] == 'passed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
