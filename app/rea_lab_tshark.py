"""Pinned offline TShark adapter. Capture contents never supply command arguments."""
from contextlib import contextmanager
import hashlib
import ipaddress
import ntpath
import os
from pathlib import Path
import re
import struct

from rea_lab_registry import windows_path
from rea_model_adapter import object_schema
from rea_operations import Operation, fingerprint
from rea_pcap import MAX_BYTES, MAX_PACKETS, inspect_capture


OPERATION = 'tshark_packets'
PROFILE = 'tshark-offline-v1'
SCOPE = 'offline_packet_capture'
FILTERS = ('all', 'tcp', 'udp')
PARAMETERS = object_schema({'filter': {'type': 'string', 'enum': list(FILTERS)}})
FIELDS = (
    'frame.number', 'frame.time_epoch', 'frame.cap_len', 'frame.len', 'frame.protocols',
    'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst',
    'tcp.srcport', 'tcp.dstport', 'udp.srcport', 'udp.dstport', '_ws.malformed',
)
ARGS = (
    '-n', '-r', '{approved_capture}', '-T', 'fields', '-E', 'header=n',
    '-E', 'separator=/t', '-E', 'occurrence=f', '-E', 'quote=n',
    *(arg for field in FIELDS for arg in ('-e', field)),
)
TEMPLATE_SHA256 = fingerprint(ARGS)
SAMPLE_LIMIT = 12
LIMITS = dict(timeout=30, cpu_seconds=15, memory_bytes=512 * 1024**2,
              max_processes=1, stdout_bytes=4 * 1024**2, stderr_bytes=16384)


def validate_profile(profile):
    if not isinstance(profile, dict) or set(profile) != {'executable', 'sha256', 'version'}:
        raise ValueError('TShark requires executable, SHA256 and version pins')
    path = windows_path(profile['executable'])
    if ntpath.basename(path) != 'tshark.exe':
        raise ValueError('Pin the installed tshark.exe directly')
    if not re.fullmatch('[0-9a-f]{64}', profile['sha256']) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', profile['version']):
        raise ValueError('Invalid TShark hash or version pin')
    return profile


def validate_parameters(parameters):
    if set(parameters) != {'filter'} or parameters['filter'] not in FILTERS:
        raise ValueError('Only the all, tcp and udp evidence filters are available')


def _epoch_ns(value):
    match = re.fullmatch(r'([0-9]{1,15})\.([0-9]{1,9})', value)
    if not match:
        raise ValueError('Invalid frame timestamp')
    seconds, fraction = match.groups()
    return int(seconds) * 10**9 + int(fraction.ljust(9, '0'))


def _number(value, maximum):
    if not re.fullmatch(r'[0-9]{1,6}', value) or int(value) > maximum:
        raise ValueError('Invalid numeric packet field')
    return int(value)


def _address(value, family):
    if not value:
        return None
    address = ipaddress.ip_address(value)
    if address.version != family or '%' in value:
        raise ValueError('Unexpected address family or zone in packet field')
    return str(address)


def parse_fields(stdout, frames, format_name, selection, check=lambda: None):
    validate_parameters({'filter': selection})
    lines = stdout.decode('ascii').splitlines()
    if len(lines) != len(frames):
        raise ValueError('Incomplete or extra TShark packet rows')
    counts = {}
    samples = []
    matched = 0
    for number, (line, frame) in enumerate(zip(lines, frames), 1):
        if number % 256 == 1:
            check()
        fields = line.split('\t')
        if len(fields) != len(FIELDS) or fields[13]:
            raise ValueError('Malformed packet or invalid TShark fields row')
        if (_number(fields[0], MAX_PACKETS) != number or _epoch_ns(fields[1]) != frame.epoch_ns
                or any(_number(value, 65535) != frame.length for value in fields[2:4])):
            raise ValueError('TShark frame order, length or timestamp disagrees with capture framing')
        if not re.fullmatch(r'[a-zA-Z0-9_.-]+(?::[a-zA-Z0-9_.-]+){0,31}', fields[4]) or len(fields[4]) > 512:
            raise ValueError('Invalid protocol stack')
        protocols = fields[4].split(':')
        addresses = [_address(value, family) for value, family in zip(fields[5:9], (4, 4, 6, 6))]
        ports = [_number(value, 65535) if value else None for value in fields[9:13]]
        if selection != 'all' and selection not in protocols:
            continue
        matched += 1
        for protocol in set(protocols):
            counts[protocol] = counts.get(protocol, 0) + 1
        if len(samples) < SAMPLE_LIMIT:
            samples.append(dict(number=number, epoch_ns=frame.epoch_ns, length=frame.length,
                protocols=protocols, ipv4_src=addresses[0], ipv4_dst=addresses[1],
                ipv6_src=addresses[2], ipv6_dst=addresses[3],
                tcp_srcport=ports[0], tcp_dstport=ports[1], udp_srcport=ports[2], udp_dstport=ports[3]))
    times = [frame.epoch_ns for frame in frames]
    return dict(input_scope=SCOPE, format=format_name, filter=selection, packets=len(frames),
        matched_packets=matched, protocol_packet_counts=dict(sorted(counts.items())),
        capture_time_ns=[min(times), max(times)] if times else None, samples=samples,
        coverage=dict(all_rows_validated=True, sample_truncated=matched > len(samples),
                      fields='first occurrence per field', parse_errors=0))


@contextmanager
def pinned_read(storage, value, max_bytes, *, private):
    # A read-only sharing handle prevents concurrent write or rename through
    # child exit. Ancestor handles and the file check refuse reparse traversal.
    import msvcrt
    from rea_win32 import Close, CreateFile, file_info, handle, validate_acl
    path = storage.path(value)
    with storage.parents(path):
        file_handle = handle(CreateFile(str(path), 0x80020000, 1, None, 3, 0x00200080, None))
        try:
            info = file_info(file_handle)
            if info.attributes & 0x410 or info.links != 1:
                raise PermissionError('Native input must be a regular, single-link file')
            if private:
                validate_acl(file_handle, storage.sid)
            fd = msvcrt.open_osfhandle(file_handle, os.O_RDONLY | os.O_BINARY)
            file_handle = None
            with os.fdopen(fd, 'rb') as stream:
                data = stream.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ValueError('Native file budget exceeded')
                yield path, data
        finally:
            if file_handle is not None:
                Close(file_handle)


def executable_machine(raw):
    if len(raw) >= 64 and raw[:2] == b'MZ':
        offset = struct.unpack_from('<I', raw, 60)[0]
        if 64 <= offset <= len(raw) - 6 and raw[offset:offset + 4] == b'PE\0\0':
            return struct.unpack_from('<H', raw, offset + 4)[0]
    raise ValueError('Invalid TShark PE header')


def validate_receipt(capabilities, document, receipt, body):
    from rea_task_store import RecoveryRequired
    try:
        provider = capabilities['providers']
        pinned = capabilities['execution']
        execution = receipt['execution']
        service = execution['service']
        observation, = body['observations']
        payload = observation['payload']
        provenance = payload['provenance']
        process = provenance['process']
        child = process['process_identity']
        result = payload['result']
        identity = dict(run=document['run_id'], task=document['task_id'],
                        operation_id=document['operation_id'], worker_session=receipt['worker_session'])
        expected_image = hashlib.sha256(provider['tool']['executable'].casefold().encode()).hexdigest()
        matches = (
            provider['provider'] == 'windows-native-tshark'
            and provider['input_scope'] == SCOPE
            and document['target_sha256'] in provider['targets']
            and execution['code_identity'] == pinned['code_identity']
            and execution['configuration_sha256'] == pinned['configuration_sha256']
            and service == pinned['service'] == provenance['service']
            and service['role'] == 'executor' and service['session_id'] == 0
            and provenance['execution_host'] == 'windows-native-worker'
            and provenance['operation_identity'] == identity
            and provenance['tool'] == provider['tool']
            and provenance['template_sha256'] == provider['template_sha256'] == TEMPLATE_SHA256
            and provenance['input_scope'] == result['input_scope'] == SCOPE
            and provenance['limits'] == LIMITS
            and child['schema'] == 'rea.windows-process/1'
            and child['sid'] == service['sid'] and child['session_id'] == 0
            and child['boot_guid'] == execution['process']['boot_guid']
            and child['image_path_sha256'] == expected_image and child['pid'] == process['pid']
            and process['exit_code'] == 0
            and process['job_limits'] == dict(memory_bytes=LIMITS['memory_bytes'],
                cpu_seconds=LIMITS['cpu_seconds'], wall_seconds=LIMITS['timeout'])
            and process['stderr_sha256'] == hashlib.sha256(b'').hexdigest()
            and re.fullmatch('[0-9a-f]{64}', process['stdout_sha256'])
            and payload['engine'] == 'tshark' and payload['operation'] == OPERATION
            and result['filter'] == document['parameters']['filter']
            and result['format'] in ('pcap', 'pcapng')
            and 0 <= result['matched_packets'] <= result['packets'] <= MAX_PACKETS
            and len(result['samples']) == min(SAMPLE_LIMIT, result['matched_packets'])
            and result['coverage']['all_rows_validated'] is True
            and result['coverage']['parse_errors'] == 0
            and result['coverage']['sample_truncated'] is (result['matched_packets'] > SAMPLE_LIMIT)
            and body['result'] == dict(payload, evidence_ref=observation['id'])
        )
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RecoveryRequired('Incomplete TShark receipt or provenance') from exc
    if not matches:
        raise RecoveryRequired('TShark receipt, provenance or process binding mismatch')


class WindowsTshark:
    def __init__(self, profile, targets, root, platform):
        self.platform = platform
        self.profile = validate_profile(profile)
        approved = Path(os.environ['ProgramFiles']) / 'Wireshark' / 'tshark.exe'
        if windows_path(profile['executable']) != windows_path(str(approved)):
            raise ValueError('Expected the installed Program Files Wireshark executable')
        self.scratch = platform.storage.private_directory(Path(root) / 'tshark-private')
        system_root = Path(os.environ['SystemRoot'])
        self.env = {key: str(self.scratch) for key in ('APPDATA', 'LOCALAPPDATA', 'USERPROFILE',
                                                      'TEMP', 'TMP', 'WIRESHARK_CONFIG_DIR')}
        self.env.update(SystemRoot=str(system_root), WINDIR=str(system_root), PATH=str(system_root / 'System32'),
                        LC_ALL='C')
        with self.executable() as exe:
            result = self.run([str(exe), '--version'])
        banner = result['stdout'].decode('utf-8', errors='strict').splitlines()
        expected = r'TShark \(Wireshark\) ' + re.escape(profile['version']) + r'(?:[ .(].*)?'
        if result['exit_code'] or result['stderr'] or not banner or not re.fullmatch(expected, banner[0]):
            raise ValueError('Installed TShark version probe failed its pin')
        self.native_identity = dict(provider='windows-native-tshark', input_scope=SCOPE, tool=dict(profile),
                                    architecture='x86_64', template_sha256=TEMPLATE_SHA256,
                                    targets=sorted(targets))

    @contextmanager
    def executable(self):
        with pinned_read(self.platform.storage, self.profile['executable'], 8 * 1024**2, private=False) as (path, raw):
            if hashlib.sha256(raw).hexdigest() != self.profile['sha256'] or executable_machine(raw) != 0x8664:
                raise ValueError('Installed TShark SHA256 or architecture changed')
            yield path

    def run(self, argv, **kwargs):
        return self.platform.processes.run_bounded(argv, cwd=self.scratch, env=self.env, **LIMITS, **kwargs)

    def register(self, registry):
        registry.register(Operation('analysis.' + OPERATION, '1', PARAMETERS, self.execute,
            discover=lambda master, invocation: dict(ready=master.digest in self.native_identity['targets'], input_scope=SCOPE),
            effect='temporary', resource='tshark-offline',
            verification='pinned executable, approved capture framing, complete fields and Windows Job receipt',
            rollback='owned Job cleanup; uncertain outcomes require reconciliation'))

    def execute(self, ctx, parameters):
        from rea_lab_worker import NativeOperationFailed
        validate_parameters(parameters)
        lifecycle = self.platform.lifecycle
        def child_started(identity):
            lifecycle.store.event(ctx.operation_identity['operation_id'], 'tshark_child_started',
                                  dict(identity=identity, template_sha256=TEMPLATE_SHA256))

        with pinned_read(self.platform.storage, ctx.path, MAX_BYTES, private=True) as (capture, raw):
            if hashlib.sha256(raw).hexdigest() != ctx.master.digest:
                raise ValueError('Approved capture hash changed')
            try:
                format_name, frames = inspect_capture(raw, ctx.check)
            except ValueError as exc:
                raise NativeOperationFailed(str(exc)) from exc
            with self.executable() as exe:
                argv = [str(exe), *(str(capture) if arg == '{approved_capture}' else arg for arg in ARGS)]
                result = self.run(argv, check=ctx.check, on_started=child_started)
        stdout, stderr = result.pop('stdout'), result.pop('stderr')
        if result['exit_code'] or stderr:
            raise NativeOperationFailed('TShark exited with errors or diagnostics. Exit status '
                                        + str(result['exit_code']) + ', stderr SHA256 ' + hashlib.sha256(stderr).hexdigest())
        try:
            summary = parse_fields(stdout, frames, format_name, parameters['filter'], ctx.check)
        except ValueError as exc:
            raise NativeOperationFailed(str(exc)) from exc
        result.update(stdout_sha256=hashlib.sha256(stdout).hexdigest(), stderr_sha256=hashlib.sha256(stderr).hexdigest())
        observation = dict(engine='tshark', operation=OPERATION, result=summary,
            provenance=dict(target_sha256=ctx.master.digest, input_scope=SCOPE, tool=self.profile,
                template_sha256=TEMPLATE_SHA256, execution_host='windows-native-worker',
                operation_identity=ctx.operation_identity, service=lifecycle.execution_metadata(),
                process=result, limits=dict(LIMITS)))
        evidence_ref = ctx.publish('packet_capture_observation', observation)
        return dict(observation, evidence_ref=evidence_ref)

    def close(self):
        return True
