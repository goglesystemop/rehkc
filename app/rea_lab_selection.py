"""Operator-selected enrollments over the existing authenticated Lab Worker."""
import argparse
import json
from pathlib import Path
import re
import sys

from rea_lab_client import LabTools
from rea_lab_os_context import (
    build_guest_os_context,
    canonical_guest_os_identity,
    normalize_worker_os_details,
    probe_windows_guest_os,
    require_guest_os_adapter,
)
from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_lab_relay_policy import PERMANENT_SCHEMA
from rea_lab_ssh_transport import SshLabTransport
from rea_operations import canonical, fingerprint
from rea_task_store import RecoveryRequired
from rehkc_paths import config_dir


SCHEMA = 'rea.lab-selection/1'
SHA256 = re.compile('[a-f0-9]{64}')


def enrollment(path):
    """Read the existing private documents and fingerprint the effective route."""
    from rea_lab_trusted_worker_readiness import (
        DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
        TRUSTED_WORKER_ENROLLMENT_SCHEMA,
        build_lab_transport_profile_from_trusted_enrollment,
    )
    path = Path(path).absolute()
    raw_profile = load_json(path, private=True)
    if not isinstance(raw_profile, dict):
        raise ValueError('Invalid Lab enrollment')
    registry = None
    schema = raw_profile.get('schema')
    if schema in ('rea.lab-ssh-client/1', PERMANENT_SCHEMA):
        profile = raw_profile
        registry = SshLabTransport(profile).registry
        # W1 registry identity and Worker machine identity belong to different
        # registries. The route pin binds both. The SSH transport independently
        # checks the Worker identity and the SSH host key against their pins.
        locator = registry['lab_id']
    elif schema in (DISPOSABLE_LAB_ENROLLMENT_SCHEMA, TRUSTED_WORKER_ENROLLMENT_SCHEMA):
        profile = build_lab_transport_profile_from_trusted_enrollment(raw_profile)
        locator = profile['expected_worker_id']
    else:
        profile = raw_profile
        from urllib.parse import urlsplit
        endpoint = urlsplit(profile.get('endpoint', ''))
        if endpoint.scheme != 'https' or not endpoint.hostname:
            raise ValueError('Saved remote LAB requires enrolled SSH or authenticated HTTPS')
        locator = profile['expected_worker_id']
    return profile, locator, fingerprint(dict(enrollment=raw_profile, ssh_registry=registry))


def worker_identity(lab):
    """Return stable authenticated fields only, without credentials or target paths."""
    cap = lab.capabilities
    inventory = cap.get('inventory', {})
    operations = cap.get('operations')
    if (cap.get('protocol') != 'rea.lab/1' or not isinstance(operations, dict)
            or any(not isinstance(name, str) or not isinstance(doc, dict)
                   for name, doc in operations.items())
            or not isinstance(inventory, dict)
            or not all(isinstance(inventory.get(key), str) and inventory[key]
                       for key in ('os', 'architecture'))):
        raise RecoveryRequired('Authenticated LAB inventory is incomplete')
    identity = {key: cap.get(key) for key in ('worker_id', 'machine_id', 'manifest_sha256')}
    if (any(not isinstance(identity[key], str) or not re.fullmatch('[a-f0-9]{32}', identity[key])
            for key in ('worker_id', 'machine_id'))
            or not isinstance(identity['manifest_sha256'], str)
            or not SHA256.fullmatch(identity['manifest_sha256'])):
        raise RecoveryRequired('Authenticated LAB identity is invalid')
    result = dict(identity, os=inventory['os'], architecture=inventory['architecture'],
                  operations=sorted(operations), operations_sha256=fingerprint(operations))
    details = normalize_worker_os_details(inventory.get('os_details'))
    if details is not None:
        result['os_details'] = details
    gp = cap.get('guest_privilege')
    if isinstance(gp, dict) and gp.get('production_backend') is True:
        gp_summary = {
            'production_backend': True,
            'authority_mode': str(gp.get('authority_mode') or 'advanced_attested_lab'),
            'disposable_guest_confirmed': bool(gp.get('disposable_guest_confirmed') is True),
            'enabled': bool(gp.get('enabled') is True),
        }
        for pk in ('pinned_verifier_pubkey_sha256', 'pinned_network_perimeter_id', 'pinned_proxmox_mgmt_cidr'):
            pv = gp.get(pk)
            if isinstance(pv, str) and pv.strip():
                gp_summary[pk] = pv.strip()
        result['guest_privilege'] = gp_summary
    return result


_CORE_WORKER_KEYS = ('worker_id', 'machine_id', 'manifest_sha256', 'os', 'architecture', 'operations', 'operations_sha256')


def _worker_identities_match(live, pinned):
    if not isinstance(live, dict) or not isinstance(pinned, dict):
        return False
    for key in _CORE_WORKER_KEYS:
        if live.get(key) != pinned.get(key):
            return False
    # Backwards compatible with legacy/minimal Workers lacking os_details:
    # when both live and pinned carry os_details, require exact equality.
    if 'os_details' in pinned and 'os_details' in live:
        if live.get('os_details') != pinned.get('os_details'):
            return False
    # Never allow a binding to claim guest_privilege metadata that the authenticated live Worker does not match.
    if 'guest_privilege' in pinned:
        if live.get('guest_privilege') != pinned.get('guest_privilege'):
            return False
    return True


def inspect(path, expected=None):
    """Authenticate and inspect without claiming a lease, running tools or changing the LAB."""
    profile, locator, digest = enrollment(path)
    if expected is not None and digest != expected:
        raise RecoveryRequired('Saved LAB enrollment changed')
    lab = LabTools(profile)
    try:
        identity = worker_identity(lab)
        if enrollment(path)[2] != digest:
            raise RecoveryRequired('LAB route changed during verification')
        readiness = lab.capabilities.get('readiness', {})
        return dict(lab_id=locator, enrollment_sha256=digest, worker=identity,
                    ready=readiness.get('ready') is True and readiness.get('draining') is False)
    finally:
        lab.close()


def check_binding(path, binding, lab=None):
    """Verify the selected route before opening it and the authenticated Worker before a run."""
    if (not isinstance(binding, dict) or set(binding) != {'lab_id', 'enrollment_sha256', 'worker'}
            or not isinstance(binding['worker'], dict)):
        raise ValueError('Invalid LAB selection binding')
    profile, locator, digest = enrollment(path)
    if (locator, digest) != (binding['lab_id'], binding['enrollment_sha256']):
        raise RecoveryRequired('Selected LAB enrollment no longer matches its pin')
    if lab is not None and not _worker_identities_match(worker_identity(lab), binding['worker']):
        raise RecoveryRequired('Selected LAB Worker or capability identity changed')
    return profile


def static_tools(path, binding, target_sha256):
    """Open only typed static actions for a target already enrolled on the LAB."""
    from rea_agent_tools import OPERATIONS
    from rea_ida import IDA_OPERATIONS
    profile = check_binding(path, binding)
    lab = LabTools(profile)
    try:
        check_binding(path, binding, lab)
        live_worker = worker_identity(lab)
        guest_os = build_guest_os_context(live_worker)
        require_guest_os_adapter(guest_os, 'worker_static_rpc')
        ready = lab.capabilities.get('readiness', {})
        if ready.get('ready') is not True or ready.get('draining') is not False:
            raise RecoveryRequired('Selected LAB Worker is not ready')
        if lab.input_scope:
            raise RecoveryRequired('Use the workflow required by this dedicated LAB profile')
        from rea_lab_linux_tools import LINUX_STATIC_OPERATIONS
        static_ops = (*OPERATIONS, *IDA_OPERATIONS)
        if guest_os['family'] == 'linux':
            static_ops = (*OPERATIONS, *LINUX_STATIC_OPERATIONS)
        static = {'analysis.' + name for name in static_ops}
        lab.analysis_allowlist = static.intersection(lab.capabilities['operations'])
        if not lab.analysis_allowlist:
            raise RecoveryRequired('Selected LAB Worker exposes no supported static analysis operation')
        providers = lab.capabilities.get('providers', {})
        locations = providers.get('targets', {})
        lab.guest_os_context = guest_os
        # Authorization to use the target still comes from the authenticated claim RPC.
        lab.static_context = dict(lab_id=binding['lab_id'], worker_id=binding['worker']['worker_id'],
                                  machine_id=binding['worker']['machine_id'],
                                  os=binding['worker']['os'], architecture=binding['worker']['architecture'],
                                  guest_os=canonical_guest_os_identity(guest_os),
                                  operations=sorted(lab.analysis_allowlist),
                                  target_path=locations.get(target_sha256) if isinstance(locations, dict) else None)
        return lab
    except BaseException:
        lab.close()
        raise


def trusted_guest_tools(path, binding, target_sha256, *, trust_store=None, proxmox_vm_hint=None, vmid=None):
    """Open an authenticated Windows or Linux `worker_hmac_rpc` disposable LAB verified in `TrustedLabPolicyStore`.

    Does NOT require legacy Windows SSH `LabInterventionTools` or `analysis.*` static operations:
    a Worker exposing only `lab.guest.*` (or both `analysis.*` and `lab.guest.*`) resolves cleanly.
    """
    from rea_agent_tools import OPERATIONS
    from rea_ida import IDA_OPERATIONS
    from rea_lab_guest_privilege import GUEST_OPERATIONS
    from rea_lab_linux_tools import LINUX_STATIC_OPERATIONS
    from rea_privilege_grants import TrustedLabPolicyStore

    store = TrustedLabPolicyStore() if trust_store is None else trust_store
    profile = check_binding(path, binding)
    lab = LabTools(profile)
    try:
        check_binding(path, binding, lab)
        live_worker = worker_identity(lab)
        guest_os = build_guest_os_context(live_worker, hypervisor_hint=proxmox_vm_hint)
        if not guest_os.get('trusted') or guest_os.get('family') not in ('windows', 'linux'):
            raise RecoveryRequired(
                f"Selected LAB guest OS is not supported for trusted guest execution ({guest_os.get('family')})"
            )
        ready = lab.capabilities.get('readiness', {})
        if ready.get('ready') is not True or ready.get('draining') is not False:
            raise RecoveryRequired('Selected LAB Worker is not ready')
        if lab.input_scope:
            raise RecoveryRequired('Use the workflow required by this dedicated LAB profile')
        if not hasattr(lab.transport, 'key'):
            raise RecoveryRequired('Selected LAB transport does not support Worker HMAC privilege tokens')

        trust_record, verified_guest = store.verify_for_live_worker(
            enrollment_path=path,
            enrollment_sha256=binding['enrollment_sha256'],
            lab_id=binding['lab_id'],
            live_capabilities=lab.capabilities,
            proxmox_vm_hint=proxmox_vm_hint,
            vmid=vmid,
        )

        guest_ops = frozenset(op for op in GUEST_OPERATIONS if op in lab.capabilities['operations'])
        if not guest_ops:
            raise RecoveryRequired('Selected trusted LAB Worker exposes no supported lab.guest.* operation')

        static_ops = (*OPERATIONS, *LINUX_STATIC_OPERATIONS) if guest_os['family'] == 'linux' else (*OPERATIONS, *IDA_OPERATIONS)
        static = {'analysis.' + name for name in static_ops}
        lab.analysis_allowlist = static.intersection(lab.capabilities['operations'])
        lab.trusted_guest_operations = guest_ops
        lab.trusted_lab_record = trust_record
        lab.trusted_guest_identity = verified_guest
        lab.trusted_lab_store = store
        lab.guest_os_context = guest_os

        providers = lab.capabilities.get('providers', {})
        locations = providers.get('targets', {})
        lab.static_context = dict(
            lab_id=binding['lab_id'],
            worker_id=binding['worker']['worker_id'],
            machine_id=binding['worker']['machine_id'],
            os=binding['worker']['os'],
            architecture=binding['worker']['architecture'],
            guest_os=canonical_guest_os_identity(guest_os),
            operations=sorted(set(lab.analysis_allowlist) | set(guest_ops)),
            trusted_lab_full_guest=True,
            trusted_lab_policy_id=trust_record['trust_id'],
            target_path=locations.get(target_sha256) if isinstance(locations, dict) else None,
        )
        return lab
    except BaseException:
        lab.close()
        raise


class ProfileCatalog:
    """Private local index of references to existing enrollments."""

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else config_dir() / 'labs'

    def entries(self):
        if not self.directory.exists():
            return []
        get_platform().storage.private_directory(self.directory)
        entries = []
        for path in sorted(self.directory.glob('*.json')):
            record = load_json(path, private=True)
            if (not isinstance(record, dict) or set(record) != {'schema', 'profile', 'label', 'sha256'}
                    or record['schema'] != SCHEMA or record['sha256'] != path.stem
                    or not SHA256.fullmatch(path.stem) or not isinstance(record['label'], str)
                    or not isinstance(record['profile'], str) or not Path(record['profile']).is_absolute()):
                raise ValueError('Invalid saved LAB entry')
            entries.append(record)
        return sorted(entries, key=lambda item: (item['label'].casefold(), item['sha256']))

    def add(self, profile, label):
        profile = Path(profile).absolute()
        if not 1 <= len(label.strip()) <= 100 or any(ord(char) < 32 for char in label):
            raise ValueError('Invalid LAB name')
        _, _, digest = enrollment(profile)
        storage = get_platform().storage
        storage.private_directory(self.directory)
        path = self.directory / (digest + '.json')
        record = dict(schema=SCHEMA, profile=str(profile), label=label.strip(), sha256=digest)
        with storage.lock(self.directory / 'catalog.lock'):
            if path.exists():
                raise ValueError('LAB enrollment already registered')
            temp, stream = storage.temporary_file(self.directory, 'lab-')
            try:
                with stream:
                    stream.write(canonical(record).encode())
                    storage.flush_file(stream)
                storage.atomic_replace(temp, path)
                storage.flush_directory(self.directory)
            finally:
                temp.unlink(missing_ok=True)
        return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    parser.add_argument('enrollment_sha256')
    parser.add_argument('--ida-profile',type=Path)
    args = parser.parse_args()
    try:
        result=inspect(args.profile, args.enrollment_sha256)
        # Step 1 (OS-FIRST): Establish authenticated guest OS context BEFORE any OS-specific probes.
        base_os_ctx = build_guest_os_context(result['worker'])
        os_probe = None
        if result['ready'] and base_os_ctx['trusted'] and base_os_ctx['family'] == 'windows':
            try:
                os_probe = probe_windows_guest_os(args.profile, worker_identity=result['worker'])
                result['guest_os_probe'] = os_probe
            except Exception as exc:
                os_probe = dict(supported=False, error=type(exc).__name__ + ': ' + str(exc)[:200])
                result['guest_os_probe'] = os_probe
            try:
                from rea_lab_tools import discover_lab_tools
                result['lab_tools']=discover_lab_tools(args.profile, worker_identity=result['worker'])
            except Exception as exc:
                result['lab_tools']=dict(supported=False,available=[],unavailable=[],blocked=[],tools=[],
                                         error=type(exc).__name__+': '+str(exc)[:200])
            if base_os_ctx['arch_canonical'] in ('x64', 'x86'):
                try:
                    from rea_lab_x64dbg_gui import discover_x64dbg_gui
                    result['x64dbg_gui']=discover_x64dbg_gui(args.profile, worker_identity=result['worker'])
                except Exception as exc:
                    result['x64dbg_gui']=dict(supported=False,gui_ready=False,blocked_reasons=['discovery_error'],
                                              error=type(exc).__name__+': '+str(exc)[:200])
            else:
                result['x64dbg_gui']=dict(supported=False,gui_ready=False,blocked_reasons=['unsupported_arch'],
                                          reason=f"x64dbg GUI Windows x86/x64 gerektirir (mimari: {base_os_ctx['architecture']})")
        elif result['ready'] and base_os_ctx['trusted'] and base_os_ctx['family'] == 'linux':
            try:
                from rea_lab_linux_tools import discover_linux_lab_tools, probe_linux_guest_os
                os_probe = probe_linux_guest_os(args.profile, worker_identity=result['worker'])
                result['guest_os_probe'] = os_probe
            except Exception as exc:
                os_probe = dict(supported=False, error=type(exc).__name__ + ': ' + str(exc)[:200])
                result['guest_os_probe'] = os_probe
            try:
                from rea_lab_linux_tools import discover_linux_lab_tools
                result['lab_tools'] = discover_linux_lab_tools(args.profile, worker_identity=result['worker'])
            except Exception as exc:
                result['lab_tools'] = dict(
                    supported=False, discovery_mode='linux_posix_trusted_v1',
                    available=[], unavailable=[], blocked=[], tools=[],
                    error=type(exc).__name__ + ': ' + str(exc)[:200],
                )
            result['x64dbg_gui'] = dict(
                supported=False, gui_ready=False, blocked_reasons=['unsupported_guest_os'],
                reason='Windows x64dbg GUI adaptörü Linux konukta çalıştırılmaz (POSIX statik adaptörü kullanılır).',
            )
        elif result['ready']:
            result['lab_tools']=dict(
                supported=False, available=[], unavailable=[], blocked=[], tools=[],
                reason=f"Konuk OS ({base_os_ctx['os']}/{base_os_ctx['family']}) için Windows araç keşfi çalıştırılmadı",
            )
            result['x64dbg_gui']=dict(
                supported=False, gui_ready=False, blocked_reasons=['unsupported_guest_os'],
                reason=f"Konuk OS ({base_os_ctx['os']}/{base_os_ctx['family']}) için Windows x64dbg GUI çalıştırılmadı",
            )
        result['guest_os_context'] = build_guest_os_context(
            result['worker'],
            os_probe=os_probe,
            lab_tools_report=result.get('lab_tools'),
            x64dbg_gui_report=result.get('x64dbg_gui'),
        )
        if args.ida_profile and result['ready']:
            if base_os_ctx['family'] != 'windows' or base_os_ctx['arch_canonical'] not in ('x64', 'x86'):
                result['ida_state'] = 'unsupported_guest_os'
                result['ida_error'] = (
                    f"Windows IDA MCP adaptörü desteklenmeyen konuk OS/mimari ({base_os_ctx['os']}/{base_os_ctx['architecture']}) "
                    "için çalıştırılmadı."
                )
            else:
                from rea_lab_ida import inspect_profile
                profile,binding,_=enrollment(args.profile)
                if enrollment(args.profile)[2]!=args.enrollment_sha256:
                    raise RecoveryRequired('Saved LAB enrollment changed')
                lab=LabTools(profile)
                try:
                    selected={k:result[k] for k in ('lab_id','enrollment_sha256','worker')}
                    check_binding(args.profile,selected,lab)
                    doc=load_json(args.ida_profile,private=True)
                    probed=inspect_profile(lab,selected,doc)
                    if probed['state'] in ('ready','no_open_idb','identity_mismatch','identity_unverified') and 'profile' in probed:
                        result['ida']=probed
                    else:
                        result['ida_state']=probed['state']
                        result['ida_error']=probed.get('error','IDA doğrulanamadı')
                        if probed.get('session'):
                            result['ida_session']=probed['session']
                except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
                    result['ida_state']='identity_mismatch'
                    result['ida_error']=str(exc)[:300]
                finally:
                    lab.close()
        print(canonical(result))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        # Relay errors can contain paths or remote text. Export only the known outcome.
        unavailable = str(exc) == 'FileNotFoundError: REA named pipe not listening'
        print('worker_pipe_unavailable' if unavailable else 'lab_verification_failed', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
