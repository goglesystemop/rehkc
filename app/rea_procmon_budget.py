"""Bounded allocation samples. Metadata is not proof of a valid PML/export.

Native observers supply same-handle FileStandardInfo identities; callers must
mark quota violations unknown/incomplete and stop only their owned collector.
No parser, subprocess, driver operation or model-supplied path is exposed.
"""
import math
from rea_procmon import LIMITS,check_limits


def check_sample(metrics,*,elapsed,free_bytes,previous=None,export_bytes=0,events=0):
    required={'schema','logical_bytes','allocated_bytes','volume_serial','file_id','sparse','compressed','source','contents_read'}
    if (not isinstance(metrics,dict) or set(metrics)!=required or metrics['schema']!='rea.procmon-file-metrics/1'
            or metrics['source']!='GetFileInformationByHandleEx FileStandardInfo' or metrics['contents_read'] is not False
            or any(type(metrics[k]) is not int or metrics[k]<0 for k in ('logical_bytes','allocated_bytes','volume_serial','file_id'))
            or type(metrics['sparse']) is not bool or type(metrics['compressed']) is not bool
            or type(elapsed) not in (int,float) or not math.isfinite(elapsed)
            or any(type(v) is not int for v in (free_bytes,export_bytes,events))):
        raise ValueError('Malformed native allocation sample')
    check_limits(elapsed=elapsed,pml_bytes=metrics['logical_bytes'],export_bytes=export_bytes,events=events,free_bytes=free_bytes)
    if metrics['allocated_bytes']>LIMITS['pml_bytes']:raise ValueError('Actual allocation exceeds private PML budget')
    sample=dict(metrics=metrics,elapsed=elapsed,free_bytes=free_bytes)
    if previous is not None:
        old=previous['metrics']
        if (metrics['volume_serial'],metrics['file_id'])!=(old['volume_serial'],old['file_id']):raise ValueError('Backing file generation changed')
        if elapsed<=previous['elapsed']:raise ValueError('Sample time must advance')
        if metrics['logical_bytes']<old['logical_bytes'] or metrics['allocated_bytes']<old['allocated_bytes']:
            raise ValueError('Backing file shrank/replaced; incomplete capture')
        sample['growth']=dict(logical_bytes=metrics['logical_bytes']-old['logical_bytes'],allocated_bytes=metrics['allocated_bytes']-old['allocated_bytes'],
            seconds=elapsed-previous['elapsed'])
    return sample
