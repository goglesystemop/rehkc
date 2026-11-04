"""Read-only file allocation measurements for trusted Procmon adapters.

Never opens file contents, mutates a file/driver, or supplies a model path API.
Windows-only module, imported lazily by the registered native observer.
"""
from pathlib import Path
from rea_win32 import *

Information=api(K,'GetFileInformationByHandleEx',w.BOOL,[HANDLE,c.c_int,P,DWORD])


class STANDARD(c.Structure):
    _fields_=[('allocation',c.c_longlong),('end',c.c_longlong),('links',DWORD),('delete_pending',c.c_ubyte),('directory',c.c_ubyte)]


def file_metrics(path,*,backup=False):
    from rea_lab_windows_storage import WindowsStorage
    storage=WindowsStorage();path=storage.path(Path(path))
    flags=0x00200000|(0x02000000 if backup else 0)
    with storage.parents(path):h=handle(CreateFile(str(path),0x80,7,None,3,flags,None))
    try:
        info=file_info(h);standard=STANDARD()
        checked(Information(h,1,c.byref(standard),c.sizeof(standard)))
        if (info.attributes&(0x400|0x10) or info.links!=1 or standard.links!=1
                or standard.directory or standard.delete_pending or min(standard.end,standard.allocation)<0):
            raise PermissionError('Backing file identity is not a stable regular single-link file')
        return dict(schema='rea.procmon-file-metrics/1',logical_bytes=standard.end,allocated_bytes=standard.allocation,
            volume_serial=info.volume,file_id=(info.index_hi<<32)|info.index_lo,sparse=bool(info.attributes&0x200),
            compressed=bool(info.attributes&0x800),source='GetFileInformationByHandleEx FileStandardInfo',contents_read=False)
    finally:Close(h)
