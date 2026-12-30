"""Check the release without loading any APK or contacting a service."""
from pathlib import Path
import hashlib

root=Path(__file__).resolve().parent
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):
            h.update(b)
    return h.hexdigest()

if __name__=='__main__':
    entries=(root/'CHECKSUMS.sha256').read_text(encoding='utf8').splitlines()
    for line in entries:
        expected,size,name=line.split(' ',2)
        path=(root/name).resolve()
        if root not in path.parents or not path.is_file() or path.stat().st_size!=int(size) or digest(path)!=expected:
            raise SystemExit('Missing or changed file: '+name)
    print('Verified',len(entries),'release files.')
