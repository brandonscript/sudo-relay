"""Read the exact reviewed Mac build once, before staging any executable."""
import hashlib
import io
import stat
import zipfile

from package_mac_review import APP, APP_FILES, BRIDGE, SERVICES

FILES = {*SERVICES, *BRIDGE, 'approval.html', 'REVIEW.md', *(APP+x for x in APP_FILES)}
LIMIT = 64 * 1024 * 1024


def reviewed_files(archive, expected):
    with archive.open('rb') as source:
        data = source.read(LIMIT+1)
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Unexpected review archive')
    prefix = archive.stem+'/'
    names = FILES | {'SHA256SUMS'}
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        members = bundle.infolist()
        if (len(members) != len(names) or
                {m.orig_filename for m in members} != {prefix+n for n in names} or
                sum(m.file_size for m in members) > LIMIT or
                any(not stat.S_ISREG(m.external_attr >> 16) or not 0 < m.file_size <= LIMIT//2
                    for m in members)):
            raise ValueError('Unexpected review archive contents')
        files = {name: bundle.read(prefix+name) for name in names}
    manifest = ''.join(hashlib.sha256(files[n]).hexdigest()+'  '+n+'\n' for n in sorted(FILES))
    if files.pop('SHA256SUMS') != manifest.encode():
        raise ValueError('Review manifest mismatch')
    return files
