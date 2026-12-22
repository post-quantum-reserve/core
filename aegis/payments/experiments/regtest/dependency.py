"""Source-only install into an empty temporary directory. No build scripts."""
from email.parser import BytesParser
from hashlib import sha256
from pathlib import Path
import sys
import tarfile
import tomllib

VERSION = '0.8.0'
ARCHIVE = '8bf4b10073c67400370ce523fb16f035fe759f6fdd987c579bdcc268d75ed770'
LICENSE = '9ad8a650264e6409ba9ebacef1414e1636fb7515665306adddf4da6b0bb0e6e6'


def check_manifest(text, allow):
    if 'MIT' not in allow or text.splitlines() != [f'embit=={VERSION} --hash=sha256:{ARCHIVE}']:
        raise ValueError('Unreviewed Python dependency, digest or license')


def check_metadata(raw, notice):
    meta = BytesParser().parsebytes(raw)
    if (meta['Name'] != 'embit' or meta['Version'] != VERSION or meta.get_all('Requires-Dist')
            or sha256(notice).hexdigest() != LICENSE):
        raise ValueError('Package identity, license or dependencies changed')


def install(archive, dest):
    root = Path(__file__).resolve().parent
    allow = tomllib.loads((root.parents[3]/'deny.toml').read_text())['licenses']['allow']
    check_manifest((root/'requirements.txt').read_text(),allow)
    if sha256(archive.read_bytes()).hexdigest() != ARCHIVE:
        raise ValueError('Unexpected source digest')
    dest.mkdir()
    prefix = f'embit-{VERSION}/'
    with tarfile.open(archive) as tar:
        notice = tar.extractfile(prefix+'LICENSE').read()
        check_metadata(tar.extractfile(prefix+'PKG-INFO').read(),notice)
        (dest/'LICENSE.embit').write_bytes(notice)
        for item in tar:
            if not item.name.startswith(prefix+'src/embit/') or not item.isfile():
                continue
            path = Path(item.name.removeprefix(prefix+'src/'))
            # Select Python sources only. Never load bundled native or ctypes backends.
            if path.suffix != '.py' or 'ctypes' in path.name or '..' in path.parts:
                continue
            target = dest/path
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(tar.extractfile(item).read())


if __name__ == '__main__':
    install(Path(sys.argv[1]), Path(sys.argv[2]))
