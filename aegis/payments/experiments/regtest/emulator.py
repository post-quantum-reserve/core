"""Optional test peer. Disposable local T2T1 only. No hardware discovery.

Talks to an externally supplied emulator binary over its documented interface
only: MicroPython unix-port flags (-O0 -X heapsize=20M -m main), the
TREZOR_PROFILE_DIR / TREZOR_UDP_IP / TREZOR_UDP_PORT environment variables,
loopback normal/debug UDP ports (23941/23942), and public Trezor v2.10.0
message and field numbers encoded via wire.py. Regtest harness tooling only:
see PROVENANCE.md for where this code came from and the maintainer's
Constitution §3.1 determination. Product code must not import or copy it.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time

from embit.bip39 import mnemonic_from_bytes
from policy import require
from wire import decode, fields, packets, receive, path

PIN = 'abe661791ad467b534c645e2d0508ee0b83c22012ce286cfdfb3005b8113e27a'


@contextmanager
def emulator(root):
    exe = Path(os.environ['EMULATOR']).resolve()
    require(hashlib.sha256(exe.read_bytes()).hexdigest() == PIN, 'emulator digest')
    host = '127.0.0.1'
    port = 23941
    env = dict(HOME=str(root), TREZOR_PROFILE_DIR=str(root), TREZOR_UDP_IP=host,
               TREZOR_UDP_PORT=str(port), SDL_VIDEODRIVER='dummy',
               LD_LIBRARY_PATH=os.environ.get('LD_LIBRARY_PATH',''))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as normal, \
         socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as debug:
        for s in (normal, debug):
            s.settimeout(5)
        normal.connect((host,port))
        debug.connect((host,port+1))
        proc = subprocess.Popen(['/lib64/ld-linux-x86-64.so.2',str(exe),'-O0','-X',
                                 'heapsize=20M','-m','main'],cwd=root,env=env,
                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            def call(kind, body=b'', record=None):
                for _ in range(12):
                    require(proc.poll() is None,'emulator stopped')
                    for packet in packets(kind,body):
                        normal.send(packet)
                        if record is not None:
                            record.append(('host',packet.hex()))
                    if kind == 27:
                        time.sleep(0.12)
                        debug.send(packets(100,fields((1,1)))[0])

                    def read():
                        packet = normal.recv(65)
                        if record is not None:
                            record.append(('device',packet.hex()))
                        return packet

                    tag, data = receive(read)
                    if tag != 26:
                        require(tag != 3,'emulator failure')
                        return tag, data
                    kind,body = 27,b''
                raise ValueError('button limit')

            time.sleep(1)
            tag, data = call(0)
            f = decode(data, skip=(30,))
            require(tag == 17 and [f[i] for i in (2,3,4)] == [2,10,0]
                    and not f.get(12), 'fresh T2T1 required')
            words = mnemonic_from_bytes(secrets.token_bytes(16)).encode()
            require(call(13,fields((1,words),(6,b'Private regtest')))[0] == 2, 'profile')
            require(call(0)[0] == 17, 'session')
            yield call
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def public(call, indices, account=False):
    tag, data = call(11 if account else 29, path(1,indices)
                     +fields((4 if account else 2,b'Regtest'),(5,3))
                     +(fields((6,1)) if account else b''))
    require(tag == (12 if account else 30),'public derivation')
    return decode(data)[2 if account else 1].decode('ascii')
