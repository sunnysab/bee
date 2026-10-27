#!/usr/bin/env python3
"""One native member on a remote host: keeper, member, namespace-local tasks.

Started by the coordinator as
`ssh <host> unshare --user --map-root-user python3 runner.py <config>`.
Everything namespace-local (TUN addressing, backend listener, client) happens here because
only this process owns the new user namespace. The Mesh sockets still live in the host
network namespace, so they keep binding the real device.
"""
import json
import os
import tempfile
import subprocess
import sys
import threading
import time
from pathlib import Path

TUN = 'm6tun0'


def emit(row):
    print(json.dumps(row, separators=(',', ':')), flush=True)


def ns(pid, argv):
    return subprocess.run(['nsenter', '-t', str(pid), '-n', *argv],
                          capture_output=True, text=True)


def main():
    if Path('/proc/self/uid_map').read_text().split() == ['0', '0', '4294967295']:
        emit({'event': 'runner_failed', 'reason': 'OWNED_USER_NAMESPACE_REQUIRED'})
        return 2
    config = json.loads(Path(sys.argv[1]).read_text())
    keeper = subprocess.Popen(['unshare', '--net', 'sleep', '180'])
    time.sleep(0.3)
    inode = os.stat(f'/proc/{keeper.pid}/ns/net').st_ino
    emit({'event': 'keeper', 'pid': keeper.pid, 'inode': inode})
    sdk = dict(config['sdk'])
    sdk['business_pid'] = keeper.pid
    sdk['business_inode'] = inode
    # The runner writes only into a directory it creates itself.
    own = Path(tempfile.mkdtemp(prefix='m6x-', dir='/tmp'))
    path = own / 'sdk.json'
    path.write_text(json.dumps(sdk))
    os.chmod(path, 0o600)
    # Keep a local copy of the member's output: the SSH channel alone loses it on a crash.
    log = open(own / 'member.log', 'w')

    def tee():
        for line in member.stdout:
            log.write(line)
            log.flush()
            sys.stdout.write(line)
            sys.stdout.flush()

    member = subprocess.Popen([config['binary'], 'member-native', str(path),
                               config['permit']], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, bufsize=1)
    threading.Thread(target=tee, daemon=True).start()
    configured = None
    children = []
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            control = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(control, dict) or 'ctl' not in control:
            continue
        ctl = control['ctl']
        if ctl == 'tun':
            done = [ns(keeper.pid, ['ip', 'link', 'set', 'lo', 'up'])]
            for argv in (['ip', 'address', 'add', control['self4'] + '/32', 'dev', TUN],
                         ['ip', '-6', 'address', 'add', control['self6'] + '/128',
                          'dev', TUN, 'nodad'],
                         ['ip', 'link', 'set', TUN, 'up'],
                         ['ip', 'route', 'add', control['peer4'] + '/32', 'dev', TUN],
                         ['ip', '-6', 'route', 'add', control['peer6'] + '/128', 'dev', TUN]):
                done.append(ns(keeper.pid, argv))
            if control.get('vip'):
                # The client-side proxy binds the service VIP inside this keeper namespace.
                done.append(ns(keeper.pid, ['ip', 'address', 'add',
                                            control['vip'] + '/32', 'dev', 'lo']))
            configured = all(d.returncode == 0 for d in done)
            emit({'event': 'tun', 'ok': configured,
                  'errors': [d.stderr.strip() for d in done if d.returncode]})
        elif ctl == 'backend':
            code = (
                'import hashlib,socket,sys,threading\n'
                's=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n'
                's.bind((sys.argv[1],int(sys.argv[2])));s.listen(8)\n'
                'print("BACKEND_READY",flush=True)\n'
                'def serve(c):\n'
                ' print("BACKEND_PEER",c.getpeername(),flush=True)\n'
                ' h=hashlib.sha256();n=0\n'
                ' while True:\n'
                '  b=c.recv(65536)\n'
                '  if not b: break\n'
                '  h.update(b);n+=len(b)\n'
                ' print("BACKEND",n,h.hexdigest(),flush=True)\n'
                'while True:\n'
                ' c,_=s.accept()\n'
                ' threading.Thread(target=serve,args=(c,),daemon=True).start()\n'
            )
            emit({'event': 'backend_started'})
            children.append(subprocess.Popen(
                ['nsenter', '-t', str(keeper.pid), '-n', 'python3', '-c', code,
                 control['bind'], str(control['port'])]))
        elif ctl == 'client':
            code = (
                'import hashlib,socket,sys\n'
                'data=bytes.fromhex(sys.stdin.read())\n'
                's=socket.create_connection((sys.argv[1],int(sys.argv[2])),10)\n'
                'print("CLIENT_LOCAL",s.getsockname(),flush=True)\n'
                's.sendall(data);s.shutdown(socket.SHUT_WR)\n'
                'print("CLIENT",len(data),hashlib.sha256(data).hexdigest(),flush=True)\n'
            )
            done = subprocess.run(
                ['nsenter', '-t', str(keeper.pid), '-n', 'python3', '-c', code,
                 control['target'], str(control['port'])],
                input=control['payload'], capture_output=True, text=True, timeout=90)
            emit({'event': 'client', 'output': (done.stdout + done.stderr).strip()[-500:]})
        elif ctl == 'drop':
            code = (
                'import socket,sys\n'
                's=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n'
                's.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n'
                's.bind((sys.argv[1],int(sys.argv[2])))\n'
                'print("DROPPER_READY",flush=True)\n'
                'n=0\n'
                'while True:\n'
                ' d=s.recvfrom(4096)\n'
                ' n+=1\n'
                ' print("DROP",n,len(d[0]),flush=True)\n'
            )
            children.append(subprocess.Popen(['python3', '-c', code, control['bind'],
                                              str(control['port'])]))
            emit({'event': 'dropper_started'})
        elif ctl == 'watch':
            # Plain listener: witnesses whether the peer dials, without involving the SDK.
            code = (
                'import socket,sys\n'
                's=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n'
                's.bind((sys.argv[1],int(sys.argv[2])));s.listen(4)\n'
                'print("WATCH_READY",flush=True)\n'
                'while True:\n'
                ' c,a=s.accept()\n'
                ' print("WATCH_ACCEPT",a,flush=True)\n'
                ' c.close()\n'
            )
            children.append(subprocess.Popen(['python3', '-c', code, control['bind'],
                                              str(control['port'])]))
            emit({'event': 'watch_started'})
        elif ctl in ('cmd', 'status'):
            body = (control['body'] if ctl == 'cmd' else {'op': 'status'})
            if member.poll() is not None:
                emit({'event': 'member_gone', 'code': member.returncode,
                      'log': Path(log.name).read_text()[-1500:]})
                continue
            try:
                member.stdin.write(json.dumps(body) + '\n')
                member.stdin.flush()
            except (BrokenPipeError, ValueError):
                emit({'event': 'member_gone', 'code': member.poll(),
                      'log': Path(log.name).read_text()[-1500:]})
        elif ctl == 'stop':
            break
    # Nothing this runner started may outlive it: a stale listener blocks the next run.
    for child in children:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
    member.terminate()
    try:
        member.wait(timeout=10)
    except subprocess.TimeoutExpired:
        member.kill()
    keeper.terminate()
    try:
        keeper.wait(timeout=10)
    except subprocess.TimeoutExpired:
        keeper.kill()
    emit({'event': 'runner_stopped'})
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
