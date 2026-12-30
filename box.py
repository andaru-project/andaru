#!/usr/bin/env python3
"""A throwaway Andaru box in QEMU, without root and without a way out to the network.

  box.py install ISO   answers the installer on the serial console with its defaults; leaves base.qcow2 and vars.fd
  box.py run [fresh]   boots an overlay of base.qcow2 until QEMU ends; fresh starts from the installed state again

The web interface is on 127.0.0.1:PORT (28444). Inside the VM's network 192.168.1.253:80 is feed.py, which has one feed
that works and one that fails. The admin password is random, in the file password."""
import os, re, secrets, shutil, socket, subprocess, sys, time
W = os.path.dirname(os.path.abspath(__file__))
PORT = os.environ.get('PORT', '28444')
f = lambda n: os.path.join(W, n)

def boot(disk, *extra):
    if os.path.exists(f('ser')): os.remove(f('ser'))
    net = (f'user,id=lan,restrict=on,net=192.168.1.0/24,host=192.168.1.254,dhcpstart=192.168.1.240,hostfwd=tcp:127.0.0.1:{PORT}-192.168.1.1:8443,'
           f'guestfwd=tcp:192.168.1.253:80-cmd:python3 {f("feed.py")}')
    q = subprocess.Popen(['qemu-system-x86_64', '-machine', 'q35,accel=kvm', '-cpu', 'host', '-smp', '2', '-m', '4096', '-display', 'none', '-no-user-config', '-nodefaults',
        '-drive', 'if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd', '-drive', f'if=pflash,format=raw,file={f("vars.fd")}',
        '-drive', f'if=virtio,format=qcow2,file={f(disk)}', *extra, '-netdev', net, '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:41:4e:01',
        '-chardev', f'socket,id=ser,path={f("ser")},server=on,wait=off,logfile={f("console.log")}', '-serial', 'chardev:ser'])
    while not os.path.exists(f('ser')): time.sleep(.1)
    return q

def plain(b):
    return re.sub(r'\x1b\[[0-9;?]*[A-Za-z@]|\x1b[()][0-9A-Za-z]|\x1b[78=>]|\r', '', b.decode('utf-8', 'replace'))

class Console:
    def __init__(self):
        self.s = socket.socket(socket.AF_UNIX); self.s.connect(f('ser')); self.s.settimeout(1); self.b = b''
    def expect(self, pattern, seconds=300):
        end = time.time() + seconds
        while not re.search(pattern, plain(self.b)):
            if time.time() > end: sys.exit(f'the console did not show: {pattern}\n{plain(self.b)[-1500:]}')
            try: self.b += self.s.recv(65536)
            except TimeoutError: pass
    def answer(self, pattern, keys):
        self.expect(pattern); time.sleep(1); self.b = b''; self.s.sendall(keys.encode())

if sys.argv[1] == 'install':
    shutil.copy('/usr/share/OVMF/OVMF_VARS_4M.fd', f('vars.fd'))
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', f('base.qcow2'), '24000000000'], check=True)
    password = secrets.token_hex(12)
    with open(os.open(f('password'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as out: out.write(password)
    q = boot('base.qcow2', '-cdrom', sys.argv[2])
    try:
        c = Console()
        for pattern, keys in [('Press Enter to install', '\r'), ('will be erased', '\r'), ('The file system of', '\r'), ('manage Andaru from', '\r'), ('Management IPv4 address', '\r'),
                              ('Run a DHCP server', '\r'), ('DHCP range', '\r'), ('Password for admin', password + '\r'), ('The same password again', password + '\r'),
                              (r'Install\?', '\r'), ('Type vda to erase', 'vda\r')]:
            c.answer(pattern, keys); print('answered:', pattern, flush=True)
        c.expect('Press Enter to power off|The install failed', 1500)
        if 'The install failed' in plain(c.b): sys.exit(plain(c.b)[-3000:])
        c.s.sendall(b'\r'); q.wait(120)
        print('installed')
    finally:
        q.poll() is None and q.kill()
else:
    if 'fresh' in sys.argv or not os.path.exists(f('run.qcow2')):
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2', f('run.qcow2')], check=True, cwd=W)
    sys.exit(boot('run.qcow2').wait())
