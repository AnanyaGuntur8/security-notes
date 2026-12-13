"""Additional offline controls. No packets sent or sample executed."""
from pathlib import Path
import hashlib, json, ssl, tempfile, datetime as dt, subprocess, sys
from itertools import product
import pefile, pip
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import InvalidSignature
from scapy.layers.inet import IP, UDP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.utils import wrpcap, rdpcap

out = Path(__file__).resolve().parents[1]/'evidence'
key = Ed25519PrivateKey.generate()
sig = key.sign(b'release 1')
key.public_key().verify(sig, b'release 1')
try:
    key.public_key().verify(sig, b'release 2')
except InvalidSignature:
    pass
else:
    raise AssertionError('accepted altered release')

def permitted(user, mfa, owner):
    return bool(user and mfa and user == owner)

matrix = []
for user, mfa, owner in product([None,'A','B'], [False,True], ['A','B']):
    allowed = permitted(user,mfa,owner)
    assert allowed == ((user,mfa,owner) in [('A',True,'A'),('B',True,'B')])
    matrix.append([user,mfa,owner,allowed])

sizes = list(range(7,10))
guards = []
for n in sizes:
    buf = bytearray(b'........GUARD!!!')
    if n <= 8:
        buf[:n] = b'x'*n
    assert buf[8:] == b'GUARD!!!'
    guards.append([n,buf[:8].decode(),buf[8:].decode()])

exe = Path(pip.__file__).parent/'_vendor/distlib/t64.exe'
pe = pefile.PE(str(exe))
strings = subprocess.check_output(['strings',str(exe)]).decode(errors='replace').splitlines()
sample = dict(source='pip '+pip.__version__+' distlib/t64.exe',
              sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
              machine=hex(pe.FILE_HEADER.Machine),
              sections=[s.Name.rstrip(b'\0').decode() for s in pe.sections],
              imports=[d.dll.decode() for d in pe.DIRECTORY_ENTRY_IMPORT],
              markers=[s for s in strings if s.lower().endswith('.dll')][:6])

question = DNSQR(qname='notes.test.',qtype='TXT')
q = IP(src='192.0.2.1',dst='192.0.2.2')/UDP(sport=53001,dport=53)/DNS(id=7,qd=question)
r = IP(src=q.dst,dst=q.src)/UDP(sport=53,dport=53001)/DNS(id=7,qr=1,qd=question,an=[DNSRR(rrname='notes.test.',type='TXT',rdata=[b'a'*180,b'b'*180])])
pcap = out/'offline-dns.pcap'
wrpcap(str(pcap),[q,r])
a,b = rdpcap(str(pcap))
assert a[DNS].id == b[DNS].id and b[DNS].qr == 1
dns = [len(p[DNS]) for p in (a,b)]
with (out/'tcpdump.txt').open('w') as f:
    subprocess.run(['tcpdump','-nn','-t','-q','-r',str(pcap)],stdout=f,check=True)

def handshake():
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'notes.test')])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('notes.test')]),False)
            .sign(key,None))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    pem = cert.public_bytes(ser.Encoding.PEM)
    client.load_verify_locations(cadata=pem.decode())
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/'local.pem'
        path.write_bytes(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption())+pem)
        server.load_cert_chain(path)
    ci,co,si,so = [ssl.MemoryBIO() for _ in range(4)]
    c = client.wrap_bio(ci,co,server_hostname='notes.test')
    s = server.wrap_bio(si,so,server_side=True)
    done = set()
    flights = []
    for _ in range(8):
        for peer,src,dst,label in [(c,co,si,'client'),(s,so,ci,'server')]:
            try:
                peer.do_handshake()
                done.add(label)
            except ssl.SSLWantReadError:
                pass
            if src.pending:
                flights.append([label,src.pending])
                dst.write(src.read())
        if len(done)==2:
            return [c.version(),c.cipher()[0],c.getpeercert()['subjectAltName'],flights]
    raise AssertionError('handshake incomplete')

data = dict(python=sys.version.split()[0],ssl=ssl.OPENSSL_VERSION,signature='original verified, edit rejected',
            access=matrix,bounds=guards,pe=sample,dns_bytes=dns,tls=handshake())
(out/'extended.json').write_text(json.dumps(data,indent=2)+'\n')
print(sample,dns,data['tls'])
