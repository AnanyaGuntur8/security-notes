"""Offline checks for Report 1. Uses synthetic inputs only."""
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from run_labs import crypto

def checks():
    report = crypto()
    assert report == json.loads((Path(__file__).resolve().parents[1] / 'evidence/lab-1.json').read_text())
    message = bytes([72, 101, 108, 108, 111])
    encoded = base64.b64encode(message)
    assert base64.b64decode(encoded) == message
    data = b'CTF demo'
    masked = bytes(x ^ 0x37 for x in data)
    assert bytes(x ^ 0x37 for x in masked) == data
    cipher = AESGCM(AESGCM.generate_key(bit_length=128))
    nonce = bytes(12)  # Single encryption under a fresh key
    plain = b'REPEATED BLOCK!!' * 4
    sealed = cipher.encrypt(nonce, plain, b'lab')
    assert cipher.decrypt(nonce, sealed, b'lab') == plain
    changed = bytes([sealed[0] ^ 1]) + sealed[1:]
    try:
        cipher.decrypt(nonce, changed, b'lab')
    except InvalidTag:
        pass
    else:
        raise AssertionError('Modified record accepted')
    return dict(report, ascii=message.decode(), hex=message.hex(), base64=encoded.decode(),
                xor_hex=masked.hex(), gcm_original='accepted', gcm_changed='InvalidTag')
if __name__ == '__main__':
    print(json.dumps(checks(), indent=2))
