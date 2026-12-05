#!/usr/bin/env python3
"""Small end-to-end probe for the deployed Shadowsocks AEAD compatibility port."""
import hashlib
import json
import os
import socket
import struct
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def password_key(password):
    output = last = b''
    while len(output) < 32:
        last = hashlib.md5(last + password.encode()).digest()
        output += last
    return output[:32]


def subkey(key, salt):
    return HKDF(algorithm=hashes.SHA1(),length=32,salt=salt,info=b'ss-subkey').derive(key)


def read_exact(sock, size):
    result=b''
    while len(result)<size:
        chunk=sock.recv(size-len(result))
        if not chunk:raise ConnectionError('proxy connection ended')
        result+=chunk
    return result


class Stream:
    def __init__(self, host, port, password, target='example.com', target_port=80):
        self.socket=socket.create_connection((host,port),timeout=10)
        self.key=password_key(password)
        salt=os.urandom(32)
        self.tx=AESGCM(subkey(self.key,salt));self.tx_nonce=0
        self.rx=None;self.rx_nonce=0
        self.socket.sendall(salt)
        domain=target.encode()
        self.send(bytes([3,len(domain)])+domain+struct.pack('!H',target_port))

    def send(self, data):
        for chunk in [data[i:i+16383] for i in range(0,len(data),16383)]:
            for payload in (struct.pack('!H',len(chunk)),chunk):
                encrypted=self.tx.encrypt(self.tx_nonce.to_bytes(12,'little'),payload,None)
                self.tx_nonce+=1
                self.socket.sendall(encrypted)

    def recv(self):
        if self.rx is None:
            self.rx=AESGCM(subkey(self.key,read_exact(self.socket,32)))
        length=self.rx.decrypt(self.rx_nonce.to_bytes(12,'little'),read_exact(self.socket,18),None)
        self.rx_nonce+=1
        result=self.rx.decrypt(self.rx_nonce.to_bytes(12,'little'),read_exact(self.socket,struct.unpack('!H',length)[0]+16),None)
        self.rx_nonce+=1
        return result

    def check(self):
        self.send(b'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n')
        response=b''
        while b'\r\n\r\n' not in response:response+=self.recv()
        if not response.startswith((b'HTTP/1.1 200',b'HTTP/1.1 301',b'HTTP/1.1 302')):
            raise RuntimeError('unexpected HTTP status: '+response.split(b'\r\n')[0].decode())
        return response.split(b'\r\n')[0].decode()

    def close(self):self.socket.close()


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--config',required=True);p.add_argument('--port',type=int);p.add_argument('--seconds',type=int,default=0);args=p.parse_args()
    config=json.load(open(args.config));config=next((s for s in config.get('servers',[config]) if s['method']=='aes-256-gcm'))
    stream=Stream(config['server'],args.port or config['server_port'],config['password'])
    print(json.dumps({'ok':True,'status':stream.check(),'pid':os.getpid()}),flush=True)
    end=time.monotonic()+args.seconds
    count=1
    while time.monotonic()<end:
        time.sleep(2);stream.check();count+=1
        print(json.dumps({'ok':True,'same_connection':True,'checks':count}),flush=True)
    stream.close()
