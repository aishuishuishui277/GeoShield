"""Forced command for the dedicated SSH account. No caller-selected destination."""
import os
import socket
import sys
import threading

def main():
    with socket.socket(socket.AF_UNIX) as peer:
        peer.connect("/run/geoshield-trial-peer/peer.sock")
        def upstream():
            try:
                while True:
                    chunk=os.read(0,65536)
                    if not chunk:break
                    peer.sendall(chunk)
            except OSError:pass
            try:peer.shutdown(socket.SHUT_WR)
            except OSError:pass
        threading.Thread(target=upstream,daemon=True).start()
        while True:
            chunk=peer.recv(65536)
            if not chunk:break
            sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
if __name__=="__main__":main()
