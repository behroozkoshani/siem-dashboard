"""Loopback syslog: UDP datagrams and newline-delimited TCP."""
import argparse
import logging
import socketserver
import threading
from .store import Store,ROOT
from .parsers import parse

class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self): self.server.accept_log(self.request[0],self.client_address[0])
class TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        try:
            while True:
                line=self.rfile.readline(65537)
                if not line: break
                if len(line)>65536 or not line.endswith(b'\n'):
                    logging.warning('Rejected oversized or unterminated TCP frame');break
                self.server.accept_log(line,self.client_address[0])
        except (TimeoutError,ConnectionError): logging.warning('TCP connection ended before a full log line')
class UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads=True
    max_packet_size=65537
class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True
class Collector:
    def __init__(self,store,port=5514):
        self.store=store
        self.udp=UDPServer(('127.0.0.1',port),UDPHandler)
        try:self.tcp=TCPServer(('127.0.0.1',self.udp.server_address[1]),TCPHandler)
        except Exception:self.udp.server_close();raise
        self.port=self.udp.server_address[1]
        for server in (self.udp,self.tcp):server.accept_log=self.accept_log
    def accept_log(self,raw,peer):
        try:self.store.ingest([parse(raw.decode('utf-8',errors='strict').strip(),peer)])
        except (ValueError,TypeError) as exc:logging.warning('Rejected log: %s',exc)
        except Exception:logging.exception('Log persistence failed')
    def start(self):
        for s in (self.udp,self.tcp):threading.Thread(target=s.serve_forever,daemon=True).start()
    def close(self):
        for s in (self.udp,self.tcp):s.shutdown();s.server_close()
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--port',type=int,default=5514);args=p.parse_args()
    logging.basicConfig(level=logging.INFO)
    c=Collector(Store(ROOT/'.local'/'siem.db'),args.port);c.start()
    print(f'Syslog UDP and newline TCP on 127.0.0.1:{c.port}. Ctrl+C to stop.')
    try:threading.Event().wait()
    except KeyboardInterrupt:pass
    finally:c.close()
