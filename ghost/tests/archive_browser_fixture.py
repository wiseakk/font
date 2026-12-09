"""Loopback analyst and marked documentation-range archives for Chromium."""
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading

from test_archive import STAMP, fixture_archive
from analyst import Server, State
from analyst_model import LocalOllama
from policy_records import record
from test_model import Handler


def forbidden_collection():
    raise AssertionError('The offline browser must not trigger collection.')


with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as fake:
    folder = Path(temp)
    initial = fixture_archive(folder / 'capture.ghost', sections={'firewall': [
        record('nftables', STAMP, {'mechanism': 'nftables', 'type': 'chain', 'policy': 'drop', 'hook': 'input'})]})
    other = fixture_archive(folder / 'another.ghost', network='isolated-second-network', second=False)
    fake.block = False
    fake.received = threading.Event()
    thread = threading.Thread(target=fake.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
    thread.start()
    try:
        state = State(folder / 'workstation', ollama=LocalOllama(fake.server_port), collector=forbidden_collection, offline=True)
        with Server(0, state) as server:
            print(json.dumps({'base': f'http://127.0.0.1:{server.server_port}/', 'archive': str(initial),
                              'other': str(other)}), flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        fake.shutdown(); thread.join()
