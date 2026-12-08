"""Browser-only fixture: administrative reports and a loopback Ollama API adapter."""
from pathlib import Path
import tempfile
import threading
from http.server import ThreadingHTTPServer
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from analyst import Server, State
from analyst_model import LocalOllama
from test_infrastructure import fixture_bundle, report
from test_model import Handler, MockProcess

snapshot, reports = fixture_bundle()
reports += report('inventory', 'Fixture review', [
    {'asset': 'ap-a', 'role': 'ap', 'name': 'Точка A'},
    {'asset': 'phone', 'ip': '192.0.2.72', 'role': 'mobile', 'name': 'Мобильный клиент'},
    {'asset': 'client-b', 'ip': '192.0.2.9', 'mac': '02:00:00:00:00:84', 'role': 'workstation', 'name': 'Другой клиент'},
])
with tempfile.TemporaryDirectory() as folder, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as fake:
    fake.block = False
    fake.received = threading.Event()
    threading.Thread(target=fake.serve_forever, kwargs={'poll_interval': .05}, daemon=True).start()
    try:
        local = LocalOllama(MockProcess(), fake.server_port)
        state = State(Path(folder) / 'snapshots', reports, local, lambda: snapshot)
        with Server(0, state) as server:
            print(f'http://127.0.0.1:{server.server_port}/', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        fake.shutdown()
