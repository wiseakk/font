"""Browser harness: native firmware, PTY, production agent and loopback targets."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import pty
import socketserver
import subprocess
import sys
import threading
import time

from test_intelligence import make_fixture
from test_tools import FixtureDNS

import agent_tools
import ghost
import net_tools
import range_lab


def main():
    binary, data = sys.argv[1:]
    with ExitStack() as stack:
        tcp = range_lab.servers(stack)[0]  # HTTP listener as an approved TCP target.
        dns = stack.enter_context(socketserver.UDPServer(('127.0.0.1', 0), FixtureDNS))
        for service in (tcp, dns):
            threading.Thread(target=service.serve_forever, kwargs={'poll_interval': .08}, daemon=True).start()
            stack.callback(service.shutdown)
        net_tools.nameserver = lambda: dns.server_address
        production_tools = agent_tools.Tools
        agent_tools.Tools = lambda tcp, dns: production_tools(tcp, dns, clock=lambda: time.monotonic() * 20)

        sysfs = Path(data).parent / 'network'
        nic = sysfs / 'test0'
        attributes = nic / 'statistics'
        attributes.mkdir(parents=True)
        for key, value in {'operstate': 'up', 'carrier': '1', 'speed': '1000', 'ifindex': '7'}.items():
            (nic / key).write_text(value)
        cycles = 0

        def collect_fixture():
            nonlocal cycles
            cycles += 1
            for key, value in {'rx_bytes': 26521, 'tx_bytes': 8881, 'rx_packets': 70, 'tx_packets': 30,
                               'rx_errors': 0, 'tx_errors': 0, 'rx_dropped': 1, 'tx_dropped': 0}.items():
                (attributes / key).write_text(str(value * cycles if key.endswith(('bytes', 'packets')) else value))
            snapshot = make_fixture(second=True)
            snapshot['time'] = ghost.stamp()
            for item in snapshot['facts']:
                item['time'] = snapshot['time']
            return snapshot

        agent_tools.Health = lambda: net_tools.Health(sysfs)
        master, slave = pty.openpty()
        try:
            path = os.ttyname(slave)
            print(f'TEST\t{tcp.server_address[1]}', flush=True)
            proc = subprocess.Popen([binary, data, str(master)], stdin=sys.stdin, stdout=sys.stdout,
                                    pass_fds=(master,))
            stop = threading.Event()
            # CLI diagnostics belong to stderr; stdout is the browser's HTTP transport.
            sys.stdout = sys.stderr
            agent = threading.Thread(target=agent_tools.serve,
                                     args=(argparse.Namespace(uart=path, baud=115200, interval=3,
                                                              allow_tcp=tcp.server_address, allow_dns=True),
                                           collect_fixture, stop), daemon=True)
            agent.start()
            try:
                return proc.wait()
            finally:
                stop.set()
                agent.join(8)
        finally:
            os.close(slave)
            os.close(master)


if __name__ == '__main__':
    sys.exit(main())
