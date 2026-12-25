"""An Electrum server on this machine that replays the recorded regtest chain
of crates/aegis-chain. The emulator reaches it at 10.0.2.2. Tests only."""
import json
import socketserver
import threading
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[3] / "crates/aegis-chain/tests/data/regtest_server.json"


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int = 0):
        self.state = json.loads(FIXTURE.read_text())["servers"]["A"]
        self.requests = 0
        self.connections = 0
        super().__init__(("127.0.0.1", port), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self) -> int:
        return self.server_address[1]

    def answer(self, method: str, p: list):
        s, headers = self.state, self.state["headers"]
        match method:
            case "server.version":
                return ["Network test 1.0", "1.4"]
            case "blockchain.headers.subscribe":
                return {"height": len(headers) - 1, "hex": headers[-1]}
            case "blockchain.block.headers":
                got = headers[p[0]:p[0] + p[1]]
                return {"count": len(got), "hex": "".join(got), "max": 2016}
            case "blockchain.scripthash.get_history":
                return s["history"].get(p[0], [])
            case "blockchain.transaction.get":
                return s["txs"][p[0]]
            case "blockchain.transaction.get_merkle":
                return s["merkle"][p[0]]
        raise ValueError(f"unexpected request {method}")


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.server.connections += 1
        for line in self.rfile:
            q = json.loads(line)
            self.server.requests += 1
            reply = {"jsonrpc": "2.0", "id": q["id"], "result": self.server.answer(q["method"], q["params"])}
            self.wfile.write(json.dumps(reply).encode() + b"\n")
