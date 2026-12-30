import http.client
import json
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import urlsplit

CLI = [sys.executable, "-IB", str(Path(__file__).with_name("lab.py"))]


class LabTest(unittest.TestCase):
    def assert_closed(self, port):
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()

    def test_capture(self):
        log = json.loads(subprocess.check_output(CLI + ["capture"]))["log"]
        self.assertEqual(log["version"], "1.2")
        entries = log["entries"]
        urls = [urlsplit(e["request"]["url"]) for e in entries]
        self.assertEqual({u.hostname for u in urls}, {"127.0.0.1"})
        self.assertEqual({u.port for u in urls}, {urls[0].port})
        self.assertEqual([e["response"]["status"] for e in entries], [200, 200, 200, 404])
        self.assert_closed(urls[0].port)

    def test_serve(self):
        with subprocess.Popen(CLI + ["serve", "--seconds", "1"], stdout=subprocess.PIPE,
                              text=True) as proc:
            url = urlsplit(proc.stdout.readline().split()[0])
            self.assertEqual(url.hostname, "127.0.0.1")
            for method, path, headers, expected in [
                ("GET", "/items", {}, 200),
                ("GET", "/lab.py", {}, 404),
                ("GET", "/", {"Host": "example.invalid"}, 400),
                ("POST", "/", {}, 501),
            ]:
                client = http.client.HTTPConnection(url.hostname, url.port, timeout=2)
                try:
                    client.request(method, path, headers=headers)
                    self.assertEqual(client.getresponse().status, expected)
                finally:
                    client.close()
            self.assertEqual(proc.wait(timeout=5), 0)
            self.assert_closed(url.port)

    def test_reject_unsafe_options(self):
        for flag, value in [("--host", "0.0.0.0"), ("--port", "80"),
                            ("--seconds", "0"), ("--seconds", "901")]:
            result = subprocess.run(CLI + ["serve", flag, value], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
