import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

import pointer as cli


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def receive(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.calls.append((self.path, self.headers, body))
        code, payload = self.server.responses.pop(0)
        if not code:  # lost reply
            return
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    do_GET = do_POST = receive


class Integration(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.config = self.root / "config.json"
        self.cfg = json.loads(Path("config.example.json").read_bytes())
        self.bom = self.root / "spring/bom.cdx.json"
        self.bom.parent.mkdir()
        self.bom.write_bytes(Path("spring/bom.cdx.json").read_bytes())
        self.out = self.root / "out"

    def run_cli(self, command, *args):
        self.config.write_text(json.dumps(self.cfg))
        return cli.run([command, str(self.config), str(self.out), *args])

    def test_examples_require_exact_versions(self):
        for name in ("example.yaml", "vue.json", "node.json", "go.json"):
            with self.subTest(name=name):
                cfg = json.loads(Path("config." + name).read_bytes())
                data = Path(cfg["source"], cfg["sbom"]).read_bytes()
                self.assertEqual(cli.digest(data), cfg["sbomSha256"])
                cli.validate_bom(data, cfg)
                cfg["expected"][-1] += ".99"
                with self.assertRaisesRegex(cli.Failure, "incomplete_bom"):
                    cli.validate_bom(data, cfg)

    def test_invalid_evidence(self):
        self.cfg["build"]["commitSha"] = "a" * 40
        self.assertEqual(self.run_cli("prepare")["reason"], "source_mismatch")
        self.assertFalse((self.out / "build.json").exists())
        self.bom.unlink()
        self.out = self.root / "check"
        self.bom.symlink_to(Path("spring/bom.cdx.json").resolve())
        self.assertEqual(self.run_cli("validate")["reason"], "unsafe_path")

    def test_reuse_or_generate(self):
        original = self.bom.read_bytes()
        doc = json.loads(original)
        for version, expected in (("1.7", "ready"), ("1.5", "failed")):
            doc["specVersion"] = version
            self.bom.write_text(json.dumps(doc))
            self.cfg["sbomSha256"] = hashlib.sha256(self.bom.read_bytes()).hexdigest()
            self.out = self.root / version
            with patch("pointer.generate", side_effect=AssertionError):
                self.assertEqual(self.run_cli("prepare")["status"], expected)
        self.bom.unlink()
        del self.cfg["sbomSha256"]
        self.cfg["jar"] = "orders.jar"
        scanned = json.loads(original)
        boot = scanned["components"][0]
        nested = f"BOOT-INF/lib/spring-boot-{boot['version']}.jar"
        boot.update(group="org.springframework", purl=boot["purl"].replace(".boot/", "/") + "?type=jar",
                    properties=[{"name": "SrcFile", "value": "jar-deps/" + nested}])

        def package(version):
            library = io.BytesIO()
            with zipfile.ZipFile(library, "w") as lib:
                lib.writestr("META-INF/MANIFEST.MF", "Automatic-Module-Name: spring.boot\n"
                             f"Implementation-Version: {version}\n")
                lib.writestr("org/springframework/boot/SpringApplication.class", b"")
            with zipfile.ZipFile(self.bom.parent / "orders.jar", "w") as jar:
                jar.write("spring/pom.xml", "META-INF/maven/example/orders/pom.xml")
                jar.writestr(nested, library.getvalue())

        def cdxgen(command, **kwargs):
            self.assertNotIn("POINTER_ORDERS_TOKEN", kwargs["env"])
            if "--version" not in command:
                Path(command[command.index("-o") + 1]).write_bytes(cli.encode(scanned))
            banner = b"\033[1mCycloneDX Generator " + cli.CDXGEN.encode() + b"\033[0m\nRuntime: Node.js"
            return cli.subprocess.CompletedProcess(command, 0, stdout=banner)

        with patch.dict(os.environ, {"PATH": os.environ["PATH"]}, clear=True), \
             patch("pointer.subprocess.run", side_effect=cdxgen):
            self.out = self.root / "mismatch"
            package("0.0.0")
            self.assertEqual(self.run_cli("prepare")["reason"], "incomplete_bom")
            package(boot["version"])
            self.out = self.root / "generated"
            result = self.run_cli("prepare")
            self.assertEqual(result["status"], "ready")
            with self.assertRaisesRegex(cli.Failure, "digest_mismatch"):
                cli.attachments(self.cfg, self.out)
            os.environ["POINTER_GENERATED_SHA256"] = result["sbomSha256"]
            generated = json.loads(cli.attachments(self.cfg, self.out)[0])
            self.assertEqual(generated["components"][0]["purl"],
                             doc["components"][0]["purl"] + "?type=jar")

    @patch("pointer.HTTPSConnection")
    @patch("pointer.time.sleep")
    @patch.dict(os.environ, {"ORDERS_CD": "cd-test"})
    def test_report(self, sleep, connect):
        self.cfg.update(environment="prod", cdTokenEnv="ORDERS_CD")
        build = self.cfg["build"]
        build.update(artifactType="jar", artifactDigest=build.pop("imageDigest"))
        self.assertEqual(self.run_cli("prepare")["status"], "ready")
        member = {k: build[k] for k in ("buildId", "artifactType", "artifactDigest")}
        member["deployedAt"] = "2026-12-01T00:00:00Z"
        common = dict(environment="prod", observedAt="2026-12-01T00:01:00Z")
        path = self.out / "deployment.json"
        path.write_bytes(cli.encode(dict(common, **member, eventId="e", action="failed")))
        self.assertEqual(self.run_cli("event")["reason"], "invalid_report")
        connect.assert_not_called()
        conn = connect.return_value
        reply = conn.getresponse.return_value
        reply.status, reply.length = 200, 0
        reply.read.side_effect = [b"", b'{"id":4,"state":"partial"}', b'{"id":5,"state":"confirmed"}']
        for cmd, doc, expected in [
            ("event", dict(common, **member, eventId="e", action="rollback"), 4),
            ("snapshot", dict(common, snapshotId="s", complete=True, members=[dict(member, count=2)]), 5),
        ]:
            path.write_bytes(cli.encode(doc))
            self.assertEqual(self.run_cli(cmd)["reportId"], expected)
            conn.request.assert_called_with("POST", "/api/v1/services/1/deployments/" + cmd + "s",
                                            path.read_bytes(), {"Authorization": "Bearer cd-test",
                                                                "Content-Type": "application/json"})
        self.assertEqual(conn.request.call_args_list[0], conn.request.call_args_list[1])

    def test_attachment_replay_requires_trusted_digest_and_original_build(self):
        self.assertEqual(self.run_cli("prepare")["status"], "ready")
        data, info = cli.attachments(self.cfg, self.out)
        self.assertEqual(info["sbomSha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(info, json.loads((self.out / "build.json").read_bytes()))
        self.cfg["sbomSha256"] = "0" * 64
        with self.assertRaisesRegex(cli.Failure, "digest_mismatch"):
            cli.attachments(self.cfg, self.out)
        self.cfg["sbomSha256"] = info["sbomSha256"]
        info["buildId"] = "different"
        (self.out / "build.json").write_bytes(cli.encode(info))
        with self.assertRaisesRegex(cli.Failure, "source_mismatch"):
            cli.attachments(self.cfg, self.out)

    def test_delivery(self):
        self.assertEqual(self.run_cli("prepare")["status"], "ready")
        server = HTTPServer(("127.0.0.1", 0), Receiver)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.shutdown)
        server.calls = []
        accepted = {"jobId": 8, "buildName": "orders-42", "buildId": 2, "sbomId": 3}
        server.responses = [(0, {}), (429, {}), (202, accepted), (404, {}),
                            (200, {"jobId": 8, "status": "processing"}),
                            (200, {"jobId": 8, "status": "completed"})]
        with patch.dict(os.environ, {self.cfg["tokenEnv"]: "test-only"}), \
             patch("pointer.HTTPSConnection", side_effect=lambda host, timeout:
                   http.client.HTTPConnection(*server.server_address, timeout=timeout)), \
             patch("pointer.time.sleep"):
            result = self.run_cli("upload")
            self.assertEqual((result["status"], result["jobId"], result["retries"]), ("accepted", 8, 2))
            self.assertEqual(self.run_cli("poll", "8")["status"], "completed")
            self.assertEqual(len(server.calls), 6)
            base = "/api/v1/services/1/sboms/ingest"
            for path, headers, body in server.calls[:3]:
                self.assertEqual(path, base)
                self.assertEqual(headers["Authorization"], "Bearer test-only")
                self.assertEqual(headers["Idempotency-Key"], server.calls[0][1]["Idempotency-Key"])
                self.assertEqual(body, server.calls[0][2])
                self.assertIn(self.bom.read_bytes(), body)
            self.assertTrue(all(p == base + "/jobs/8" for p, _, _ in server.calls[3:]))
            server.responses = [(202, accepted), (200, {"jobId": 8, "status": "failed", "errorCode": "test-only"})]
            self.assertEqual(self.run_cli("upload")["status"], "failed")
            self.assertEqual(server.calls[6][2], server.calls[0][2])
            server.responses = [(202, accepted), (200, {"jobId": 8, "status": "processing"})]
            pending = self.run_cli("upload", "--timeout", "1")
            self.assertEqual((pending["reason"], pending["jobId"], pending["status"]),
                             ("timeout", 8, "processing"))
            server.responses = [(503, {})] * 4
            self.assertEqual(self.run_cli("upload")["retries"], 3)
            for code in (401, 403, 409, 307):
                server.responses = [(code, {"error": "test-only"})]
                self.assertEqual(self.run_cli("upload")["reason"], f"http_{code}")
                self.assertNotIn("test-only", (self.out / "result.json").read_text())
            self.bom.unlink()
            (self.out / "bom.cdx.json").write_bytes(b"{}")
            self.assertEqual(self.run_cli("upload")["reason"], "digest_mismatch")
