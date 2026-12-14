"""Loopback regression for the packaged Windows executable. Requires JDK 11+."""
import argparse
import csv
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sysconfig
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor


SUITES = ("xc012", "x16", "x0a")
SERVER = """
import javax.net.ssl.*;
import java.net.*;
import java.io.*;
import java.security.*;
import java.util.*;
class TestServer {
    // A loopback fixture for the original false positive. It never completes a handshake.
    static void incomplete(Socket socket) throws IOException {
        try (Socket s = socket) {
            s.setSoTimeout(1200);
            DataInputStream in = new DataInputStream(s.getInputStream());
            if (in.readUnsignedByte() != 22) return;
            in.readUnsignedShort();
            byte[] hello = new byte[in.readUnsignedShort()];
            in.readFully(hello);
            if (hello.length < 42 || hello[0] != 1 || hello[4] != 3 || hello[5] != 3) return;
            int pos = 39 + (hello[38] & 255);
            if (pos + 2 > hello.length) return;
            int count = ((hello[pos] & 255) << 8) | (hello[pos + 1] & 255);
            pos += 2;
            int selected = 0;
            for (int i = pos; i + 1 < Math.min(pos + count, hello.length); i += 2) {
                int id = ((hello[i] & 255) << 8) | (hello[i + 1] & 255);
                if (id == 0xc012 || id == 0x000a) { selected = id; break; }
            }
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            if (selected != 0) {
                out.write(new byte[] {22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3});
                out.write(new byte[32]); out.writeByte(0); out.writeShort(selected); out.writeByte(0);
            }
            if (selected != 0xc012) out.write(new byte[] {21, 3, 3, 0, 2, 2, 40});
            out.flush();
        }
    }

    public static void main(String[] args) throws Exception {
        if (args[1].equals("incomplete")) {
            try (ServerSocket srv = new ServerSocket(0, 30, InetAddress.getByName("127.0.0.1"))) {
                System.out.println(srv.getLocalPort());
                System.out.flush();
                while (true) {
                    try { incomplete(srv.accept()); } catch (IOException ignored) {}
                }
            }
        }
        StringJoiner rules = new StringJoiner(", ");
        for (String v : Security.getProperty("jdk.tls.disabledAlgorithms").split(",")) {
            if (!Arrays.asList("3DES_EDE_CBC", "TLS_RSA_*").contains(v.trim())) rules.add(v.trim());
        }
        Security.setProperty("jdk.tls.disabledAlgorithms", rules.toString());
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(args[0])) { store.load(in, "changeit".toCharArray()); }
        KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(store, "changeit".toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(km.getKeyManagers(), null, null);
        try (SSLServerSocket srv = (SSLServerSocket)ctx.getServerSocketFactory()
                .createServerSocket(0, 30, InetAddress.getByName("127.0.0.1"))) {
            String[] enabled = Arrays.stream(srv.getSupportedCipherSuites())
                .filter(v -> v.equals("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
                    || (args[1].equals("compare") && v.equals("TLS_AES_128_GCM_SHA256"))
                    || (!args[1].equals("aes") && v.endsWith("_WITH_3DES_EDE_CBC_SHA") && v.contains("RSA")))
                .toArray(String[]::new);
            srv.setEnabledCipherSuites(enabled);
            srv.setEnabledProtocols(args[1].equals("compare") ? new String[]{"TLSv1.2", "TLSv1.3"} : new String[]{"TLSv1.2"});
            System.out.println(srv.getLocalPort());
            System.out.flush();
            while (true) {
                SSLSocket s = (SSLSocket)srv.accept();
                Thread worker = new Thread(() -> {
                    try (SSLSocket connection = s) {
                        connection.setSoTimeout(1200);
                        connection.startHandshake();
                        if (args[1].equals("compare")) {
                            BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream(), "US-ASCII"));
                            if ("HEAD / HTTP/1.1".equals(reader.readLine())) {
                                connection.getOutputStream().write("HTTP/1.1 403 Forbidden\\r\\nContent-Length: 0\\r\\n\\r\\n".getBytes("US-ASCII"));
                                connection.getOutputStream().flush();
                            }
                        }
                    } catch (IOException ignored) {}
                });
                worker.setDaemon(true);
                worker.start();
            }
        }
    }
}
"""


def run_scan(exe, jdk, folder, mode, sni, flags, verifier=None):
    java = str(jdk / "bin/java.exe")
    env = dict(os.environ, JAVA_HOME=str(jdk), SSL_CERT_FILE=str(folder / "cert.pem"),
               JAVA_TOOL_OPTIONS='-Djavax.net.ssl.trustStore="%s" -Djavax.net.ssl.trustStorePassword=changeit'
                                 % (folder / "trust.p12"))
    if verifier:
        env["TESTSSL_JAVA"] = verifier
    else:
        env.pop("TESTSSL_JAVA", None)
    server = subprocess.Popen([java, "-cp", str(folder), "TestServer", str(folder / "server.p12"), mode],
                              stdout=subprocess.PIPE, text=True)
    try:
        port = int(server.stdout.readline())
        args = [str(exe), *flags, "--ip", "127.0.0.1", "--sni", sni,
                "--connect-timeout", "2", "--read-timeout", "2", "--jsonfile", str(folder / "out.json"),
                "https://localhost:%d" % port]
        if "--compare-ciphers" not in flags:
            args.extend(["--color", "0", "--csvfile", str(folder / "out.csv"), "--htmlfile", str(folder / "out.html")])
        (folder / "out.json").unlink(missing_ok=True)
        # Full enumeration also measures the RSA and ECDSA profiles and can start multiple JVMs.
        timeout = 480 if any(flag in flags for flag in ("-P", "-E", "-e")) else 150
        run = subprocess.run(args, env=env, capture_output=True, timeout=timeout)
        output = (run.stdout + run.stderr).decode(errors="replace")
        assert run.returncode == 0, output
        entries = json.loads((folder / "out.json").read_text(encoding="utf-8-sig"))
        if "--compare-ciphers" in flags:
            return output, {row["id"]: row for row in entries["results"]}, [], ""
        with (folder / "out.csv").open(encoding="utf-8-sig", newline="") as file:
            csv_rows = list(csv.DictReader(file))
        html = (folder / "out.html").read_text(encoding="utf-8-sig")
        return output, {row["id"]: row["finding"] for row in entries}, csv_rows, html
    finally:
        server.terminate()
        server.wait(timeout=5)
        server.stdout.close()


def test_dual_certificate(exe):
    # OpenSSL retains separate RSA and EC credentials on the same listener.
    certs = Path(sysconfig.get_path("stdlib")) / "test" / "certdata"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
    context.set_ciphersuites("TLS_AES_128_GCM_SHA256")
    context.load_cert_chain(certs / "keycert.pem")
    context.load_cert_chain(certs / "keycertecc.pem")

    def handle(raw):
        try:
            raw.settimeout(2)
            with context.wrap_socket(raw, server_side=True) as tls:
                if tls.recv(2048).startswith(b"HEAD / HTTP/1.1"):
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
        finally:
            raw.close()

    with tempfile.TemporaryDirectory() as temp, socket.socket() as listener, ThreadPoolExecutor(8) as workers:
        folder = Path(temp)
        candidates = folder / "ids"
        candidates.write_text("1.2 0xc02f check\n1.2 0xc02b check\n1.3 0x1301 check\n"
                              "1.2 0xc086 optional-provider\n")
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(.2)
        stop = threading.Event()

        def accept():
            while not stop.is_set():
                try:
                    raw, _ = listener.accept()
                except TimeoutError:
                    continue
                workers.submit(handle, raw)

        thread = threading.Thread(target=accept)
        thread.start()
        try:
            path = folder / "checks.json"
            run = subprocess.run([str(exe), "--compare-ciphers", str(candidates), "--jsonfile", str(path), "--ip",
                                  "127.0.0.1", "https://localhost:%d" % listener.getsockname()[1]],
                                 capture_output=True, timeout=90)
            assert run.returncode == 0, run.stderr
            rows = {row["id"]: row["profiles"] for row in json.loads(path.read_text(encoding="utf8"))["results"]}
            for ident, family, key in (("0xc02f", "RSA", "RSA"), ("0xc02b", "ECDSA", "EC"),
                                       ("0x1301", "RSA", "RSA"), ("0x1301", "ECDSA", "EC")):
                observed = rows[ident][family]
                assert observed["http"] == "200" and observed["negotiated_id"] == ident, observed
                assert observed["certificate_key"] == key and observed["server_signature"].lower().startswith(family.lower()), observed
            assert rows["0x1301"]["RSA"]["fingerprint"] != rows["0x1301"]["ECDSA"]["fingerprint"]
            for result in rows["0xc086"].values():
                if "BCJSSE: TlsFatalAlert" in result["detail"]:
                    assert result["backend"] == "BCJSSE" and result["status"] == "TLS ALERT", result
            print("PASS: one IP, port and SNI, two leaf keys, explicit server signatures and HTTP 200 in TLS 1.2/1.3", flush=True)
        finally:
            stop.set()
            thread.join()


def test(exe, jdk):
    test_dual_certificate(exe)
    with tempfile.TemporaryDirectory(prefix="testssl-accuracy-") as temp:
        folder = Path(temp)
        (folder / "TestServer.java").write_text(SERVER)
        subprocess.run([str(jdk / "bin/javac.exe"), str(folder / "TestServer.java")], check=True)
        keytool = str(jdk / "bin/keytool.exe")
        commands = [
            ["-genkeypair", "-alias", "test", "-keystore", "server.p12", "-keyalg", "RSA", "-keysize", "2048",
             "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-validity", "2"],
            ["-exportcert", "-alias", "test", "-keystore", "server.p12", "-file", "cert.der"],
            ["-exportcert", "-rfc", "-alias", "test", "-keystore", "server.p12", "-file", "cert.pem"],
            ["-importcert", "-noprompt", "-alias", "test", "-keystore", "trust.p12", "-file", "cert.der"],
        ]
        for command in commands:
            subprocess.run([keytool, *command, "-storepass", "changeit", "-storetype", "PKCS12"],
                           cwd=temp, check=True, capture_output=True)
        flags = ["-P", "-E", "-e", "-s", "-W"]
        output, rows, csv_rows, html = run_scan(exe, jdk, folder, "3des", "localhost", flags)
        for code in SUITES:
            key = "cipher-tls1_2_" + code
            assert "TLS OK" in rows[key], rows[key]
            assert "127.0.0.1:" in rows[key] and "SNI localhost" in rows[key]
            assert "TLS OK" in rows["cipher_" + code], rows["cipher_" + code]
            assert any(row["id"] == key and "TLS OK" in row["finding"] for row in csv_rows)
            assert code in rows["cipherorder_TLSv1.2"] and code in rows["cipherlist_3DES"]
        assert "[TLS OK]" in output and "certificate SHA-256" in html
        assert "SELECTED ONLY" not in output and "SSLHandshakeException" not in output
        assert "handshake confirmed" in rows["SWEET32"]
        print("PASS: all three 3DES suites completed verified handshakes; text, JSON, CSV and HTML agree", flush=True)
        _, rows, _, _ = run_scan(exe, jdk, folder, "3des", "wrong.invalid", ["-W"])
        assert all("TLS OK*" in item for item in rows["SWEET32"].split(" | ")[1:]), rows["SWEET32"]
        assert len(rows["SWEET32"].split(" | ")) == 4 and "peer identity unverified" in rows["SWEET32"], rows["SWEET32"]
        print("PASS: handshake completion and wrong certificate identity distinguished in standalone -W", flush=True)
        _, rows, _, _ = run_scan(exe, jdk, folder, "aes", "localhost", ["-E", "-W"])
        assert all("cipher-tls1_2_" + code not in rows for code in SUITES)
        assert "No 64-bit block cipher observed" in rows["SWEET32"]
        print("PASS: no 3DES findings on AES-only server", flush=True)
        _, rows, _, _ = run_scan(exe, jdk, folder, "3des", "localhost", ["-E"], verifier=str(folder / "absent.exe"))
        assert all("NO CLIENT" in rows["cipher-tls1_2_" + code] for code in SUITES)
        print("PASS: unavailable verifier preserves all three raw selections as unconfirmed", flush=True)
        _, rows, _, _ = run_scan(exe, jdk, folder, "incomplete", "localhost", ["-P", "-E", "-W"])
        for code, reason in (("xc012", "closed"), ("x0a", "TLS alert (2, 40)")):
            finding = rows["cipher-tls1_2_" + code]
            assert "TLS OK" not in finding and reason in finding, finding
        assert "TLS OK" not in rows["SWEET32"] and "handshake incomplete" in rows["cipher_negotiated"]
        print("PASS: ServerHello followed by EOF or fatal alert never becomes a confirmed handshake", flush=True)
        candidates = folder / "compare.ciphers"
        candidates.write_text("1.2 0xc02f testssl\n1.2 0xc02b SSL-Labs\n1.2 0x000a testssl\n"
                              "1.3 0x1301 both\n1.3 0x1302 both\n")
        _, rows, _, _ = run_scan(exe, jdk, folder, "compare", "localhost", ["--compare-ciphers", str(candidates)])
        for code in ("0xc02f", "0x000a", "0x1301"):
            assert (rows[code]["status"], rows[code]["http"]) == ("TLS OK", "403"), rows[code]
            assert len(rows[code]["fingerprint"]) == 64
        for code in ("0xc02b", "0x1302"):
            assert rows[code]["status"] != "TLS OK" and rows[code]["http"] == "-", rows[code]
        print("PASS: exact TLS 1.2 and 1.3 pins, source-only suites, HTTPS HEAD and 403 responses", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--jdk", type=Path, required=True)
    args = parser.parse_args()
    test(args.exe.resolve(), args.jdk.resolve())
