"""Console / file output (colors, JSON, CSV, log)."""
import csv
import json
import os
import re
import sys

SEVERITIES = ["DEBUG", "INFO", "OK", "LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"]

_C = {
    "reset": "\033[m", "bold": "\033[1m", "underline": "\033[4m", "grey": "\033[90m",
    "OK": "\033[1;32m", "OKlight": "\033[32m", "LOW": "\033[1;33m", "MEDIUM": "\033[33m",
    "HIGH": "\033[1;31m", "CRITICAL": "\033[1;37;41m", "WARN": "\033[35m", "INFO": "",
    "cyan": "\033[36m", "blue": "\033[1;34m",
}

_ANSI_RX = re.compile(r"\033\[[0-9;]*m")


def enable_windows_ansi():
    if os.name != "nt":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k32.GetConsoleMode(h, ctypes.byref(mode)):
            k32.SetConsoleMode(h, mode.value | 0x0004)
            return True
    except Exception:
        pass
    return False


class Output:
    def __init__(self, color=True, quiet=False, wide=False, logfile=None):
        self.color = color
        self.quiet = quiet
        self.wide = wide
        self.findings = []
        self.cur_ip = ""
        self.cur_port = ""
        self.cur_host = ""
        self.log = open(logfile, "w", encoding="utf-8") if logfile else None
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    # -------------------------------------------------------------- low level
    def c(self, text, style):
        if not self.color or not style or style not in _C or not _C[style]:
            return text
        return f"{_C[style]}{text}{_C['reset']}"

    def write(self, text="", end="\n"):
        if not self.color:
            text = _ANSI_RX.sub("", text)
        sys.stdout.write(text + end)
        sys.stdout.flush()
        if self.log:
            self.log.write(_ANSI_RX.sub("", text) + end)

    # -------------------------------------------------------------- semantics
    def header(self, text):
        self.write()
        self.write(" " + self.c(text, "underline"))
        self.write()

    def label(self, text, width=32):
        return " " + self.c(text.ljust(width - 1), "bold")

    def result(self, label, value, severity="INFO", id_=None, cve="", width=32, finding=None):
        """Print a labelled result line and record finding."""
        styled = self.c(value, severity) if severity not in ("INFO", "DEBUG") else value
        self.write(self.label(label, width) + styled)
        self.add(id_ or _to_id(label), severity, finding if finding is not None else value, cve)

    def cont(self, value, severity="INFO", width=32):
        """Continuation line (aligned with values)."""
        styled = self.c(value, severity) if severity not in ("INFO", "DEBUG") else value
        self.write(" " * width + styled)

    def add(self, id_, severity, finding, cve=""):
        self.findings.append({
            "id": id_, "ip": f"{self.cur_host}/{self.cur_ip}", "port": str(self.cur_port),
            "severity": severity, "cve": cve, "finding": _ANSI_RX.sub("", str(finding)),
        })

    def warn(self, text):
        self.write(" " + self.c(text, "WARN"))

    def info(self, text):
        self.write(" " + text)

    # -------------------------------------------------------------- files
    def save_json(self, path, pretty=True):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.findings, fh, indent=2 if pretty else None, ensure_ascii=False)

    def save_csv(self, path):
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, quoting=csv.QUOTE_ALL)
            w.writerow(["id", "fqdn/ip", "port", "severity", "finding", "cve"])
            for f in self.findings:
                w.writerow([f["id"], f["ip"], f["port"], f["severity"], f["finding"], f["cve"]])

    def save_html(self, path, title="testssl.py report"):
        import html
        rows = []
        colors = {"OK": "#2a2", "LOW": "#b80", "MEDIUM": "#d60", "HIGH": "#d22",
                  "CRITICAL": "#fff;background:#c00", "WARN": "#a3a"}
        for f in self.findings:
            col = colors.get(f["severity"], "inherit")
            rows.append(
                f"<tr><td>{html.escape(f['id'])}</td><td>{html.escape(f['ip'])}:{f['port']}</td>"
                f"<td style='color:{col};font-weight:bold'>{f['severity']}</td>"
                f"<td>{html.escape(f['finding'])}</td><td>{html.escape(f['cve'])}</td></tr>")
        doc = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>%s</title>"
               "<style>body{font-family:Consolas,monospace;font-size:13px}table{border-collapse:collapse}"
               "td,th{border:1px solid #ccc;padding:3px 6px;text-align:left;vertical-align:top}"
               "th{background:#eee}</style></head><body><h2>%s</h2><table><tr><th>id</th><th>target</th>"
               "<th>severity</th><th>finding</th><th>cve</th></tr>%s</table></body></html>"
               % (html.escape(title), html.escape(title), "".join(rows)))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(doc)

    def close(self):
        if self.log:
            self.log.close()


def _to_id(label):
    return re.sub(r"[^A-Za-z0-9_]+", "_", label.strip()).strip("_")
