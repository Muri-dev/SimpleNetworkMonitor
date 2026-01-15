import socket
import threading
import subprocess
import platform
import tkinter as tk
from tkinter import ttk
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

# ---------------- CONFIG ---------------- #

PORTS = {
    21: ("FTP", "MEDIUM"),
    22: ("SSH", "LOW"),
    23: ("TELNET", "HIGH"),
    25: ("SMTP", "MEDIUM"),
    53: ("DNS", "LOW"),
    80: ("HTTP", "MEDIUM"),
    110: ("POP3", "MEDIUM"),
    143: ("IMAP", "MEDIUM"),
    443: ("HTTPS", "LOW"),
    445: ("SMB", "HIGH"),
    8080: ("HTTP-ALT", "MEDIUM"),
}

TIMEOUT = 0.5
scan_results = []

# ---------------- PDF EXPORT ---------------- #

def export_to_pdf(target_ip, results):
    filename = f"scan_report_{target_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

    doc = SimpleDocTemplate(filename, pagesize=A4)
    styles = getSampleStyleSheet()
    content = []

    content.append(Paragraph("<b>Network Security Scan Report</b>", styles["Title"]))
    content.append(Spacer(1, 12))
    content.append(Paragraph(f"<b>Target IP:</b> {target_ip}", styles["Normal"]))
    content.append(Paragraph(f"<b>Scan Date:</b> {datetime.now()}", styles["Normal"]))
    content.append(Spacer(1, 12))

    content.append(Paragraph("<b>Open Ports Detected:</b>", styles["Heading2"]))
    content.append(Spacer(1, 8))

    if not results:
        content.append(Paragraph("No open ports detected.", styles["Normal"]))
    else:
        for r in results:
            content.append(Paragraph(r, styles["Normal"]))
            content.append(Spacer(1, 4))

    content.append(Spacer(1, 12))
    content.append(Paragraph("<b>Security Recommendations:</b>", styles["Heading2"]))

    for r in results:
        if "HIGH" in r:
            content.append(Paragraph("• HIGH risk service detected. Immediate hardening recommended.", styles["Normal"]))
        elif "MEDIUM" in r:
            content.append(Paragraph("• Review exposed services and enforce encryption.", styles["Normal"]))
        elif "LOW" in r:
            content.append(Paragraph("• Ensure firewall restrictions are applied.", styles["Normal"]))

    doc.build(content)
    return filename

# ---------------- NETWORK FUNCTIONS ---------------- #

def ping_host(host):
    param = "-n" if platform.system().lower() == "windows" else "-c"
    command = ["ping", param, "1", host]
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL).returncode == 0
    except:
        return False

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        if sock.connect_ex((ip, port)) == 0:
            service, risk = PORTS[port]
            result = f"[OPEN] Port {port} ({service}) | Risk: {risk}"
            scan_results.append(result)
            output_text.insert(tk.END, result + "\n")
        sock.close()
    except:
        pass

def start_scan():
    target = ip_entry.get().strip()
    if not target:
        return

    scan_results.clear()
    output_text.delete(1.0, tk.END)
    status_var.set("Scanning...")

    output_text.insert(tk.END, f"Scan started at {datetime.now()}\n\n")

    if ping_host(target):
        output_text.insert(tk.END, "[+] Host is ONLINE (ICMP responded)\n\n")
    else:
        output_text.insert(tk.END, "[!] ICMP blocked or filtered – continuing scan\n\n")

    output_text.insert(tk.END, "[ Port Scan Results ]\n")

    threads = []
    for port in PORTS:
        t = threading.Thread(target=scan_port, args=(target, port))
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    if scan_results:
        output_text.insert(tk.END, "\n⚠️ Security Notice:\n")
        for r in scan_results:
            output_text.insert(tk.END, f"- {r.split('|')[0]} may require hardening\n")
    else:
        output_text.insert(tk.END, "\n[✓] No common open ports detected\n")

    status_var.set("Scan complete")

def threaded_scan():
    threading.Thread(target=start_scan, daemon=True).start()

def save_pdf():
    target = ip_entry.get().strip()
    if not target:
        return
    filename = export_to_pdf(target, scan_results)
    output_text.insert(tk.END, f"\n[+] PDF report saved as: {filename}\n")

# ---------------- GUI ---------------- #

root = tk.Tk()
root.title("Network Security Scanner")
root.geometry("820x560")
root.resizable(False, False)

style = ttk.Style()
style.theme_use("clam")

# Header
header = ttk.Label(root, text="Network Security Scanner", font=("Segoe UI", 18, "bold"))
header.pack(pady=10)

# Card Frame
card = ttk.Frame(root, padding=15)
card.pack(fill="x", padx=20)

ttk.Label(card, text="Target IP Address:").grid(row=0, column=0, sticky="w")
ip_entry = ttk.Entry(card, width=30)
ip_entry.grid(row=0, column=1, padx=10)

ttk.Button(card, text="Start Scan", command=threaded_scan).grid(row=0, column=2, padx=5)
ttk.Button(card, text="Export PDF", command=save_pdf).grid(row=0, column=3, padx=5)

# Output Frame
output_frame = ttk.Frame(root)
output_frame.pack(fill="both", expand=True, padx=20, pady=10)

output_text = tk.Text(output_frame, wrap="word", font=("Consolas", 10))
scrollbar = ttk.Scrollbar(output_frame, orient="vertical", command=output_text.yview)
output_text.configure(yscrollcommand=scrollbar.set)

output_text.pack(side="left", fill="both", expand=True)
scrollbar.pack(side="right", fill="y")

# Status Bar
status_var = tk.StringVar(value="Ready")
status_bar = ttk.Label(root, textvariable=status_var, relief="sunken", anchor="w")
status_bar.pack(fill="x", side="bottom")

root.mainloop()
