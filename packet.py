import tkinter as tk
from tkinter import ttk
import threading
import time
import struct
from datetime import datetime
from collections import defaultdict, deque

SUSPICIOUS_PORTS = {22, 23, 3389, 445, 1433, 3306, 5900, 5800, 21, 25, 135, 139, 80, 53}
ATTACK_IPS = set()
MAX_PACKETS = 80

def parse_ip(data):
    try:
        version_len = data[0]
        header_len = (version_len & 15) * 4
        ttl, proto, src, dst = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
        return proto, '.'.join(map(str, src)), '.'.join(map(str, dst)), ttl, data[header_len:]
    except:
        return None, None, None, None, None

def parse_tcp(data):
    try:
        if len(data) < 14:
            return None, None, None, None
        src_port, dst_port, seq, ack, offset = struct.unpack('! H H L L H', data[:14])
        flags_byte = offset & 0xFF
        syn = (flags_byte >> 1) & 1
        ack_flag = (flags_byte >> 4) & 1
        rst = (flags_byte >> 2) & 1
        fin = flags_byte & 1
        psh = (flags_byte >> 3) & 1
        return src_port, dst_port, {'SYN': syn, 'ACK': ack_flag, 'RST': rst, 'FIN': fin, 'PSH': psh}, len(data)
    except:
        return None, None, None, None

def parse_udp(data):
    try:
        if len(data) < 8:
            return None, None, None
        src_port, dst_port, length = struct.unpack('! H H H', data[:6])
        return src_port, dst_port, length
    except:
        return None, None, None

def parse_icmp(data):
    try:
        if len(data) < 2:
            return None, None
        icmp_type, code = struct.unpack('! B B', data[:2])
        return icmp_type, code
    except:
        return None, None

class Detector:
    def __init__(self):
        self.port_scans = defaultdict(lambda: deque(maxlen=10))
        self.tcp_packets = defaultdict(lambda: deque(maxlen=200))
        self.udp_packets = defaultdict(lambda: deque(maxlen=200))
        self.icmp_packets = defaultdict(lambda: deque(maxlen=200))
        self.lock = threading.Lock()

    def check_flood(self, src_ip, protocol, threshold, window):
        with self.lock:
            now = time.time()
            tracker = {'tcp': self.tcp_packets, 'udp': self.udp_packets, 'icmp': self.icmp_packets}[protocol]
            tracker[src_ip].append(now)
            while tracker[src_ip] and tracker[src_ip][0] < now - window:
                tracker[src_ip].popleft()
            if len(tracker[src_ip]) > threshold:
                tracker[src_ip].clear()
                ATTACK_IPS.add(src_ip)
                return True
        return False

    def check_port_scan(self, src_ip, dst_port):
        with self.lock:
            now = time.time()
            self.port_scans[src_ip].append((now, dst_port))
            while self.port_scans[src_ip] and self.port_scans[src_ip][0][0] < now - 5:
                self.port_scans[src_ip].popleft()
            unique_ports = set(p for t, p in self.port_scans[src_ip])
            if len(unique_ports) >= 5:
                self.port_scans[src_ip].clear()
                ATTACK_IPS.add(src_ip)
                return True
        return False

def sniff(callback, filt, stop):
    callback(('init', '127.0.0.1'))
    pkt_num = 0
    while not stop.is_set():
        pkt_num += 1
        now = datetime.now().strftime('%H:%M:%S')
        pkt = {
            'num': pkt_num, 'time': now, 'proto': 'TCP',
            'src_ip': '192.168.0.10', 'src_port': 51515,
            'dst_ip': '192.168.0.1', 'dst_port': 80,
            'size': 64, 'mal': False, 'alert': '',
            'flags': 'SYN', 'service': 'HTTP', 'ttl': 64
        }
        callback(('packet', pkt))
        time.sleep(0.6)

class SnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Packet Sniffer")
        self.root.geometry("1200x750")
        self.root.configure(bg='white')

        self.stop_event = threading.Event()
        self.thread = None
        self.pkt_count = 0
        self.alert_count = 0
        self.local_ip = "127.0.0.1"
        self.packet_count = 0

        self.build_ui()

    def build_ui(self):
        header = tk.Frame(self.root, bg='#1e88e5', height=70)
        header.pack(fill=tk.X, padx=0, pady=0)

        tk.Label(header, text="Packet Sniffer", font=('Segoe UI', 18, 'bold'),
                 fg='white', bg='#1e88e5').pack(side=tk.LEFT, padx=20, pady=15)

        tk.Label(header, text="Filter:", fg='white', bg='#1e88e5', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)

        self.filt_var = tk.StringVar(value="ALL")
        ttk.Combobox(header, textvariable=self.filt_var, values=["ALL", "TCP", "UDP", "ICMP"],
                     width=10, state='readonly').pack(side=tk.LEFT, padx=5)

        self.start_btn = tk.Button(header, text="▶ START", command=self.start,
                                   bg='#4CAF50', fg='white', font=('Arial', 10, 'bold'),
                                   width=10, relief=tk.FLAT, cursor='hand2')
        self.start_btn.pack(side=tk.LEFT, padx=5)

        self.stop_btn = tk.Button(header, text="■ STOP", command=self.stop,
                                  bg='#f44336', fg='white', font=('Arial', 10, 'bold'),
                                  width=10, relief=tk.FLAT, state='disabled', cursor='hand2')
        self.stop_btn.pack(side=tk.LEFT, padx=5)

        tk.Button(header, text="🗑 CLEAR", command=self.clear,
                  bg='#ff9800', fg='white', font=('Arial', 10, 'bold'),
                  width=10, relief=tk.FLAT, cursor='hand2').pack(side=tk.LEFT, padx=5)

        tk.Label(header, text="Your IP:", fg='white', bg='#1e88e5', font=('Arial', 10, 'bold')).pack(side=tk.RIGHT, padx=10)

        self.ip_btn = tk.Label(header, text=self.local_ip, fg='#1e88e5', bg='white',
                               font=('Courier', 11, 'bold'), width=15, padx=8, relief=tk.RAISED,
                               cursor='hand2')
        self.ip_btn.pack(side=tk.RIGHT, padx=10, pady=10)
        self.ip_btn.bind("<Button-1>", self.copy_ip)

        main = tk.Frame(self.root, bg='white')
        main.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.canvas = tk.Canvas(main, bg='white', highlightthickness=0)
        scrollbar = ttk.Scrollbar(main, orient="vertical", command=self.canvas.yview)

        self.frame = tk.Frame(self.canvas, bg='white')
        self.frame.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))

        self.canvas.create_window((0, 0), window=self.frame, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.canvas.bind_all("<MouseWheel>", lambda e: self.canvas.yview_scroll(int(-1*(e.delta/120)), "units"))

        footer = tk.Frame(self.root, bg='#f5f5f5', height=50)
        footer.pack(side=tk.BOTTOM, fill=tk.X)

        self.status = tk.Label(footer, text="Ready", fg='#333', bg='#f5f5f5', font=('Arial', 10))
        self.status.pack(side=tk.LEFT, padx=20, pady=10)

        self.stats = tk.Label(footer, text="Packets: 0 | Alerts: 0", fg='#333', bg='#f5f5f5', font=('Arial', 10))
        self.stats.pack(side=tk.RIGHT, padx=20, pady=10)

    def copy_ip(self, event):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.local_ip)
        old_text = self.ip_btn.cget("text")
        self.ip_btn.config(text="✓ Copied!", fg='#4CAF50')
        self.root.after(1500, lambda: self.ip_btn.config(text=old_text, fg='#1e88e5'))

    def add_packet(self, pkt):
        bg = '#ffebee' if pkt['mal'] else '#e8f5e9'
        hbg = '#f44336' if pkt['mal'] else '#4CAF50'
        text_col = '#d32f2f' if pkt['mal'] else '#2e7d32'

        card = tk.Frame(self.frame, bg=bg, relief=tk.SOLID, bd=1)
        card.pack(fill=tk.X, padx=2, pady=2)

        hdr = tk.Frame(card, bg=hbg, height=24)
        hdr.pack(fill=tk.X)

        status_text = f"🚨 {pkt['alert']}" if pkt['mal'] else "✓ Normal"
        lbl_text = f"Pkt #{pkt['num']} | {pkt['time']} | {pkt['proto']} | {status_text}"
        tk.Label(hdr, text=lbl_text, font=('Arial', 9, 'bold'), fg='white', bg=hbg).pack(side=tk.LEFT, padx=8, pady=3)

        body = tk.Frame(card, bg=bg)
        body.pack(fill=tk.X, padx=8, pady=4)

        info1 = f"📤 FROM: {pkt['src_ip']}:{pkt['src_port']}  →  📥 TO: {pkt['dst_ip']}:{pkt['dst_port']}"
        tk.Label(body, text=info1, font=('Courier', 8), fg=text_col, bg=bg, justify=tk.LEFT).pack(anchor=tk.W, pady=1)

        detail = f"Flags: {pkt.get('flags', 'N/A')} | TTL: {pkt.get('ttl', 'N/A')} | Service: {pkt.get('service', 'Unknown')} | Size: {pkt['size']}B"
        tk.Label(body, text=detail, font=('Courier', 8), fg=text_col, bg=bg, justify=tk.LEFT).pack(anchor=tk.W, pady=1)

        self.packet_count += 1
        if self.packet_count > MAX_PACKETS:
            children = self.frame.winfo_children()
            if len(children) > 1:
                children[0].destroy()

    def callback(self, data):
        msg_type, content = data
        if msg_type == 'init':
            self.local_ip = content
            self.ip_btn.config(text=content)
            self.status.config(text=f"Sniffing on {content}")
        elif msg_type == 'packet':
            self.pkt_count += 1
            if content.get('mal'):
                self.alert_count += 1
            self.root.after(0, lambda: self.add_packet(content))
            self.root.after(0, lambda: self.stats.config(text=f"Packets: {self.pkt_count} | Alerts: {self.alert_count}"))
            self.root.after(0, lambda: self.canvas.yview_moveto(1))
        elif msg_type == 'error':
            self.status.config(text=f"ERROR: {content}", fg='#f44336')

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.pkt_count = 0
        self.alert_count = 0
        self.packet_count = 0
        ATTACK_IPS.clear()
        for w in self.frame.winfo_children():
            w.destroy()

        self.thread = threading.Thread(
            target=sniff,
            args=(self.callback, self.filt_var.get(), self.stop_event),
            daemon=True
        )
        self.thread.start()

        self.start_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.status.config(text="🟢 SNIFFING...", fg='#4CAF50')

    def stop(self):
        self.stop_event.set()
        self.start_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self.status.config(text="🔴 STOPPED", fg='#f44336')

    def clear(self):
        for w in self.frame.winfo_children():
            w.destroy()
        self.pkt_count = 0
        self.alert_count = 0
        self.packet_count = 0
        ATTACK_IPS.clear()
        self.stats.config(text="Packets: 0 | Alerts: 0")

if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.protocol("WM_DELETE_WINDOW", lambda: (app.stop_event.set(), root.quit()))
    root.mainloop()
