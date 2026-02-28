
import tkinter as tk
from tkinter import ttk
import threading
import socket
import struct
import time
from datetime import datetime
from collections import defaultdict, deque


SUSPICIOUS_PORTS = {22, 23, 3389, 445, 1433, 3306, 5900, 5800, 21, 25, 135, 139, 80, 53}
ATTACK_IPS = set()
MAX_PACKETS = 80


def parse_ip(data):
    """Parse IP header"""
    try:
        version_len = data[0]
        header_len = (version_len & 15) * 4
        ttl, proto, src, dst = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
        return proto, '.'.join(map(str, src)), '.'.join(map(str, dst)), ttl, data[header_len:]
    except:
        return None, None, None, None, None

def parse_tcp(data):
    """Parse TCP header"""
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
    """Parse UDP header"""
    try:
        if len(data) < 8:
            return None, None, None
        src_port, dst_port, length = struct.unpack('! H H H', data[:6])
        return src_port, dst_port, length
    except:
        return None, None, None

def parse_icmp(data):
    """Parse ICMP header"""
    try:
        if len(data) < 2:
            return None, None
        icmp_type, code = struct.unpack('! B B', data[:2])
        icmp_names = {0: 'Echo Reply', 8: 'Echo Request', 11: 'Time Exceeded', 3: 'Destination Unreachable'}
        return icmp_type, code
    except:
        return None, None


class Detector:
    """Detects network attacks"""
    
    def __init__(self):
        self.port_scans = defaultdict(lambda: deque(maxlen=10))
        self.tcp_packets = defaultdict(lambda: deque(maxlen=200))
        self.udp_packets = defaultdict(lambda: deque(maxlen=200))
        self.icmp_packets = defaultdict(lambda: deque(maxlen=200))
        self.lock = threading.Lock()
    
    def check_flood(self, src_ip, protocol, threshold, window):
        """Detect flood attacks"""
        with self.lock:
            now = time.time()
            tracker = {
                'tcp': self.tcp_packets,
                'udp': self.udp_packets,
                'icmp': self.icmp_packets
            }[protocol]
            
            tracker[src_ip].append(now)
            while tracker[src_ip] and tracker[src_ip][0] < now - window:
                tracker[src_ip].popleft()
            
            if len(tracker[src_ip]) > threshold:
                tracker[src_ip].clear()
                ATTACK_IPS.add(src_ip)
                return True
        return False
    
    def check_port_scan(self, src_ip, dst_port):
        """Detect port scanning"""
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
    """Main packet sniffing function"""
    detector = Detector()
    pkt_count = 0
    
    try:
        conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        host = socket.gethostbyname(socket.gethostname())
        conn.bind((host, 0))
        conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        
        callback(('init', host))
        
        while not stop.is_set():
            try:
                raw_data, _ = conn.recvfrom(65536)
                pkt_count += 1
                proto, src_ip, dst_ip, ttl, payload = parse_ip(raw_data)
                
                if proto is None:
                    continue
                
                proto_names = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
                proto_name = proto_names.get(proto, 'Other')
                
                if filt != 'ALL' and proto_name != filt:
                    continue
                
                timestamp = datetime.now().strftime('%H:%M:%S')
                is_malicious = src_ip in ATTACK_IPS
                alert = ""
                
                # TCP Detection
                if proto == 6:
                    result = parse_tcp(payload)
                    if result[0]:
                        src_port, dst_port, flags, tcp_len = result
                        
                        flag_str = ','.join([k for k, v in flags.items() if v])
                        
                        if detector.check_flood(src_ip, 'tcp', 100, 2):
                            is_malicious = True
                            alert = "TCP FLOOD"
                        elif flags and flags['SYN'] and not flags['ACK']:
                            if detector.check_port_scan(src_ip, dst_port):
                                is_malicious = True
                                alert = "PORT SCAN"
                        elif dst_port in SUSPICIOUS_PORTS:
                            is_malicious = True
                            alert = f"SUSPICIOUS PORT"
                        
                        service = {80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 3389: 'RDP', 445: 'SMB', 21: 'FTP', 25: 'SMTP', 53: 'DNS', 3306: 'MySQL', 1433: 'MSSQL'}.get(dst_port, '')
                        
                        pkt = {
                            'num': pkt_count, 'time': timestamp, 'proto': 'TCP',
                            'src_ip': src_ip, 'src_port': src_port,
                            'dst_ip': dst_ip, 'dst_port': dst_port,
                            'size': len(payload), 'mal': is_malicious, 'alert': alert,
                            'flags': flag_str, 'service': service, 'ttl': ttl
                        }
                
                # UDP Detection
                elif proto == 17:
                    result = parse_udp(payload)
                    if result[0]:
                        src_port, dst_port, length = result
                        
                        if detector.check_flood(src_ip, 'udp', 50, 2):
                            is_malicious = True
                            alert = "UDP FLOOD"
                        elif length > 50000:
                            is_malicious = True
                            alert = "LARGE PACKET"
                            ATTACK_IPS.add(src_ip)
                        
                        service = {53: 'DNS', 67: 'DHCP', 123: 'NTP', 5353: 'mDNS'}.get(dst_port, '')
                        
                        pkt = {
                            'num': pkt_count, 'time': timestamp, 'proto': 'UDP',
                            'src_ip': src_ip, 'src_port': src_port,
                            'dst_ip': dst_ip, 'dst_port': dst_port,
                            'size': length, 'mal': is_malicious, 'alert': alert,
                            'service': service, 'ttl': ttl
                        }
                
                # ICMP Detection
                elif proto == 1:
                    result = parse_icmp(payload)
                    if result[0] is not None:
                        icmp_type, code = result
                        
                        if detector.check_flood(src_ip, 'icmp', 100, 2):
                            is_malicious = True
                            alert = "ICMP FLOOD"
                        
                        icmp_names = {0: 'Echo Reply', 8: 'Echo Request', 11: 'Time Exceeded', 3: 'Destination Unreachable'}
                        icmp_name = icmp_names.get(icmp_type, f'Type {icmp_type}')
                        
                        pkt = {
                            'num': pkt_count, 'time': timestamp, 'proto': 'ICMP',
                            'src_ip': src_ip, 'dst_ip': dst_ip, 'size': len(payload),
                            'mal': is_malicious, 'alert': alert, 'icmp_type': icmp_name,
                            'icmp_code': code, 'ttl': ttl
                        }
                else:
                    continue
                
                callback(('packet', pkt))
                
            except Exception as e:
                continue
    
    except PermissionError:
        callback(('error', 'Run as Administrator!'))
    except Exception as e:
        callback(('error', str(e)))
    finally:
        try:
            conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            conn.close()
        except:
            pass


class SnifferApp:
    """Main GUI Application"""
    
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
        """Build user interface"""
        
        # ===== HEADER =====
        header = tk.Frame(self.root, bg='#1e88e5', height=70)
        header.pack(fill=tk.X, padx=0, pady=0)
        
        title = tk.Label(header, text="Packet Sniffer", font=('Segoe UI', 18, 'bold'),
                        fg='white', bg='#1e88e5')
        title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Controls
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
        
        # IP Display
        tk.Label(header, text="Your IP:", fg='white', bg='#1e88e5', font=('Arial', 10, 'bold')).pack(side=tk.RIGHT, padx=10)
        
        self.ip_btn = tk.Label(header, text="127.0.0.1", fg='#1e88e5', bg='white',
                              font=('Courier', 11, 'bold'), width=15, padx=8, relief=tk.RAISED,
                              cursor='hand2')
        self.ip_btn.pack(side=tk.RIGHT, padx=10, pady=10)
        self.ip_btn.bind("<Button-1>", self.copy_ip)
        
        # ===== MAIN CONTENT =====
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
        
        # ===== FOOTER =====
        footer = tk.Frame(self.root, bg='#f5f5f5', height=50)
        footer.pack(side=tk.BOTTOM, fill=tk.X)
        
        self.status = tk.Label(footer, text="Ready", fg='#333', bg='#f5f5f5', font=('Arial', 10))
        self.status.pack(side=tk.LEFT, padx=20, pady=10)
        
        self.stats = tk.Label(footer, text="Packets: 0 | Alerts: 0", fg='#333', bg='#f5f5f5', font=('Arial', 10))
        self.stats.pack(side=tk.RIGHT, padx=20, pady=10)
    
    def copy_ip(self, event):
        """Copy IP to clipboard"""
        self.root.clipboard_clear()
        self.root.clipboard_append(self.local_ip)
        old_text = self.ip_btn.cget("text")
        self.ip_btn.config(text="✓ Copied!", fg='#4CAF50')
        self.root.after(1500, lambda: self.ip_btn.config(text=old_text, fg='#1e88e5'))
    
    def add_packet(self, pkt):
        """Add packet to display with detailed info"""
        bg = '#ffebee' if pkt['mal'] else '#e8f5e9'
        hbg = '#f44336' if pkt['mal'] else '#4CAF50'
        text_col = '#d32f2f' if pkt['mal'] else '#2e7d32'
        
        card = tk.Frame(self.frame, bg=bg, relief=tk.SOLID, bd=1)
        card.pack(fill=tk.X, padx=2, pady=2)
        
        # ===== Line 1: Header =====
        hdr = tk.Frame(card, bg=hbg, height=24)
        hdr.pack(fill=tk.X)
        
        status_text = f"🚨 {pkt['alert']}" if pkt['mal'] else "✓ Normal"
        lbl_text = f"Pkt #{pkt['num']} | {pkt['time']} | {pkt['proto']} | {status_text}"
        tk.Label(hdr, text=lbl_text, font=('Arial', 9, 'bold'), fg='white', bg=hbg).pack(side=tk.LEFT, padx=8, pady=3)
        
        # ===== Line 2: Source & Destination =====
        body = tk.Frame(card, bg=bg)
        body.pack(fill=tk.X, padx=8, pady=4)
        
        if pkt['proto'] == 'ICMP':
            info1 = f"📤 FROM: {pkt['src_ip']}  →  📥 TO: {pkt['dst_ip']}"
        else:
            info1 = f"📤 FROM: {pkt['src_ip']}:{pkt['src_port']}  →  📥 TO: {pkt['dst_ip']}:{pkt['dst_port']}"
        
        tk.Label(body, text=info1, font=('Courier', 8), fg=text_col, bg=bg, justify=tk.LEFT).pack(anchor=tk.W, pady=1)
        
        # ===== Line 3: Protocol Details =====
        if pkt['proto'] == 'TCP':
            detail = f"Flags: {pkt.get('flags', 'N/A')} | TTL: {pkt.get('ttl', 'N/A')} | Service: {pkt.get('service', 'Unknown')} | Size: {pkt['size']}B"
        elif pkt['proto'] == 'UDP':
            detail = f"Service: {pkt.get('service', 'Unknown')} | TTL: {pkt.get('ttl', 'N/A')} | Size: {pkt['size']}B"
        elif pkt['proto'] == 'ICMP':
            detail = f"Type: {pkt.get('icmp_type', 'N/A')} | Code: {pkt.get('icmp_code', 'N/A')} | TTL: {pkt.get('ttl', 'N/A')} | Size: {pkt['size']}B"
        
        tk.Label(body, text=detail, font=('Courier', 8), fg=text_col, bg=bg, justify=tk.LEFT).pack(anchor=tk.W, pady=1)
        
        # Remove old packets
        if self.packet_count > MAX_PACKETS:
            children = self.frame.winfo_children()
            if len(children) > 1:
                children[0].destroy()
    
    def callback(self, data):
        """Handle sniffer callbacks"""
        msg_type, content = data
        
        if msg_type == 'init':
            self.local_ip = content
            self.ip_btn.config(text=content)
            self.status.config(text=f"Sniffing on {content}")
        
        elif msg_type == 'packet':
            self.pkt_count += 1
            if content['mal']:
                self.alert_count += 1
            self.packet_count += 1
            
            self.root.after(0, lambda: self.add_packet(content))
            self.root.after(0, lambda: self.stats.config(text=f"Packets: {self.pkt_count} | Alerts: {self.alert_count}"))
            self.root.after(0, lambda: self.canvas.yview_moveto(1))
        
        elif msg_type == 'error':
            self.status.config(text=f"ERROR: {content}", fg='#f44336')
    
    def start(self):
        """Start sniffing"""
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
        """Stop sniffing"""
        self.stop_event.set()
        self.start_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self.status.config(text="🔴 STOPPED", fg='#f44336')
    
    def clear(self):
        """Clear display"""
        for w in self.frame.winfo_children():
            w.destroy()
        self.pkt_count = 0
        self.alert_count = 0
        self.packet_count = 0
        ATTACK_IPS.clear()
        self.stats.config(text="Packets: 0 | Alerts: 0")


if __name__ == "__main__":
    print("Packet Sniffer - Run as Administrator!")
    root = tk.Tk()
    app = SnifferApp(root)
    root.protocol("WM_DELETE_WINDOW", lambda: (app.stop_event.set(), root.quit()))
    root.mainloop()
