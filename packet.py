import tkinter as tk
from tkinter import ttk
from datetime import datetime

class SnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Packet Sniffer")
        self.root.geometry("1200x750")
        self.root.configure(bg='white')
        self.local_ip = "127.0.0.1"
        self.pkt_count = 0
        self.alert_count = 0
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

        tk.Label(header, text="Your IP:", fg='white', bg='#1e88e5',
                 font=('Arial', 10, 'bold')).pack(side=tk.RIGHT, padx=10)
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

    def add_packet(self, pkt_text, malicious=False):
        bg = '#ffebee' if malicious else '#e8f5e9'
        hbg = '#f44336' if malicious else '#4CAF50'

        card = tk.Frame(self.frame, bg=bg, relief=tk.SOLID, bd=1)
        card.pack(fill=tk.X, padx=2, pady=2)

        hdr = tk.Frame(card, bg=hbg, height=24)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text=pkt_text, font=('Arial', 9, 'bold'), fg='white', bg=hbg).pack(side=tk.LEFT, padx=8, pady=3)

    def start(self):
        self.status.config(text="🟢 RUNNING (demo)", fg='#4CAF50')
        self.start_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.pkt_count += 1
        now = datetime.now().strftime('%H:%M:%S')
        self.add_packet(f"Pkt #{self.pkt_count} | {now} | DEMO | ✓ Normal", malicious=False)
        self.stats.config(text=f"Packets: {self.pkt_count} | Alerts: {self.alert_count}")
        self.canvas.yview_moveto(1)

    def stop(self):
        self.status.config(text="🔴 STOPPED", fg='#f44336')
        self.start_btn.config(state='normal')
        self.stop_btn.config(state='disabled')

    def clear(self):
        for w in self.frame.winfo_children():
            w.destroy()
        self.pkt_count = 0
        self.alert_count = 0
        self.stats.config(text="Packets: 0 | Alerts: 0")
        self.status.config(text="Ready", fg='#333')

if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.mainloop()
