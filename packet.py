import tkinter as tk
from tkinter import ttk

class SnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Packet Sniffer")
        self.root.geometry("1200x750")
        self.build_ui()

    def build_ui(self):
        header = tk.Frame(self.root, height=70)
        header.pack(fill=tk.X)

        tk.Label(header, text="Packet Sniffer", font=('Segoe UI', 18, 'bold')).pack(side=tk.LEFT, padx=20, pady=15)

        tk.Label(header, text="Filter:").pack(side=tk.LEFT, padx=5)
        self.filt_var = tk.StringVar(value="ALL")
        ttk.Combobox(header, textvariable=self.filt_var, values=["ALL", "TCP", "UDP", "ICMP"],
                     width=10, state='readonly').pack(side=tk.LEFT, padx=5)

        self.start_btn = tk.Button(header, text="START", command=self.start, width=10)
        self.start_btn.pack(side=tk.LEFT, padx=5)

        self.stop_btn = tk.Button(header, text="STOP", command=self.stop, width=10, state='disabled')
        self.stop_btn.pack(side=tk.LEFT, padx=5)

        tk.Button(header, text="CLEAR", command=self.clear, width=10).pack(side=tk.LEFT, padx=5)

        main = tk.Frame(self.root)
        main.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.canvas = tk.Canvas(main, highlightthickness=0)
        scrollbar = ttk.Scrollbar(main, orient="vertical", command=self.canvas.yview)

        self.frame = tk.Frame(self.canvas)
        self.frame.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))

        self.canvas.create_window((0, 0), window=self.frame, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        footer = tk.Frame(self.root, height=50)
        footer.pack(side=tk.BOTTOM, fill=tk.X)

        self.status = tk.Label(footer, text="Ready")
        self.status.pack(side=tk.LEFT, padx=20, pady=10)

        self.stats = tk.Label(footer, text="Packets: 0 | Alerts: 0")
        self.stats.pack(side=tk.RIGHT, padx=20, pady=10)

    def start(self):
        self.status.config(text="START clicked")

    def stop(self):
        self.status.config(text="STOP clicked")

    def clear(self):
        for w in self.frame.winfo_children():
            w.destroy()
        self.status.config(text="CLEARED")
        self.stats.config(text="Packets: 0 | Alerts: 0")

if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.mainloop()
