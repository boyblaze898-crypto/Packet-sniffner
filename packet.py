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

if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.mainloop()
