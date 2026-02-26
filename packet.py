import tkinter as tk

class SnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Packet Sniffer")
        self.root.geometry("1200x750")
        self.build_ui()

    def build_ui(self):
        header = tk.Frame(self.root, height=70)
        header.pack(fill=tk.X)
        title = tk.Label(header, text="Packet Sniffer", font=('Segoe UI', 18, 'bold'))
        title.pack(side=tk.LEFT, padx=20, pady=15)

if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.mainloop()
