# ids
A product used to block all devices from accessing a personal computer.

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import threading, socket, sqlite3, time, os
from collections import defaultdict
import bcrypt
import winsound

from scapy.all import sniff, IP, ICMP, TCP

# ===== CHART =====
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.pyplot as plt

# =========================
# DATABASE
# =========================
conn = sqlite3.connect("ids_top1.db", check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password BLOB,
    role TEXT
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS logs (
    ip TEXT,
    url TEXT,
    risk TEXT,
    time TEXT
)
""")
conn.commit()

# =========================
# AUTH
# =========================
def hash_password(p):
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt())

def check_password(p, h):
    if isinstance(h, memoryview):
        h = h.tobytes()
    return bcrypt.checkpw(p.encode(), h)

def create_admin():
    if not cursor.execute("SELECT * FROM users WHERE username='admin'").fetchone():
        cursor.execute("INSERT INTO users VALUES (?, ?, ?)",
                       ("admin", hash_password("123456"), "admin"))
        conn.commit()

create_admin()

# =========================
# IDS DATA
# =========================
ip_requests = defaultdict(int)
blocked_ips = set()
attack_count = 0
system_status = "SAFE"

attack_history = []
time_history = []

# =========================
# PROCESS LOG (GIỮ NGUYÊN)
# =========================
def process_log(line):
    global attack_count, system_status

    try:
        parts = line.split()
        ip = parts[0]
        url = parts[-1]

        ip_requests[ip] += 1
        count = ip_requests[ip]

        risk = "SAFE"

        if "ICMP" in url:
            risk = "ICMP_FLOOD"
        elif "SYN" in url:
            risk = "SYN_SCAN"

        cursor.execute("INSERT INTO logs VALUES (?, ?, ?, ?)",
                       (ip, url, risk, time.ctime()))
        conn.commit()

        update_ui(ip, count, risk)

        if risk != "SAFE":
            attack_count += 1
            system_status = "UNDER ATTACK"
            update_status()
            alert(ip, risk)

    except:
        pass

# =========================
# REAL DETECT (QUAN TRỌNG)
# =========================
icmp_counter = defaultdict(int)
syn_counter = defaultdict(int)
last_reset = time.time()

def detect_packet(pkt):
    global last_reset

    if pkt.haslayer(IP):
        ip = pkt[IP].src

        if pkt.haslayer(ICMP):
            icmp_counter[ip] += 1
            if icmp_counter[ip] > 50:
                process_log(f"{ip} ICMP")

        if pkt.haslayer(TCP):
            if pkt[TCP].flags == "S":
                syn_counter[ip] += 1
                if syn_counter[ip] > 20:
                    process_log(f"{ip} SYN")

    if time.time() - last_reset > 5:
        icmp_counter.clear()
        syn_counter.clear()
        last_reset = time.time()

# =========================
# START SNIFF
# =========================
def start_real_ids():
    def run():
        try:
            sniff(Ethernet="Wi-Fi 2", prn=detect_packet, store=0)
        except Exception as e:
            print("Sniff error:", e)

    threading.Thread(target=run, daemon=True).start()
    messagebox.showinfo("IDS", "REAL IDS STARTED")

# =========================
# SOCKET (GIỮ NGUYÊN)
# =========================
def start_server():
    def server():
        s = socket.socket()
        s.bind(("0.0.0.0", 9999))
        s.listen(5)

        while True:
            conn_client, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn_client,), daemon=True).start()

    def handle_client(c):
        while True:
            data = c.recv(1024)
            if not data:
                break
            process_log(data.decode())

    threading.Thread(target=server, daemon=True).start()
    messagebox.showinfo("Server", "Listening on port 9999")

# =========================
# ALERT
# =========================
def alert(ip, reason):
    winsound.Beep(1000, 200)

# =========================
# UI
# =========================
def update_ui(ip, count, risk):
    tag = "high" if risk != "SAFE" else "safe"
    tree.insert("", "end", values=(ip, count, risk), tags=(tag,))

def update_status():
    status_label.config(
        text="🔴 UNDER ATTACK" if system_status=="UNDER ATTACK" else "🟢 SAFE",
        fg="red" if system_status=="UNDER ATTACK" else "green"
    )
    attack_label.config(text=f"Attacks: {attack_count}")

# =========================
# CHART
# =========================
def update_chart():
    attack_history.append(attack_count)
    time_history.append(len(time_history))

    ax.clear()
    ax.plot(time_history, attack_history)
    ax.set_title("Realtime Attack")

    canvas.draw()
    root.after(2000, update_chart)

# =========================
# GUI
# =========================
root = tk.Tk()
root.title("IDS TOP 1 SYSTEM")
root.geometry("1100x650")
root.configure(bg="black")

tk.Label(root, text="🔴 SOC CYBER SECURITY SYSTEM",
         fg="red", bg="black", font=("Consolas", 16)).pack()

status_label = tk.Label(root, text="🟢 SAFE", fg="green", bg="black")
status_label.pack()

attack_label = tk.Label(root, text="Attacks: 0", fg="white", bg="black")
attack_label.pack()

tk.Button(root, text="Start Socket Server", command=start_server).pack()
tk.Button(root, text="🛡 Start REAL IDS", command=start_real_ids, bg="green").pack()

tree = ttk.Treeview(root, columns=("IP","Count","Risk"), show="headings")
for col in ("IP","Count","Risk"):
    tree.heading(col, text=col)
tree.pack(fill="both", expand=True)

tree.tag_configure("high", foreground="red")
tree.tag_configure("safe", foreground="green")

fig, ax = plt.subplots()
canvas = FigureCanvasTkAgg(fig, master=root)
canvas.get_tk_widget().pack(fill="both", expand=True)

update_chart()

root.mainloop()
print(get_if_list())
