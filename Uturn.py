import threading
from scapy.all import sniff, IP, TCP, UDP, ICMP, send, get_if_addr, conf
import tkinter as tk
from tkinter import scrolledtext

# Get your IP
MY_IP = get_if_addr(conf.iface)

# Global control flags
running = True
protocols = {"TCP": True, "UDP": True, "ICMP": True}
packet_count = 0

# GUI setup
root = tk.Tk()
root.title("Packet Reflector")
root.configure(bg="#1e1e1e")

log = scrolledtext.ScrolledText(root, width=100, height=30, bg="#1e1e1e", fg="#d4d4d4", insertbackground="white")
log.pack(padx=10, pady=10)

status = tk.Label(root, text="Running...", bg="#1e1e1e", fg="lime")
status.pack()

counter = tk.Label(root, text="Packets reflected: 0", bg="#1e1e1e", fg="#00ffff")
counter.pack()

def log_msg(msg):
    log.insert(tk.END, msg + "\n")
    log.see(tk.END)

def toggle_protocol(proto):
    protocols[proto] = not protocols[proto]
    log_msg(f"{proto} {'enabled' if protocols[proto] else 'disabled'}")

def toggle_running():
    global running
    running = not running
    status.config(text="Running..." if running else "Paused", fg="lime" if running else "orange")

tk.Button(root, text="Toggle TCP", command=lambda: toggle_protocol("TCP")).pack(side=tk.LEFT, padx=5)
tk.Button(root, text="Toggle UDP", command=lambda: toggle_protocol("UDP")).pack(side=tk.LEFT, padx=5)
tk.Button(root, text="Toggle ICMP", command=lambda: toggle_protocol("ICMP")).pack(side=tk.LEFT, padx=5)
tk.Button(root, text="Pause/Resume", command=toggle_running).pack(side=tk.RIGHT, padx=5)

# Packet reflection logic
def reflect_packet(packet):
    global packet_count
    if not running or IP not in packet or packet[IP].dst != MY_IP:
        return

    ip = packet[IP]
    proto = ip.proto

    if TCP in packet and protocols["TCP"]:
        tcp = packet[TCP]
        reflected = IP(src=ip.dst, dst=ip.src) / \
                    TCP(sport=tcp.dport, dport=tcp.sport, flags="A", seq=tcp.ack, ack=tcp.seq + 1)
        send(reflected, verbose=False)
        log_msg(f"[TCP] Reflected to {ip.src}:{tcp.sport}")

    elif UDP in packet and protocols["UDP"]:
        udp = packet[UDP]
        reflected = IP(src=ip.dst, dst=ip.src) / \
                    UDP(sport=udp.dport, dport=udp.sport) / \
                    packet[UDP].payload
        send(reflected, verbose=False)
        log_msg(f"[UDP] Reflected to {ip.src}:{udp.sport}")

    elif ICMP in packet and protocols["ICMP"]:
        icmp = packet[ICMP]
        reflected = IP(src=ip.dst, dst=ip.src) / \
                    ICMP(type=0, id=icmp.id, seq=icmp.seq) / \
                    packet[ICMP].payload
        send(reflected, verbose=False)
        log_msg(f"[ICMP] Reflected to {ip.src}")

    packet_count += 1
    counter.config(text=f"Packets reflected: {packet_count}")

def start_sniffing():
    sniff(filter="ip", prn=reflect_packet, store=0)

threading.Thread(target=start_sniffing, daemon=True).start()
root.mainloop()
