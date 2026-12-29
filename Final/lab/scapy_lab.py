import argparse
import json
from pathlib import Path
import time
from scapy.all import IP, TCP, AsyncSniffer, sr1, send, wrpcap
from .common import lab_target, lab_ports


def syn_scan(target, ports):
    target = lab_target(target)
    results = []
    for port in lab_ports(",".join(map(str, ports)), maximum=16):
        answer = sr1(IP(dst=target) / TCP(dport=port, flags="S"), timeout=1, verbose=False)
        state = "no_response"
        if answer and answer.haslayer(TCP):
            flags = int(answer[TCP].flags)
            if flags & 0x12 == 0x12:
                state = "open"
                send(IP(dst=target) / TCP(sport=answer[TCP].dport, dport=port, flags="R", seq=answer[TCP].ack), verbose=False)
            elif flags & 0x04: state = "closed"
        results.append({"port": port, "status": state})
        time.sleep(1)
    return results


def main():
    parser = argparse.ArgumentParser(description="Scapy SYN scan / bắt gói cho máy lab của nhóm")
    parser.add_argument("mode", choices=["scan", "capture"])
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--ports", default="8080,8443,9444")
    parser.add_argument("--iface", default="lo", help="lo trên Linux; chọn interface VM nếu cần")
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--output", default="lab-output/capture.pcap")
    args = parser.parse_args()
    target, ports = lab_target(args.target), lab_ports(args.ports, maximum=16)
    if not 1 <= args.seconds <= 60: parser.error("Thời gian bắt gói từ 1 đến 60 giây.")
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.mode == "scan":
            output = json.dumps({"target": target, "results": syn_scan(target, ports)}, indent=2)
            Path(args.output).write_text(output); print(output)
        else:
            # lfilter avoids a libpcap/BPF dependency. Keep at most 5,000 matching packets.
            packets = []
            def collect(packet):
                if len(packets) < 5000: packets.append(packet)
            def matches(packet):
                return (packet.haslayer(IP) and packet.haslayer(TCP)
                        and target in (packet[IP].src, packet[IP].dst)
                        and (packet[TCP].sport in ports or packet[TCP].dport in ports))
            sniffer = AsyncSniffer(iface=args.iface, store=False, prn=collect, lfilter=matches)
            sniffer.start()
            try: time.sleep(args.seconds)
            finally: sniffer.stop()
            wrpcap(args.output, packets)
            print(f"Đã ghi {len(packets)} gói phù hợp vào {args.output}.")
    except PermissionError:
        raise SystemExit("Cần quyền bắt gói/raw socket trong máy lab (chạy bằng sudo với đúng Python venv).")


if __name__ == "__main__": main()
