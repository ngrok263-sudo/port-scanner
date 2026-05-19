
import socket
import sys
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

# الألوان لإخراج منسق (تعمل في Linux/Mac، وفي Windows إذا كان terminal يدعم)
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'

# قاعدة بيانات بسيطة للخدمات المعروفة (منفذ -> خدمة)
KNOWN_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

def get_service_name(port):
    """إرجاع اسم الخدمة إذا كان معروفاً"""
    if port in KNOWN_SERVICES:
        return KNOWN_SERVICES[port]
    
    try:
        # محاولة الحصول على اسم الخدمة من النظام
        service = socket.getservbyport(port)
        return service.upper()
    except:
        return "Unknown"

def scan_port(target, port, timeout=1):
    """
    فحص منفذ واحد
    تعيد (port, is_open, service_name)
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()
        
        if result == 0:
            service = get_service_name(port)
            return (port, True, service)
        else:
            return (port, False, None)
    except:
        return (port, False, None)

def scan_ports(target, ports, max_threads=100):
    """فحص عدة منافذ باستخدام خيوط متعددة"""
    open_ports = []
    
    print(f"{BLUE}[*] Starting scan on {target}{RESET}")
    print(f"{BLUE}[*] Scanning {len(ports)} ports...{RESET}\n")
    
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        # إرسال جميع مهام الفحص
        results = executor.map(lambda p: scan_port(target, p), ports)
        
        # معالجة النتائج
        for port, is_open, service in results:
            if is_open:
                open_ports.append((port, service))
                print(f"{GREEN}[+] Port {port} is OPEN     [{service}]{RESET}")
    
    return open_ports

def resolve_target(target):
    """تحويل اسم المضيف إلى IP"""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except:
        return None

def main():
    """الوظيفة الرئيسية"""
    print("=" * 60)
    print(f"{YELLOW}🔒 Advanced Port Scanner - Cybersecurity Tool{RESET}")
    print("=" * 60)
    
    # الحصول على الهدف من المستخدم
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        target = input("Enter target (IP or domain): ")
    
    # الحصول على المنافذ
    if len(sys.argv) > 2:
        if '-' in sys.argv[2]:
            start, end = map(int, sys.argv[2].split('-'))
            ports = range(start, end + 1)
        else:
            ports = [int(sys.argv[2])]
    else:
        port_input = input("Enter ports (e.g., 1-1000 or 22,80,443): ")
        if '-' in port_input:
            start, end = map(int, port_input.split('-'))
            ports = range(start, end + 1)
        elif ',' in port_input:
            ports = [int(p.strip()) for p in port_input.split(',')]
        else:
            ports = range(1, 1025)  # أشهر 1024 منفذاً
    
    # حل الاسم إلى IP
    ip = resolve_target(target)
    if not ip:
        print(f"{RED}[-] Cannot resolve {target}{RESET}")
        sys.exit(1)
    
    print(f"{BLUE}[*] Target IP: {ip}{RESET}")
    print(f"{BLUE}[*] Start time: {datetime.now()}{RESET}")
    print("-" * 60)
    
    # بدء الفحص
    start_time = datetime.now()
    open_ports = scan_ports(ip, ports)
    end_time = datetime.now()
    
    # عرض التقرير النهائي
    print("\n" + "=" * 60)
    print(f"{YELLOW}📊 SCAN REPORT{RESET}")
    print("=" * 60)
    
    if open_ports:
        print(f"{GREEN}[+] Found {len(open_ports)} open port(s):{RESET}")
        for port, service in open_ports:
            print(f"    → {port}/tcp    {service}")
    else:
        print(f"{RED}[-] No open ports found{RESET}")
    
    print(f"\n{BLUE}[*] Time taken: {end_time - start_time}{RESET}")
    print(f"{BLUE}[*] End time: {end_time}{RESET}")

if __name__ == "__main__":
    main()
