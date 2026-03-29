"""
Dynamic network analysis tools — capture DNS, HTTP, raw connections
during sandboxed execution.
"""

from tools.base import SAMPLE_MOUNT

NETWORK_TOOLS = {
    "tcpdump_capture": {
        "cmd": ["bash", "-c", """
# Start tcpdump in background
tcpdump -i any -w /tmp/capture.pcap -c 500 2>/dev/null &
TCPDUMP_PID=$!
sleep 1

# Run sample
timeout 20 "$1" 2>&1 || true
sleep 2

# Stop capture
kill $TCPDUMP_PID 2>/dev/null
wait $TCPDUMP_PID 2>/dev/null

echo "=== CAPTURED PACKETS ==="
tcpdump -r /tmp/capture.pcap -nn 2>/dev/null | head -50

echo ""
echo "=== DNS QUERIES ==="
tcpdump -r /tmp/capture.pcap -nn port 53 2>/dev/null | head -20

echo ""
echo "=== HTTP REQUESTS ==="
tcpdump -r /tmp/capture.pcap -nn -A port 80 2>/dev/null | grep -E 'GET |POST |Host:' | head -20

echo ""
echo "=== UNIQUE DESTINATIONS ==="
tcpdump -r /tmp/capture.pcap -nn 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' | sort -u | head -20
""", "--", SAMPLE_MOUNT],
        "timeout": 45,
        "desc": "Network capture: records packets during execution, extracts DNS queries, HTTP requests, and unique destinations",
    },

    "dns_monitor": {
        "cmd": ["bash", "-c", """
# Use strace to capture DNS-related calls
timeout 20 strace -f -e trace=network,sendto,recvfrom -o /tmp/dns_trace.log "$1" 2>&1 || true

echo "=== DNS/NETWORK ACTIVITY ==="
grep -E 'connect|sendto' /tmp/dns_trace.log 2>/dev/null | head -30

echo ""
echo "=== RESOLVED ADDRESSES ==="
grep -oE 'sin_addr=inet_addr\\("[^"]+' /tmp/dns_trace.log 2>/dev/null | sort -u

echo ""
echo "=== DESTINATION PORTS ==="
grep -oE 'sin_port=htons\\([0-9]+\\)' /tmp/dns_trace.log 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== HOSTS FILE CHECK ==="
cat /etc/hosts 2>/dev/null
""", "--", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "DNS monitoring: traces network syscalls to capture domain resolutions and connection attempts",
    },

    "fakenet_lite": {
        "cmd": ["bash", "-c", """
# Simple fake network responder for capturing C2 beacons
# Set up netcat listeners on common C2 ports
for port in 80 443 8080 4444 5555 1337; do
    (echo "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK" | timeout 15 nc -l -p $port > /tmp/fakenet_${port}.log 2>&1 || true) &
done
sleep 1

# Run sample
timeout 15 "$1" 2>&1 || true
sleep 3

# Collect results
echo "=== FAKENET CAPTURES ==="
for port in 80 443 8080 4444 5555 1337; do
    if [ -s /tmp/fakenet_${port}.log ]; then
        echo "--- Port $port ---"
        head -c 2000 /tmp/fakenet_${port}.log 2>/dev/null
        echo ""
    fi
done

# Kill listeners
kill $(jobs -p) 2>/dev/null
wait 2>/dev/null
echo "Done"
""", "--", SAMPLE_MOUNT],
        "timeout": 35,
        "desc": "Lightweight FakeNet: listens on common C2 ports (80, 443, 8080, 4444, 5555, 1337) to capture outbound beacons from the malware",
    },
}
