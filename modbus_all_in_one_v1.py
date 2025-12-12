#!/usr/bin/env python3

import argparse
import time
import re
from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException
import sys
import subprocess
from scapy.all import sniff, IP, TCP, Raw
import threading
from queue import Queue
from flask import Flask, render_template_string, request, jsonify
from flask_socketio import SocketIO, emit
import yaml
import socket
import select
import os

RED = '\033[91m'
RESET = '\033[0m'

MODBUS_FUNC_CODES = {
    0x01: 'Read Coils',
    0x02: 'Read Discrete Inputs',
    0x03: 'Read Holding Registers',
    0x04: 'Read Input Registers',
    0x05: 'Write Single Coil',
    0x06: 'Write Single Register',
    0x0F: 'Write Multiple Coils',
    0x10: 'Write Multiple Registers',
}

def parse_decimal_address(addr_str):
    word, bit = map(int, addr_str.split('.'))
    return word * 8 + bit

def parse_range(range_str, bit_style):
    if bit_style == "decimal" and "." in range_str:
        start_str, end_str = range_str.split('-')
        start = parse_decimal_address(start_str)
        end = parse_decimal_address(end_str)
    else:
        start, end = map(int, range_str.split('-'))
    return start, end

def read_range(client, fc, start, end):
    count = end - start + 1
    try:
        if fc == "coils" or fc.lower() == "qx":
            result = client.read_coils(address=start, count=count, slave=1)
            return result.bits if result and hasattr(result, "bits") else None
        elif fc == "discrete_inputs" or fc.lower() == "ix":
            result = client.read_discrete_inputs(address=start, count=count, slave=1)
            return result.bits if result and hasattr(result, "bits") else None
        elif fc == "holding_registers" or fc.lower() == "qw":
            result = client.read_holding_registers(address=start, count=count, slave=1)
            return result.registers if result and hasattr(result, "registers") else None
        elif fc == "input_registers" or fc.lower() == "iw":
            result = client.read_input_registers(address=start, count=count, slave=1)
            return result.registers if result and hasattr(result, "registers") else None
    except ModbusException as e:
        print(f"[!] Modbus exception: {e}")
    return None

def read_single(client, fc, address):
    return read_range(client, fc, address, address)

def write_value(client, fc, address, value):
    try:
        if fc == "coils" or fc.lower() == "qx":
            result = client.write_coil(address=address, value=bool(int(value)), slave=1)
        elif fc == "holding_registers" or fc.lower() == "qw":
            result = client.write_register(address=address, value=int(value), slave=1)
        else:
            print("[!] Writing only supported for 'coils[QX]' and 'holding_registers[QW]'")
            return None
        return result
    except Exception as e:
        print(f"[!] Write error: {e}")
        return None

def format_address(fc, base_addr, offset, decimal_bit_style, original=None):
    if original:
        return original
    full_addr = base_addr + offset
    if fc in ["coils", "discrete_inputs"] and decimal_bit_style:
        prefix = "%QX" if fc in ["coils", "qx"] else "%IX"
        return f"{prefix}{full_addr // 8}.{full_addr % 8}"
    elif fc in ["holding_registers", "qw"]:
        return f"%QW{full_addr}"
    elif fc in ["input_registers", "iw"]:
        return f"%IW{full_addr}"
    return str(full_addr)

def read_multiple(client, fc, addresses):
    results = []
    for addr in addresses:
        val = read_single(client, fc, addr)
        results.append(val[0] if val else None)
    return results

def write_multiple(client, fc, address_value_pairs):
    results = []
    for addr, val in address_value_pairs:
        result = write_value(client, fc, addr, val)
        results.append(result)
    return results

def format_payload(data):
    hex_str = ' '.join(f'{b:02x}' for b in data)
    ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in data)
    return hex_str, ascii_str

def handle_monitor_packet(pkt, ip_set, port, verbose=False):
    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
        return
    ip = pkt[IP]
    tcp = pkt[TCP]
    raw = pkt[Raw].load if pkt.haslayer(Raw) else b''
    if ip.src not in ip_set and ip.dst not in ip_set:
        return
    if tcp.sport != port and tcp.dport != port:
        return
    direction = f"{ip.src} → {ip.dst}" if tcp.dport == port else f"{ip.dst} ← {ip.src}"
    timestamp = time.strftime('%H:%M:%S')
    func_code = raw[7] if len(raw) > 7 else None
    func_name = MODBUS_FUNC_CODES.get(func_code, f'Unknown (0x{func_code:02x})') if func_code is not None else None
    # Try to extract address and count/value for common functions
    address = None
    count = None
    value = None
    if func_code in (0x01, 0x02, 0x03, 0x04):
        if len(raw) >= 10:
            address = int.from_bytes(raw[8:10], 'big')
            count = int.from_bytes(raw[10:12], 'big')
    elif func_code in (0x05, 0x06):
        if len(raw) >= 12:
            address = int.from_bytes(raw[8:10], 'big')
            value = int.from_bytes(raw[10:12], 'big')
    elif func_code in (0x0F, 0x10):
        if len(raw) >= 10:
            address = int.from_bytes(raw[8:10], 'big')
            count = int.from_bytes(raw[10:12], 'big')
    # User-friendly output
    if not verbose:
        if func_code is None:
            return  # skip packets with no function code
        msg = f"[{timestamp}] {direction} | {func_name} (0x{func_code:02x})"
        if address is not None:
            msg += f" | Addr: {address}"
        if count is not None:
            msg += f" | Count: {count}"
        if value is not None:
            msg += f" | Value: {value}"
        print(msg)
    else:
        func_str = f"Func Code: 0x{func_code:02x}" if func_code is not None else "Func Code: N/A"
        hex_dump, ascii_dump = format_payload(raw)
        print("=" * 60)
        print(f"Time      : {timestamp}")
        print(f"Direction : {direction}")
        print(f"{func_str} | Flags: {tcp.flags} | Payload: {len(raw)} bytes")
        print(f"HEX       : {hex_dump}")
        print(f"ASCII     : {ascii_dump}")
        print("=" * 60 + "\n")

def debug_print(debug, *args, **kwargs):
    if debug:
        print('[DEBUG]', *args, **kwargs)

def run_read_mode(args):
    fc = args.type.lower()
    debug = getattr(args, 'debug', False)
    if fc not in ["coils", "discrete_inputs", "holding_registers", "input_registers", "qx", "ix", "qw", "iw"]:
        print(f"[!] Unsupported read type: {fc}")
        return

    decimal_bit = args.bit_address_style == "decimal"
    original_address = None
    addresses = None
    start = None
    end = None
    prev_values = None
    monitor = hasattr(args, 'monitor') and args.monitor
    loop = (hasattr(args, 'interval') and args.interval > 1) or monitor
    unchanged_since = None
    if hasattr(args, 'addresses') and args.addresses:
        # Parse comma-separated addresses
        addresses = []
        for addr in args.addresses.split(','):
            addr = addr.strip()
            if decimal_bit and '.' in addr:
                parsed = parse_decimal_address(addr)
                debug_print(debug, f"Parsed address {addr} -> {parsed}")
                addresses.append(parsed)
            else:
                parsed = int(addr)
                debug_print(debug, f"Parsed address {addr} -> {parsed}")
                addresses.append(parsed)
    if args.range:
        start_str, end_str = args.range.split('-')
        start, end = parse_range(args.range, args.bit_address_style)
        debug_print(debug, f"Parsed range {args.range} -> {start}-{end}")
    elif args.address and not addresses:
        original_address = args.address
        if decimal_bit and '.' in args.address:
            start = parse_decimal_address(args.address)
            debug_print(debug, f"Parsed address {args.address} -> {start}")
        else:
            start = int(args.address)
            debug_print(debug, f"Parsed address {args.address} -> {start}")
        end = start
    else:
        if not addresses:
            print("[!] Either --range, --address, or --addresses is required in read mode")
            return

    client = ModbusTcpClient(host=args.ip, port=args.port)
    debug_print(debug, f"Connecting to {args.ip}:{args.port}")
    if not client.connect():
        print(f"[!] Cannot connect to PLC at {args.ip}:{args.port}")
        return

    print(f"[+] Connected to {args.ip}:{args.port}")
    modbus_type_names = {
        'coils': 'Coil',
        'qx': 'Coil',
        'discrete_inputs': 'Discrete Input',
        'ix': 'Discrete Input',
        'holding_registers': 'Holding Register',
        'qw': 'Holding Register',
        'input_registers': 'Input Register',
        'iw': 'Input Register',
    }
    type_name = modbus_type_names.get(fc, fc.upper())
    if addresses:
        print(f"[i] Reading {fc.upper()} ({type_name}) addresses {args.addresses}")
    else:
        print(f"[i] Reading {fc.upper()} ({type_name}) {args.range if args.range else args.address}")

    try:
        while True:
            changed = False
            now = time.time()
            if addresses:
                debug_print(debug, f"Reading addresses: {addresses}")
                values = read_multiple(client, fc, addresses)
                # For multiple addresses, compare the whole list
                if prev_values is not None and values == prev_values:
                    if unchanged_since is None:
                        unchanged_since = now
                    seconds = int(now - unchanged_since)
                    msg = f"No change for {seconds} seconds"
                    print(f"\r{msg}", end='', flush=True)
                else:
                    unchanged_since = now
                    debug_print(debug, f"Read result: {values}")
                    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
                    print(f"\n[{timestamp}] {fc.upper()} addresses {args.addresses} →")
                    for idx, (addr, val) in enumerate(zip(args.addresses.split(','), values)):
                        color = ''
                        if monitor and prev_values is not None and idx < len(prev_values) and val != prev_values[idx]:
                            color = RED
                        print(f"  {addr.strip()}: {color}{val}{RESET if color else ''}")
                    changed = True
                prev_values = values.copy()
            else:
                values = read_range(client, fc, start, end)
                # For single address, compare only the first value
                if (start is not None) and (end is not None) and (start == end):
                    current_val = values[0] if values is not None and len(values) > 0 else None
                    if prev_values is not None and current_val == prev_values:
                        if unchanged_since is None:
                            unchanged_since = now
                        seconds = int(now - unchanged_since)
                        msg = f"No change for {seconds} seconds"
                        print(f"\r{msg}", end='', flush=True)
                    else:
                        unchanged_since = now
                        debug_print(debug, f"Reading range: {start}-{end}")
                        debug_print(debug, f"Read result: {current_val}")
                        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
                        color = ''
                        if monitor and prev_values is not None and current_val != prev_values:
                            color = RED
                        label = format_address(fc, start, 0, decimal_bit, original_address)
                        print(f"\n[{timestamp}] {fc.upper()} {label} → {color}{current_val}{RESET if color else ''}")
                        changed = True
                    prev_values = current_val
                else:
                    # For range, compare the whole list
                    if prev_values is not None and values == prev_values:
                        if unchanged_since is None:
                            unchanged_since = now
                        seconds = int(now - unchanged_since)
                        msg = f"No change for {seconds} seconds"
                        print(f"\r{msg}", end='', flush=True)
                    else:
                        unchanged_since = now
                        debug_print(debug, f"Reading range: {start}-{end}")
                        debug_print(debug, f"Read result: {values}")
                        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
                        if values is not None:
                            print(f"\n[{timestamp}] {fc.upper()} {args.range if args.range else args.address} →")
                            for i, val in enumerate(values):
                                color = ''
                                if monitor and prev_values is not None and i < len(prev_values) and val != prev_values[i]:
                                    color = RED
                                label = None
                                if decimal_bit and '.' in start_str:
                                    word, bit = map(int, start_str.split('.'))
                                    total_bit = word * 8 + bit + i
                                    label = f"{(total_bit // 8)}.{total_bit % 8}"
                                else:
                                    label = format_address(fc, start, i, decimal_bit)
                                print(f"  {label}: {color}{val}{RESET if color else ''}")
                        changed = True
                    prev_values = values.copy() if values is not None else prev_values

            if not loop:
                break
            time.sleep(args.interval)
    finally:
        print()  # for clean newline after status
        client.close()

def run_write_mode(args):
    fc = args.type.lower()
    debug = getattr(args, 'debug', False)
    if fc not in ["coils", "holding_registers", "qx", "qw"]:
        print(f"[!] Writing only supported for 'coil' and 'holding_registers'")
        return

    decimal_bit = args.bit_address_style == "decimal"
    address_value_pairs = None
    if hasattr(args, 'addresses') and args.addresses:
        # Parse comma-separated address:value pairs
        address_value_pairs = []
        for pair in args.addresses.split(','):
            addr, val = pair.strip().split(':')
            if decimal_bit and '.' in addr:
                parsed = parse_decimal_address(addr)
                debug_print(debug, f"Parsed address {addr} -> {parsed}")
                addr = parsed
            else:
                parsed = int(addr)
                debug_print(debug, f"Parsed address {addr} -> {parsed}")
                addr = parsed
            address_value_pairs.append((addr, val))
    elif hasattr(args, 'address') and args.address:
        # Single address:value pair
        addr, val = args.address.strip().split(':')
        if decimal_bit and '.' in addr:
            parsed = parse_decimal_address(addr)
            debug_print(debug, f"Parsed address {addr} -> {parsed}")
            addr = parsed
        else:
            parsed = int(addr)
            debug_print(debug, f"Parsed address {addr} -> {parsed}")
            addr = parsed
        address_value_pairs = [(addr, val)]
    else:
        print("[!] Either --address or --addresses is required in write mode")
        return

    client = ModbusTcpClient(host=args.ip, port=args.port)
    debug_print(debug, f"Connecting to {args.ip}:{args.port}")
    if not client.connect():
        print(f"[!] Cannot connect to PLC at {args.ip}:{args.port}")
        return

    print(f"[+] Connected to {args.ip}:{args.port}")

    try:
        if address_value_pairs:
            debug_print(debug, f"Writing: {address_value_pairs}")
            results = write_multiple(client, fc, address_value_pairs)
            debug_print(debug, f"Write results: {results}")
            for idx, ((addr, val), result) in enumerate(zip(address_value_pairs, results)):
                # Determine the original address string for this write
                if hasattr(args, 'addresses') and args.addresses:
                    orig_addr_str = args.addresses.split(',')[idx].split(':')[0].strip()
                elif hasattr(args, 'address') and args.address:
                    orig_addr_str = args.address.split(':')[0].strip()
                else:
                    orig_addr_str = str(addr)
                label = format_address(fc, addr, 0, decimal_bit, orig_addr_str)
                if result and not result.isError():
                    debug_print(debug, f"Write to {addr} value {val} succeeded: {result}")
                    # --- Read-back verification (use original address string and bit style) ---
                    verify_addr = None
                    if decimal_bit and '.' in orig_addr_str:
                        verify_addr = parse_decimal_address(orig_addr_str)
                    else:
                        verify_addr = int(orig_addr_str)
                    read_val = None
                    if fc in ["coils", "qx"]:
                        read_val = read_single(client, fc, verify_addr)
                        if read_val is not None:
                            read_val = read_val[0]
                    elif fc in ["holding_registers", "qw"]:
                        read_val = read_single(client, fc, verify_addr)
                        if read_val is not None:
                            read_val = read_val[0]
                    if read_val is not None:
                        if str(int(bool(read_val))) == str(int(val)) or str(read_val) == str(val):
                            print(f"    [✓] Verified: Value is now {read_val}")
                        else:
                            print(f"    [!] Warning: Value is {read_val} (expected {val}) - write may not have taken effect!")
                    else:
                        print(f"    [!] Could not read back value for verification.")
                    # --- End read-back verification ---
                else:
                    debug_print(debug, f"Write to {addr} value {val} failed: {result}")
    finally:
        client.close()

def run_check_mode(args):
    # Accept --ips as comma-separated list of IP[:port]
    ip_ports = []
    if hasattr(args, 'ips') and args.ips:
        for entry in args.ips.split(','):
            entry = entry.strip()
            if ':' in entry:
                ip, port = entry.split(':', 1)
                ip_ports.append((ip, int(port)))
            else:
                ip_ports.append((entry, 502))
    elif hasattr(args, 'ip') and args.ip:
        entry = args.ip.strip()
        if ':' in entry:
            ip, port = entry.split(':', 1)
            ip_ports.append((ip, int(port)))
        else:
            ip_ports.append((entry, 502))
    else:
        print("[!] No IPs provided for check mode.")
        return
    for ip, port in ip_ports:
        client = ModbusTcpClient(host=ip, port=port)
        print(f"[*] Checking connectivity to {ip}:{port} ...")
        if client.connect():
            print(f"[✓] Successfully connected to {ip}:{port}")
            client.close()
        else:
            print(f"[!] Failed to connect to {ip}:{port}")

def run_monitor_mode(args):
    ip_set = set(ip.strip() for ip in args.ips.split(',') if ip.strip())
    bpf = f"tcp port {args.port} and (" + ' or '.join([f"host {ip}" for ip in ip_set]) + ")"
    print(f"[*] Monitoring Modbus traffic on port {args.port} for IPs: {', '.join(ip_set)}\n")
    mode = "Verbose Mode" if args.verbose else "User-Friendly Mode"
    print(f"[!] {mode} Enabled\n")
    print(f"[*] BPF filter: {bpf}\n")
    sniff(filter=bpf, prn=lambda pkt: handle_monitor_packet(pkt, ip_set, args.port, verbose=args.verbose), store=0)

# Web dashboard HTML template
DASHBOARD_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Modbus Web Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.4.1/socket.io.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        #events { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
        #events th, #events td { border: 1px solid #ccc; padding: 4px 8px; }
        #events th { background: #eee; }
        .filter { margin-bottom: 10px; }
    </style>
</head>
<body>
    <h2>Modbus Live Dashboard</h2>
    <div class="filter">
        <label>Function Code:
            <select id="funcFilter">
                <option value="">All</option>
                <option value="0x01">Read Coils (0x01)</option>
                <option value="0x02">Read Discrete Inputs (0x02)</option>
                <option value="0x03">Read Holding Registers (0x03)</option>
                <option value="0x04">Read Input Registers (0x04)</option>
                <option value="0x05">Write Single Coil (0x05)</option>
                <option value="0x06">Write Single Register (0x06)</option>
                <option value="0x0F">Write Multiple Coils (0x0F)</option>
                <option value="0x10">Write Multiple Registers (0x10)</option>
                <option value="other">Other</option>
            </select>
        </label>
        <label>Address: <input type="text" id="addrFilter" placeholder="e.g. 100"></label>
        <button onclick="clearFilters()">Clear Filters</button>
    </div>
    <table id="events">
        <thead>
            <tr><th>Time</th><th>Direction</th><th>Function</th><th>Address</th><th>Count</th><th>Value</th></tr>
        </thead>
        <tbody id="eventBody"></tbody>
    </table>
    <canvas id="funcChart" width="600" height="200"></canvas>
    <script>
        const socket = io();
        let events = [];
        let funcCounts = {};
        function updateTable() {
            const funcFilter = document.getElementById('funcFilter').value;
            const addrFilter = document.getElementById('addrFilter').value;
            const tbody = document.getElementById('eventBody');
            tbody.innerHTML = '';
            events.filter(ev => {
                let match = true;
                if (funcFilter && funcFilter !== 'other') {
                    match = ev.func_code === funcFilter;
                } else if (funcFilter === 'other') {
                    match = !(ev.func_code in {"0x01":1,"0x02":1,"0x03":1,"0x04":1,"0x05":1,"0x06":1,"0x0F":1,"0x10":1});
                }
                if (match && addrFilter) {
                    match = ev.address && ev.address.toString().includes(addrFilter);
                }
                return match;
            }).slice(-100).reverse().forEach(ev => {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td>${ev.time}</td><td>${ev.direction}</td><td>${ev.func_name} (${ev.func_code})</td><td>${ev.address ?? ''}</td><td>${ev.count ?? ''}</td><td>${ev.value ?? ''}</td>`;
                tbody.appendChild(tr);
            });
        }
        function updateChart() {
            const labels = Object.keys(funcCounts);
            const data = Object.values(funcCounts);
            funcChart.data.labels = labels;
            funcChart.data.datasets[0].data = data;
            funcChart.update();
        }
        function clearFilters() {
            document.getElementById('funcFilter').value = '';
            document.getElementById('addrFilter').value = '';
            updateTable();
        }
        document.getElementById('funcFilter').addEventListener('change', updateTable);
        document.getElementById('addrFilter').addEventListener('input', updateTable);
        socket.on('modbus_event', function(ev) {
            events.push(ev);
            funcCounts[ev.func_name] = (funcCounts[ev.func_name] || 0) + 1;
            updateTable();
            updateChart();
        });
        // Chart.js setup
        const ctx = document.getElementById('funcChart').getContext('2d');
        const funcChart = new Chart(ctx, {
            type: 'bar',
            data: { labels: [], datasets: [{ label: 'Requests per Function', data: [], backgroundColor: '#4e79a7' }] },
            options: { responsive: false, plugins: { legend: { display: false } } }
        });
    </script>
</body>
</html>
'''

# Web dashboard Modbus sniffer logic
web_event_queue = Queue()
def web_monitor_sniffer(ip_set, port):
    def handler(pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return
        ip = pkt[IP]
        tcp = pkt[TCP]
        raw = pkt[Raw].load if pkt.haslayer(Raw) else b''
        if ip.src not in ip_set and ip.dst not in ip_set:
            return
        if tcp.sport != port and tcp.dport != port:
            return
        direction = f"{ip.src} → {ip.dst}" if tcp.dport == port else f"{ip.dst} ← {ip.src}"
        timestamp = time.strftime('%H:%M:%S')
        func_code = raw[7] if len(raw) > 7 else None
        func_name = MODBUS_FUNC_CODES.get(func_code, f'Unknown (0x{func_code:02x})') if func_code is not None else ''
        address = count = value = None
        if func_code in (0x01, 0x02, 0x03, 0x04):
            if len(raw) >= 10:
                address = int.from_bytes(raw[8:10], 'big')
                count = int.from_bytes(raw[10:12], 'big')
        elif func_code in (0x05, 0x06):
            if len(raw) >= 12:
                address = int.from_bytes(raw[8:10], 'big')
                value = int.from_bytes(raw[10:12], 'big')
        elif func_code in (0x0F, 0x10):
            if len(raw) >= 10:
                address = int.from_bytes(raw[8:10], 'big')
                count = int.from_bytes(raw[10:12], 'big')
        ev = {
            'time': timestamp,
            'direction': direction,
            'func_name': func_name,
            'func_code': f"0x{func_code:02x}" if func_code is not None else '',
            'address': address,
            'count': count,
            'value': value
        }
        web_event_queue.put(ev)
    return handler

def run_web_dashboard_mode(args):
    ip_set = set(ip.strip() for ip in args.ips.split(',') if ip.strip())
    port = args.port
    bpf = f"tcp port {port} and (" + ' or '.join([f"host {ip}" for ip in ip_set]) + ")"
    app = Flask(__name__)
    socketio = SocketIO(app, async_mode='threading')
    @app.route('/')
    def index():
        return render_template_string(DASHBOARD_HTML)
    def sniffer_thread():
        from scapy.all import sniff
        sniff(filter=bpf, prn=web_monitor_sniffer(ip_set, port), store=0)
    @socketio.on('connect')
    def on_connect():
        pass
    def event_emitter():
        while True:
            ev = web_event_queue.get()
            socketio.emit('modbus_event', ev)
    threading.Thread(target=sniffer_thread, daemon=True).start()
    threading.Thread(target=event_emitter, daemon=True).start()
    print(f"[*] Web dashboard running at http://localhost:5000/\n[*] Monitoring Modbus traffic on port {port} for IPs: {', '.join(ip_set)}\n")
    socketio.run(app, host='0.0.0.0', port=5000)

modbus_type_info = '''
Modbus Data Types:
  Coils (QX):              Single bit (Boolean: 0/1, true/false)
  Discrete Inputs (IX):    Single bit (Boolean: 0/1, true/false) [Read-Only]
  Holding Registers (QW):  16-bit unsigned integer (0-65535)
  Input Registers (IW):    16-bit unsigned integer (0-65535) [Read-Only]
'''

# MITM Web UI HTML template
MITM_UI_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Modbus MITM Web UI</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.4.1/socket.io.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        #events { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
        #events th, #events td { border: 1px solid #ccc; padding: 4px 8px; }
        #events th { background: #eee; }
        .filter { margin-bottom: 10px; }
        .modified { background: #ffe0e0; }
        .rule-enabled { color: green; }
        .rule-disabled { color: #aaa; text-decoration: line-through; }
        #yamlEditDiv { margin-top: 20px; }
        #yamlText { width: 100%; height: 200px; font-family: monospace; }
    </style>
</head>
<body>
    <h2>Modbus MITM Web UI</h2>
    <div class="filter">
        <label>Function Code:
            <select id="funcFilter">
                <option value="">All</option>
                <option value="0x01">Read Coils (0x01)</option>
                <option value="0x02">Read Discrete Inputs (0x02)</option>
                <option value="0x03">Read Holding Registers (0x03)</option>
                <option value="0x04">Read Input Registers (0x04)</option>
                <option value="0x05">Write Single Coil (0x05)</option>
                <option value="0x06">Write Single Register (0x06)</option>
                <option value="0x0F">Write Multiple Coils (0x0F)</option>
                <option value="0x10">Write Multiple Registers (0x10)</option>
                <option value="other">Other</option>
            </select>
        </label>
        <label>Address: <input type="text" id="addrFilter" placeholder="e.g. 100"></label>
        <label><input type="checkbox" id="modOnly"> Modified Only</label>
        <button onclick="clearFilters()">Clear Filters</button>
    </div>
    <table id="events">
        <thead>
            <tr><th>Time</th><th>Direction</th><th>Function</th><th>Address</th><th>Value</th><th>Modified</th><th>Rule</th></tr>
        </thead>
        <tbody id="eventBody"></tbody>
    </table>
    <canvas id="funcChart" width="600" height="200"></canvas>
    <canvas id="ruleChart" width="600" height="200"></canvas>
    <h3>Rules</h3>
    <div id="rules"></div>
    <button onclick="showAddRule()">Add Rule</button>
    <div id="addRuleDiv" style="display:none; margin-top:10px;">
        <form id="addRuleForm">
            <label>Func Code: <input name="func_code" placeholder="e.g. 0x06"></label>
            <label>Address: <input name="address" placeholder="e.g. 0x78"></label>
            <label>Value: <input name="value" placeholder="(optional)"></label>
            <label>New Value: <input name="new_value" placeholder="e.g. 0xFF"></label>
            <label>Direction:
                <select name="direction">
                    <option value="request">Request</option>
                    <option value="response">Response</option>
                    <option value="both">Both</option>
                </select>
            </label>
            <button type="submit">Add</button>
            <button type="button" onclick="hideAddRule()">Cancel</button>
        </form>
    </div>
    <div id="yamlEditDiv">
        <h4>Edit Rules YAML</h4>
        <textarea id="yamlText"></textarea><br>
        <button onclick="saveYaml()">Save YAML</button>
        <button onclick="reloadYaml()">Reload YAML</button>
        <span id="yamlMsg"></span>
        <form id="uploadForm" enctype="multipart/form-data" style="margin-top:10px;">
            <label>Upload YAML: <input type="file" id="yamlFile" name="yamlFile" accept=".yaml,.yml"></label>
            <button type="submit">Upload</button>
        </form>
    </div>
    <script>
        const socket = io();
        let events = [];
        let funcCounts = {};
        let ruleCounts = {};
        let rules = [];
        function updateTable() {
            const funcFilter = document.getElementById('funcFilter').value;
            const addrFilter = document.getElementById('addrFilter').value;
            const modOnly = document.getElementById('modOnly').checked;
            const tbody = document.getElementById('eventBody');
            tbody.innerHTML = '';
            events.filter(ev => {
                let match = true;
                if (funcFilter && funcFilter !== 'other') {
                    match = ev.func_code === funcFilter;
                } else if (funcFilter === 'other') {
                    match = !(ev.func_code in {"0x01":1,"0x02":1,"0x03":1,"0x04":1,"0x05":1,"0x06":1,"0x0F":1,"0x10":1});
                }
                if (match && addrFilter) {
                    match = ev.address && ev.address.toString().includes(addrFilter);
                }
                if (match && modOnly) {
                    match = ev.modified;
                }
                return match;
            }).slice(-100).reverse().forEach(ev => {
                const tr = document.createElement('tr');
                if(ev.modified) tr.className = 'modified';
                tr.innerHTML = `<td>${ev.time}</td><td>${ev.direction}</td><td>${ev.func_name} (${ev.func_code})</td><td>${ev.address ?? ''}</td><td>${ev.value ?? ''}</td><td>${ev.modified ? 'Yes' : ''}</td><td>${ev.rule ?? ''}</td>`;
                tbody.appendChild(tr);
            });
        }
        function updateCharts() {
            const funcLabels = Object.keys(funcCounts);
            const funcData = Object.values(funcCounts);
            funcChart.data.labels = funcLabels;
            funcChart.data.datasets[0].data = funcData;
            funcChart.update();
            const ruleLabels = Object.keys(ruleCounts);
            const ruleData = Object.values(ruleCounts);
            ruleChart.data.labels = ruleLabels;
            ruleChart.data.datasets[0].data = ruleData;
            ruleChart.update();
        }
        function clearFilters() {
            document.getElementById('funcFilter').value = '';
            document.getElementById('addrFilter').value = '';
            document.getElementById('modOnly').checked = false;
            updateTable();
        }
        function showAddRule() {
            document.getElementById('addRuleDiv').style.display = '';
        }
        function hideAddRule() {
            document.getElementById('addRuleDiv').style.display = 'none';
        }
        function renderRules() {
            const div = document.getElementById('rules');
            div.innerHTML = '';
            rules.forEach((rule, idx) => {
                const span = document.createElement('span');
                span.className = rule.enabled ? 'rule-enabled' : 'rule-disabled';
                span.innerHTML = `#${idx+1} ${JSON.stringify(rule)} `;
                const toggleBtn = document.createElement('button');
                toggleBtn.textContent = rule.enabled ? 'Disable' : 'Enable';
                toggleBtn.onclick = () => socket.emit('toggle_rule', idx);
                const delBtn = document.createElement('button');
                delBtn.textContent = 'Delete';
                delBtn.onclick = () => socket.emit('delete_rule', idx);
                div.appendChild(span);
                div.appendChild(toggleBtn);
                div.appendChild(delBtn);
                div.appendChild(document.createElement('br'));
            });
        }
        document.getElementById('funcFilter').addEventListener('change', updateTable);
        document.getElementById('addrFilter').addEventListener('input', updateTable);
        document.getElementById('modOnly').addEventListener('change', updateTable);
        document.getElementById('addRuleForm').onsubmit = function(e) {
            e.preventDefault();
            const form = e.target;
            const rule = {
                func_code: form.func_code.value,
                address: form.address.value,
                value: form.value.value,
                new_value: form.new_value.value,
                direction: form.direction.value,
                enabled: true
            };
            socket.emit('add_rule', rule);
            hideAddRule();
            form.reset();
        };
        // YAML edit and upload
        function loadYamlToEditor() {
            fetch('/rules_yaml').then(r => r.text()).then(txt => {
                document.getElementById('yamlText').value = txt;
            });
        }
        function saveYaml() {
            fetch('/rules_yaml', {
                method: 'POST',
                headers: { 'Content-Type': 'text/plain' },
                body: document.getElementById('yamlText').value
            }).then(r => r.text()).then(msg => {
                document.getElementById('yamlMsg').textContent = msg;
                socket.emit('reload_rules');
            });
        }
        function reloadYaml() {
            loadYamlToEditor();
            document.getElementById('yamlMsg').textContent = 'Reloaded.';
            socket.emit('reload_rules');
        }
        document.getElementById('uploadForm').onsubmit = function(e) {
            e.preventDefault();
            const file = document.getElementById('yamlFile').files[0];
            if (!file) return;
            const formData = new FormData();
            formData.append('yamlFile', file);
            fetch('/upload_yaml', { method: 'POST', body: formData })
                .then(r => r.text()).then(msg => {
                    document.getElementById('yamlMsg').textContent = msg;
                    loadYamlToEditor();
                    socket.emit('reload_rules');
                });
        };
        socket.on('mitm_event', function(ev) {
            events.push(ev);
            funcCounts[ev.func_name] = (funcCounts[ev.func_name] || 0) + 1;
            if(ev.rule) ruleCounts[ev.rule] = (ruleCounts[ev.rule] || 0) + 1;
            updateTable();
            updateCharts();
        });
        socket.on('rules', function(r) {
            rules = r;
            renderRules();
            loadYamlToEditor();
        });
        // Chart.js setup
        const ctx = document.getElementById('funcChart').getContext('2d');
        const funcChart = new Chart(ctx, {
            type: 'bar',
            data: { labels: [], datasets: [{ label: 'Requests per Function', data: [], backgroundColor: '#4e79a7' }] },
            options: { responsive: false, plugins: { legend: { display: false } } }
        });
        const ctx2 = document.getElementById('ruleChart').getContext('2d');
        const ruleChart = new Chart(ctx2, {
            type: 'bar',
            data: { labels: [], datasets: [{ label: 'Modifications per Rule', data: [], backgroundColor: '#f28e2b' }] },
            options: { responsive: false, plugins: { legend: { display: false } } }
        });
        // Initial load
        loadYamlToEditor();
    </script>
</body>
</html>
'''

mitm_event_queue = Queue()
mitm_rules = []
mitm_rules_lock = threading.Lock()
def load_mitm_rules_live(yaml_path):
    global mitm_rules
    with mitm_rules_lock:
        with open(yaml_path, 'r') as f:
            mitm_rules = yaml.safe_load(f) or []
            for rule in mitm_rules:
                rule['enabled'] = rule.get('enabled', True)
    return mitm_rules

def save_mitm_rules_live(yaml_path):
    with mitm_rules_lock:
        for rule in mitm_rules:
            if 'enabled' not in rule:
                rule['enabled'] = True
        with open(yaml_path, 'w') as f:
            yaml.safe_dump(mitm_rules, f)

def apply_mitm_rules_live(data, direction):
    global mitm_rules
    applied_rule = None
    with mitm_rules_lock:
        for idx, rule in enumerate(mitm_rules):
            if not rule.get('enabled', True):
                continue
            if rule.get('direction') not in (direction, 'both'):
                continue
            if 'func_code' in rule and len(data) > 7 and data[7] != int(rule['func_code'], 0):
                continue
            if 'address' in rule and len(data) > 9 and data[9] != int(rule['address'], 0):
                continue
            if 'value' in rule and len(data) > 11 and data[11] != int(rule['value'], 0):
                continue
            if 'new_value' in rule and len(data) > 11:
                old = data[11]
                data[11] = int(rule['new_value'], 0)
                applied_rule = f"#{idx+1}"
    return data, applied_rule

def mitm_proxy_with_webui(listen_port, target_ip, target_port, rules_path):
    load_mitm_rules_live(rules_path)
    def proxy_thread():
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', listen_port))
        server.listen(5)
        while True:
            client_sock, client_addr = server.accept()
            print(f"[+] Client connected: {client_addr}")
            server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_sock.connect((target_ip, target_port))
            sockets = [client_sock, server_sock]
            try:
                while True:
                    r, _, _ = select.select(sockets, [], [])
                    for s in r:
                        data = s.recv(4096)
                        if not data:
                            raise Exception("Connection closed")
                        if s is client_sock:
                            direction = 'request'
                            peer = server_sock
                        else:
                            direction = 'response'
                            peer = client_sock
                        mod_data = bytearray(data)
                        applied_rule = None
                        if len(mod_data) > 12 and mod_data[7] in (0x03, 0x06, 0x10):
                            mod_data, applied_rule = apply_mitm_rules_live(mod_data, direction)
                        peer.sendall(bytes(mod_data))
                        # Log event for web UI
                        func_code = mod_data[7] if len(mod_data) > 7 else None
                        func_name = MODBUS_FUNC_CODES.get(func_code, f'Unknown (0x{func_code:02x})') if func_code is not None else ''
                        address = value = None
                        if func_code in (0x01, 0x02, 0x03, 0x04):
                            if len(mod_data) >= 10:
                                address = int.from_bytes(mod_data[8:10], 'big')
                        elif func_code in (0x05, 0x06):
                            if len(mod_data) >= 12:
                                address = int.from_bytes(mod_data[8:10], 'big')
                                value = int.from_bytes(mod_data[10:12], 'big')
                        elif func_code in (0x0F, 0x10):
                            if len(mod_data) >= 10:
                                address = int.from_bytes(mod_data[8:10], 'big')
                        mitm_event_queue.put({
                            'time': time.strftime('%H:%M:%S'),
                            'direction': '→' if direction == 'request' else '←',
                            'func_name': func_name,
                            'func_code': f"0x{func_code:02x}" if func_code is not None else '',
                            'address': address,
                            'value': value,
                            'modified': bool(applied_rule),
                            'rule': applied_rule
                        })
            except Exception as e:
                print(f"[!] Connection closed: {e}")
            finally:
                client_sock.close()
                server_sock.close()
    def event_emitter():
        while True:
            ev = mitm_event_queue.get()
            socketio.emit('mitm_event', ev)
    return proxy_thread, event_emitter

def run_mitm_webui_mode(args):
    listen_port = args.listen_port
    target_ip = args.target_ip
    target_port = args.target_port
    rules_path = args.rules if args.rules else 'mitm_rules.yaml'
    # Ensure the rules file exists
    if not os.path.exists(rules_path):
        with open(rules_path, 'w') as f:
            f.write('[]\n')
    app = Flask(__name__)
    socketio = SocketIO(app, async_mode='threading')
    @app.route('/')
    def index():
        return render_template_string(MITM_UI_HTML)
    @app.route('/rules_yaml', methods=['GET', 'POST'])
    def rules_yaml():
        if request.method == 'POST':
            yaml_text = request.data.decode('utf-8')
            with open(rules_path, 'w') as f:
                f.write(yaml_text)
            load_mitm_rules_live(rules_path)
            socketio.emit('rules', mitm_rules)
            return 'YAML saved.'
        else:
            with open(rules_path, 'r') as f:
                return f.read(), 200, {'Content-Type': 'text/plain'}
    @app.route('/upload_yaml', methods=['POST'])
    def upload_yaml():
        file = request.files.get('yamlFile')
        if file:
            file.save(rules_path)
            load_mitm_rules_live(rules_path)
            socketio.emit('rules', mitm_rules)
            return 'YAML uploaded.'
        return 'No file uploaded.', 400
    @socketio.on('connect')
    def on_connect():
        with mitm_rules_lock:
            socketio.emit('rules', mitm_rules)
    @socketio.on('add_rule')
    def add_rule(rule):
        with mitm_rules_lock:
            mitm_rules.append(rule)
            save_mitm_rules_live(rules_path)
            socketio.emit('rules', mitm_rules)
    @socketio.on('toggle_rule')
    def toggle_rule(idx):
        with mitm_rules_lock:
            mitm_rules[idx]['enabled'] = not mitm_rules[idx].get('enabled', True)
            save_mitm_rules_live(rules_path)
            socketio.emit('rules', mitm_rules)
    @socketio.on('delete_rule')
    def delete_rule(idx):
        with mitm_rules_lock:
            mitm_rules.pop(idx)
            save_mitm_rules_live(rules_path)
            socketio.emit('rules', mitm_rules)
    @socketio.on('reload_rules')
    def reload_rules():
        load_mitm_rules_live(rules_path)
        socketio.emit('rules', mitm_rules)
    proxy_thread, event_emitter = mitm_proxy_with_webui(listen_port, target_ip, target_port, rules_path)
    threading.Thread(target=proxy_thread, daemon=True).start()
    threading.Thread(target=event_emitter, daemon=True).start()
    print(f"[*] MITM Web UI running at http://localhost:5001/\n[*] MITM proxy on 0.0.0.0:{listen_port} → {target_ip}:{target_port}\n")
    socketio.run(app, host='0.0.0.0', port=5001)

def main():
    parser = argparse.ArgumentParser(
        description="""📡 Modbus Tool - Read & Write Utility\n\n""" + modbus_type_info,
        formatter_class=argparse.RawTextHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="mode", help="Mode: read, write, or check")

    # Read subcommand
    read_parser = subparsers.add_parser("read", help="Read values from Modbus device")
    read_parser.add_argument("-i", "--ip", required=True, help="PLC IP address")
    read_parser.add_argument("-p", "--port", type=int, default=502, help="Modbus TCP port (default: 502)")
    read_parser.add_argument("-t", "--type", required=True, help="Memory type: coils[QX], discrete_inputs[IX], holding_registers[QW], input_registers[IW]")
    read_parser.add_argument("-r", "--range", help="Range to read, e.g. 100-110 or 101.0-101.7")
    read_parser.add_argument("-a", "--address", help="Single address to read")
    read_parser.add_argument("-A", "--addresses", help="Comma-separated list of addresses to read, e.g. 100,105,110 or 101.0,102.3")
    read_parser.add_argument("-b", "--bit-address-style", choices=["index", "decimal"], default="decimal", help="Style")
    read_parser.add_argument("-n", "--interval", type=int, default=1, help="Interval between reads (in seconds)")
    read_parser.add_argument("-m", "--monitor", action="store_true", help="Highlight in red when a value changes (monitor mode)")
    read_parser.add_argument('--debug', action='store_true', help='Enable debug output')

    # Write subcommand
    write_parser = subparsers.add_parser("write", help="Write value to Modbus device")
    write_parser.add_argument("-i", "--ip", required=True, help="PLC IP address")
    write_parser.add_argument("-p", "--port", type=int, default=502, help="Modbus TCP port (default: 502)")
    write_parser.add_argument("-t", "--type", required=True, help="Memory type: coils[QX], holding_registers[QW]")
    write_parser.add_argument("-a", "--address", help="Address to write to. Format: address:value, e.g. 100:1")
    write_parser.add_argument("-A", "--addresses", help="Comma-separated address:value pairs, e.g. 100:1,105:0,110:1 or 101.0:1,102.3:0")
    write_parser.add_argument("-b", "--bit-address-style", choices=["index", "decimal"], default="decimal", help="Style")
    write_parser.add_argument("-l", "--loop", action="store_true", help="Continuously write in a loop. Default is 1 second interval.")
    write_parser.add_argument("-n", "--interval", type=int, default=1, help="Interval between writes (in seconds)")
    write_parser.add_argument('--debug', action='store_true', help='Enable debug output')

    # Check subcommand
    check_parser = subparsers.add_parser("check", help="Check connectivity to Modbus device(s)")
    check_parser.add_argument("-I", "--ips", help="Comma-separated list of IP[:port], e.g. 1.1.1.1:502,1.1.1.2:5020. If port is omitted, defaults to 502.")
    check_parser.add_argument("-i", "--ip", help="PLC IP address or IP:PORT (legacy, use --ips for multiple)")

    # Monitor subcommand
    monitor_parser = subparsers.add_parser("monitor", help="Passive Modbus TCP traffic monitor (packet sniffer)")
    monitor_parser.add_argument('--ips', required=True, help='Comma-separated list of IPs to monitor (e.g. 192.168.1.10,192.168.1.20)')
    monitor_parser.add_argument('--port', type=int, default=502, help='Modbus TCP port (default: 502)')
    monitor_parser.add_argument('--verbose', action='store_true', help='Show full packet details (HEX/ASCII dumps)')
    monitor_parser.add_argument('--web-dashboard', action='store_true', help='Launch a web dashboard for live monitoring (with filters and charts)')

    # MITM subcommand
    mitm_parser = subparsers.add_parser("mitm", help="MITM TCP proxy for Modbus with packet modification via YAML rules")
    mitm_parser.add_argument('--listen-port', type=int, default=502, help='Local port to listen for Modbus client (default: 502)')
    mitm_parser.add_argument('--target-ip', required=True, help='Target Modbus server IP (PLC)')
    mitm_parser.add_argument('--target-port', type=int, required=True, help='Target Modbus server port (usually 502)')
    mitm_parser.add_argument('--rules', help='YAML file with MITM modification rules')
    mitm_parser.add_argument('--web-ui', action='store_true', help='Launch a web UI for MITM monitoring and rule management (on port 5001)')

    # Show help if no arguments are provided
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(0)

    args = parser.parse_args()

    # Show subparser help if required arguments are missing
    if args.mode is None:
        parser.print_help(sys.stderr)
        sys.exit(0)
    if args.mode == "read":
        if not (hasattr(args, 'ip') and hasattr(args, 'type') and args.ip and args.type):
            read_parser.print_help(sys.stderr)
            sys.exit(0)
        run_read_mode(args)
    elif args.mode == "write":
        if not (hasattr(args, 'ip') and hasattr(args, 'type') and args.ip and args.type):
            write_parser.print_help(sys.stderr)
            sys.exit(0)
        run_write_mode(args)
    elif args.mode == "check":
        if not ((hasattr(args, 'ip') and args.ip) or (hasattr(args, 'ips') and args.ips)):
            check_parser.print_help(sys.stderr)
            sys.exit(0)
        run_check_mode(args)
    elif args.mode == "monitor":
        if hasattr(args, 'web_dashboard') and args.web_dashboard:
            run_web_dashboard_mode(args)
        else:
            run_monitor_mode(args)
    elif args.mode == "mitm":
        if hasattr(args, 'web_ui') and args.web_ui:
            run_mitm_webui_mode(args)
        else:
            run_mitm_mode(args)

if __name__ == "__main__":
    main()