# Modbus All-in-One Tool

A comprehensive Python-based command-line tool for interacting with Modbus TCP devices. This tool supports reading, writing, connectivity checking, DoS testing, and AI-assisted troubleshooting for industrial control systems (ICS) and operational technology (OT) environments.

## Features

- **Multi-Device Support**: Interact with multiple Modbus devices simultaneously
- **Read Operations**: Read coils, discrete inputs, holding registers, and input registers
- **Write Operations**: Write to coils and holding registers with automatic verification
- **Connectivity Testing**: Check connectivity to Modbus devices
- **DoS Testing**: Multiple denial-of-service attack modes for security testing
- **AI Integration**: Optional LLM integration (Ollama/GPT-2) for troubleshooting and guidance
- **Interactive Chat Mode**: Ask questions about Modbus, ICS/OT security, and tool usage
- **Address Conversion**: Convert between logical numbers and protocol-specific address formats
- **Monitoring Mode**: Real-time monitoring with change detection and color-coded output

## Installation

### Prerequisites

```bash
# Python 3.7+
python3 --version

# Install required Python packages
pip install pymodbus requests
```

### Optional Dependencies

For AI features:
```bash
# For Ollama support (recommended)
# Install Ollama from https://ollama.ai/
# Then pull the model:
ollama pull mistral-nemo:12b

# For GPT-2 support
pip install transformers torch
```

For DoS testing features:
```bash
# For Scapy-based attacks
pip install scapy scapy-modbus

# For Ettercap-based attacks (Linux/macOS)
sudo apt-get install ettercap-text-only  # Debian/Ubuntu
brew install ettercap                     # macOS
```

## Modbus Data Types

The tool supports the following Modbus data types:

| Type | Alias | Description | Access |
|------|-------|-------------|--------|
| **Coils** | QX | Single bit (Boolean: 0/1, true/false) | Read/Write |
| **Discrete Inputs** | IX | Single bit (Boolean: 0/1, true/false) | Read-Only |
| **Holding Registers** | QW | 16-bit unsigned integer (0-65535) | Read/Write |
| **Input Registers** | IW | 16-bit unsigned integer (0-65535) | Read-Only |

## Usage

### Basic Syntax

```bash
./modbus_all_in_one.py <mode> [options]
```

### Modes

- `read` - Read values from Modbus devices
- `write` - Write values to Modbus devices
- `check` - Check connectivity to Modbus devices
- `dos` - Perform denial-of-service attacks (for security testing)
- `chat` - Interactive chat with AI assistant
- `convert` - Convert address formats

---

## Read Mode

Read data from one or more Modbus devices.

### Basic Examples

```bash
# Read a single coil
./modbus_all_in_one.py read --ips 192.168.1.10 -t coils -a 100.0

# Read a range of holding registers
./modbus_all_in_one.py read --ips 192.168.1.10 -t holding_registers -r 100-110

# Read multiple specific addresses
./modbus_all_in_one.py read --ips 192.168.1.10 -t coils -A 100.0,100.1,100.2

# Read from multiple devices
./modbus_all_in_one.py read --ips 192.168.1.10:502,192.168.1.11:502 -t holding_registers -r 100-105
```

### Monitoring Mode

```bash
# Monitor with change detection (updates only when values change)
./modbus_all_in_one.py read --ips 192.168.1.10 -t coils -a 100.0 -m

# Continuous monitoring with 2-second interval
./modbus_all_in_one.py read --ips 192.168.1.10 -t holding_registers -r 100-110 -n 2
```

### Read Options

| Option | Description |
|--------|-------------|
| `--ips` | Comma-separated list of IP[:port] (required) |
| `-t, --type` | Memory type: coils, discrete_inputs, holding_registers, input_registers (or QX, IX, QW, IW) |
| `-r, --range` | Range to read (e.g., 100-110 or 101.0-101.7) |
| `-a, --address` | Single address to read |
| `-A, --addresses` | Comma-separated list of addresses |
| `-b, --bit-address-style` | Address style: index or decimal (default: decimal) |
| `-n, --interval` | Interval between reads in seconds (default: 1) |
| `-m, --monitor` | Enable monitoring mode with change detection |
| `--use-ollama` | Use Ollama for AI suggestions |
| `--use-gpt2` | Use GPT-2 for AI suggestions |
| `--ai-debug` | Enable debug output for AI queries |

---

## Write Mode

Write data to Modbus devices with automatic read-back verification.

### Basic Examples

```bash
# Write to a single coil
./modbus_all_in_one.py write --ips 192.168.1.10 -t coils -a 100.0:1

# Write to a holding register
./modbus_all_in_one.py write --ips 192.168.1.10 -t holding_registers -a 100:12345

# Write to multiple addresses
./modbus_all_in_one.py write --ips 192.168.1.10 -t coils -A 100.0:1,100.1:0,100.2:1

# Write to multiple devices
./modbus_all_in_one.py write --ips 192.168.1.10,192.168.1.11 -t holding_registers -a 100:500
```

### Continuous Writing

```bash
# Write in a loop with 1-second interval
./modbus_all_in_one.py write --ips 192.168.1.10 -t coils -a 100.0:1 -l

# Write in a loop with custom interval
./modbus_all_in_one.py write --ips 192.168.1.10 -t holding_registers -a 100:1000 -l -n 5
```

### Write Options

| Option | Description |
|--------|-------------|
| `--ips` | Comma-separated list of IP[:port] (required) |
| `-t, --type` | Memory type: coils or holding_registers (or QX, QW) |
| `-a, --address` | Address:value pair (e.g., 100:1) |
| `-A, --addresses` | Comma-separated address:value pairs |
| `-b, --bit-address-style` | Address style: index or decimal (default: decimal) |
| `-l, --loop` | Continuously write in a loop |
| `-n, --interval` | Interval between writes in seconds (default: 1) |
| `--use-ollama` | Use Ollama for AI suggestions |
| `--use-gpt2` | Use GPT-2 for AI suggestions |
| `--ai-debug` | Enable debug output for AI queries |

### Accepted Values for Coils

- Boolean: `true`, `false`
- String: `on`, `off`
- Integer: `1`, `0`

---

## Check Mode

Test connectivity to Modbus devices.

### Examples

```bash
# Check single device
./modbus_all_in_one.py check --ips 192.168.1.10

# Check multiple devices
./modbus_all_in_one.py check --ips 192.168.1.10:502,192.168.1.11:502,192.168.1.12:503
```

### Check Options

| Option | Description |
|--------|-------------|
| `--ips` | Comma-separated list of IP[:port] (required) |
| `--use-ollama` | Use Ollama for AI suggestions on connection failures |
| `--use-gpt2` | Use GPT-2 for AI suggestions |
| `--ai-debug` | Enable debug output for AI queries |

---

## DoS Mode

**⚠️ WARNING: Use only in authorized security testing environments!**

Perform denial-of-service attacks for security testing and penetration testing.

### Attack Types

#### 1. Modbus TCP Flood

Flood the target with legitimate Modbus read requests.

```bash
./modbus_all_in_one.py dos --ips 192.168.1.10 \
  --attack-type modbus-tcp-flood \
  --type holding_registers \
  --address 100 \
  --count 10 \
  --duration 30 \
  --rate 100
```

#### 2. Invalid Function Code

Send invalid Modbus function codes to test device resilience.

```bash
./modbus_all_in_one.py dos --ips 192.168.1.10 \
  --attack-type invalid-func-code \
  --type coils \
  --address 100 \
  --invalid-codes 0x99,0xff,0xaa \
  --duration 30 \
  --rate 50
```

#### 3. Scapy Write Register Attack

Raw packet injection using Scapy (requires root/sudo).

```bash
sudo ./modbus_all_in_one.py dos --ips 192.168.1.10 \
  --attack-type scapy-write-register \
  --register-address 100 \
  --register-value 9999 \
  --unit-id 1 \
  --duration 30 \
  --rate 100
```

#### 4. Ettercap Block

Block Modbus traffic using Ettercap filters (requires root/sudo).

```bash
sudo ./modbus_all_in_one.py dos --ips 192.168.1.10:502 \
  --attack-type ettercap-block \
  --interface eth0 \
  --duration 60
```

#### 5. Ettercap Custom Filter

Use a custom Ettercap filter for advanced MITM attacks.

```bash
sudo ./modbus_all_in_one.py dos \
  --attack-type ettercap-filter \
  --filter-file /path/to/custom.filter \
  --interface eth0 \
  --duration 60
```

### DoS Options

| Option | Description |
|--------|-------------|
| `--ips` | Comma-separated list of IP[:port] |
| `--attack-type` | Attack type (required): modbus-tcp-flood, invalid-func-code, scapy-write-register, ettercap-block, ettercap-filter |
| `--type` | Memory type (for flood/invalid-func-code) |
| `--duration` | Attack duration in seconds (default: 10) |
| `--rate` | Requests per second (default: 50) |
| `--address` | Address to use (supports bit-style) |
| `--count` | Count/quantity (default: 1) |
| `--invalid-codes` | Comma-separated hex codes (default: 0x99,0xff) |
| `--interface` | Network interface for Ettercap |
| `--filter-file` | Path to custom Ettercap filter |
| `--register-address` | Register address (for scapy-write-register) |
| `--register-value` | Register value (for scapy-write-register) |
| `--unit-id` | Modbus unit ID (default: 1) |

---

## Chat Mode

Interactive AI-assisted chat for Modbus questions and troubleshooting.

### Examples

```bash
# Start chat with Ollama
./modbus_all_in_one.py chat --use-ollama

# Start chat with GPT-2
./modbus_all_in_one.py chat --use-gpt2

# Enable debug mode
./modbus_all_in_one.py chat --use-ollama --ai-debug
```

### Chat Features

- Ask questions about Modbus protocol
- Get help with ICS/OT security
- Learn about Modbus attacks and defenses
- Get troubleshooting assistance
- Type `exit` to quit

---

## Convert Mode

Convert logical numbers to protocol-specific address formats.

### Examples

```bash
# Convert coil number to address
./modbus_all_in_one.py convert --type coils --number 0 --start-address 100
# Output: Coil #0 → Address: %QX100.0

# Convert holding register number to address
./modbus_all_in_one.py convert --type qw --number 5 --start-address 100
# Output: Holding Register #5 → Address: %QW105

# Convert discrete input number to address
./modbus_all_in_one.py convert --type discrete_inputs --number 8 --start-address 100
# Output: Discrete Input #8 → Address: %IX101.0

# Convert input register number to address
./modbus_all_in_one.py convert --type iw --number 10 --start-address 200
# Output: Input Register #10 → Address: %IW210
```

### Convert Options

| Option | Description |
|--------|-------------|
| `--type` | Type: coils/qx, holding_registers/qw, discrete_inputs/ix, input_registers/iw (required) |
| `--number` | 0-based index number (required) |
| `--start-address` | Starting address (default: 100) |

---

## Address Formats

### Bit-Style Addressing (Decimal)

For coils and discrete inputs:
- Format: `<byte>.<bit>`
- Example: `100.0` = byte 100, bit 0
- Example: `101.7` = byte 101, bit 7

### Register Addressing

For holding and input registers:
- Format: `<register>`
- Example: `100` = register 100
- Example: `12345` = register 12345

### Protocol-Specific Formats

- **%QX**: Coils (e.g., %QX100.0)
- **%IX**: Discrete Inputs (e.g., %IX100.0)
- **%QW**: Holding Registers (e.g., %QW100)
- **%IW**: Input Registers (e.g., %IW100)

---

## AI Integration

### Ollama Setup (Recommended)

1. Install Ollama from https://ollama.ai/
2. Pull the model:
   ```bash
   ollama pull mistral-nemo:12b
   ```
3. Ensure Ollama is running (default: http://localhost:11434)
4. Use `--use-ollama` flag with any command

### GPT-2 Setup

1. Install transformers:
   ```bash
   pip install transformers torch
   ```
2. Use `--use-gpt2` flag with any command

### AI Features

- **Automatic Error Suggestions**: Get AI-powered suggestions when connection or operation errors occur
- **Interactive Chat**: Ask questions about Modbus, ICS security, and tool usage
- **Context-Aware Help**: AI understands your current operation and provides relevant guidance

---

## Advanced Examples

### Multi-Device Monitoring

Monitor multiple PLCs simultaneously with color-coded output:

```bash
./modbus_all_in_one.py read \
  --ips 192.168.1.10:502,192.168.1.11:502,192.168.1.12:502 \
  -t holding_registers \
  -r 100-110 \
  -m \
  -n 1
```

### Automated Testing Script

```bash
#!/bin/bash
# Check connectivity
./modbus_all_in_one.py check --ips 192.168.1.10

# Read current values
./modbus_all_in_one.py read --ips 192.168.1.10 -t holding_registers -r 100-105

# Write test values
./modbus_all_in_one.py write --ips 192.168.1.10 -t holding_registers -A 100:1000,101:2000

# Verify write
./modbus_all_in_one.py read --ips 192.168.1.10 -t holding_registers -r 100-101
```

### Security Testing Workflow

```bash
# 1. Check connectivity
./modbus_all_in_one.py check --ips 192.168.1.10

# 2. Enumerate registers
./modbus_all_in_one.py read --ips 192.168.1.10 -t holding_registers -r 0-100

# 3. Test DoS resilience
sudo ./modbus_all_in_one.py dos --ips 192.168.1.10 \
  --attack-type modbus-tcp-flood \
  --type holding_registers \
  --address 100 \
  --duration 10 \
  --rate 50

# 4. Test invalid function codes
./modbus_all_in_one.py dos --ips 192.168.1.10 \
  --attack-type invalid-func-code \
  --type coils \
  --address 0 \
  --duration 10
```

---

## Troubleshooting

### Connection Issues

```bash
# Use AI assistance for connection problems
./modbus_all_in_one.py check --ips 192.168.1.10 --use-ollama

# Check if Modbus port is open
nc -zv 192.168.1.10 502

# Verify network connectivity
ping 192.168.1.10
```

### Permission Issues (DoS Mode)

Some DoS attacks require root privileges:

```bash
# Use sudo for Scapy and Ettercap attacks
sudo ./modbus_all_in_one.py dos --attack-type scapy-write-register ...
sudo ./modbus_all_in_one.py dos --attack-type ettercap-block ...
```

### AI Not Working

```bash
# For Ollama: Check if service is running
curl http://localhost:11434/api/generate

# For GPT-2: Ensure transformers is installed
pip install transformers torch

# Enable debug mode to see AI communication
./modbus_all_in_one.py read --ips 192.168.1.10 -t coils -a 0 --use-ollama --ai-debug
```

---

## Security Considerations

⚠️ **IMPORTANT SECURITY WARNINGS:**

1. **Authorization Required**: Only use DoS and attack features in authorized testing environments
2. **Production Systems**: Never test on production ICS/OT systems without proper authorization and change control
3. **Network Isolation**: Perform security testing in isolated lab environments
4. **Legal Compliance**: Ensure compliance with all applicable laws and regulations
5. **Backup and Recovery**: Have backup and recovery procedures in place before testing
6. **Impact Assessment**: Understand the potential impact of attacks on target systems

---

## Use Cases

### Industrial Automation
- Monitor PLC register values in real-time
- Write setpoints to control systems
- Verify communication with field devices

### Security Testing
- Penetration testing of Modbus devices
- Resilience testing against DoS attacks
- Security assessment of ICS/OT networks

### Development and Debugging
- Test Modbus client/server implementations
- Debug communication issues
- Validate register mappings

### Training and Education
- Learn Modbus protocol
- Understand ICS/OT security
- Practice security testing techniques

---

## Contributing

Contributions are welcome! Please ensure:
- Code follows existing style and conventions
- Security features include appropriate warnings
- Documentation is updated for new features
- Testing is performed in safe environments

---

## License

This tool is provided for educational and authorized security testing purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations.

---

## Disclaimer

This tool is designed for authorized security testing, research, and educational purposes. The authors are not responsible for any misuse or damage caused by this tool. Always obtain proper authorization before testing any systems you do not own.

---

## Support

For questions, issues, or feature requests:
- Use the built-in chat mode: `./modbus_all_in_one.py chat --use-ollama`
- Review the examples in this README
- Check the help for each mode: `./modbus_all_in_one.py <mode> --help`

---

## Version History

- **Current Version**: Full-featured Modbus tool with multi-device support, AI integration, and comprehensive attack modes
- **Features**: Read, Write, Check, DoS, Chat, Convert modes with Ollama/GPT-2 integration
