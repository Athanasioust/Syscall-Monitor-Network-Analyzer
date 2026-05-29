# linux-process-monitor — Syscall Monitor & Network Analyzer

A pair of Linux systems security tools written in C:

1. **`monitor`** — A `ptrace`-based process monitor that traces syscalls of a target executable in real time and writes a structured log report.
2. **`analyze`** — A PCAP network packet analyzer that filters and summarizes traffic for a given IP address.

A sample **`test_program`** is included to demonstrate the monitor in action.

---

## Tools Overview

### 1. `monitor` — Process Syscall Monitor

Attaches to a target process using `ptrace` and intercepts system calls at runtime. It logs notable events to stdout and to `report.txt`.

**Detected events:**
| Event | Syscall |
|---|---|
| File open | `open`, `openat` |
| File read | `read` |
| File write | `write` |
| Memory mapping | `mmap` (logged once, first occurrence) |
| Network send | `sendto` |
| Process exit | — |

**Computed at startup:**
- MD5 hash of the target binary
- SHA256 hash of the target binary
- Printable strings extracted from the binary (like the `strings` utility)

---

### 2. `analyze` — PCAP Packet Analyzer

Reads an offline `.pcap` capture file and filters packets by IP address, printing per-packet details and a final summary.

**Output includes:**
- Source and destination IPs
- Packet length in bytes
- Protocol (TCP / UDP / Other)
- Totals: packet count, data volume, TCP count, UDP count

---

### 3. `test_program` — Monitor Demo Target

A small program that exercises file I/O, anonymous `mmap`, and a UDP `sendto`, designed to produce interesting output when run under `monitor`.

---

## Dependencies

### `monitor`
- OpenSSL (`libssl`, `libcrypto`) — for MD5 and SHA256 hashing
- Linux `ptrace` API (Linux only, x86-64)

Install on Debian/Ubuntu:
```bash
sudo apt install libssl-dev
```

### `analyze`
- `libpcap` — for reading `.pcap` files

Install on Debian/Ubuntu:
```bash
sudo apt install libpcap-dev
```

---

## Build

### Build `monitor`
```bash
gcc -Wall -O2 monitor.c -o monitor -lssl -lcrypto
```

Or use the provided Makefile:
```bash
make
```

### Build `analyze`
```bash
gcc -Wall -O2 analyze.c -o analyze -lpcap
```

### Build `test_program`
```bash
gcc -Wall -O2 test_program.c -o test_program
```

---

## Run

### Monitor a program

```bash
./monitor ./test_program
```

The monitor will:
1. Print file hash info and extracted strings for `test_program`
2. Trace all syscalls made during execution
3. Write a full log to `report.txt`

**Example output:**
```
[INFO] [30-May-26 14:22:01] Subprocess made file access (open)
[INFO] [30-May-26 14:22:01] Subprocess made file access (write)
[INFO] [30-May-26 14:22:01] Subprocess called `mmap` for the first time
[INFO] [30-May-26 14:22:01] Subprocess interacted with network
[INFO] [30-May-26 14:22:01] Subprocess exited
```

The log is also written to `report.txt` in the current directory.

---

### Analyze a PCAP file

```bash
./analyze capture.pcap 192.168.1.10
```

**Example output:**
```
[INFO] Filtering traffic of 192.168.1.10
Packet: 192.168.1.10 -> 8.8.8.8 | Length: 74 bytes | Protocol: TCP
Packet: 8.8.8.8 -> 192.168.1.10 | Length: 66 bytes | Protocol: TCP

[INFO] Packet Analysis Complete
Total Packets: 2
Total Data: 140 bytes
TCP Packets: 2
UDP Packets: 0
```

---

## Notes

- `monitor` uses the `ptrace` API and requires a Linux x86-64 system. It will not work on macOS or Windows (including WSL with some configurations).
- `analyze` expects standard Ethernet-framed IP packets in the PCAP file. Non-IP traffic is skipped.
- Running `monitor` on a program that spawns child processes will only trace the direct child.

---

## File Structure

```
linux-process-monitor/
├── monitor.c           # ptrace-based syscall monitor
├── analyze.c           # PCAP network packet analyzer
├── test_program.c      # Sample target for the monitor
├── Makefile            # Builds monitor
└── report.txt          # Generated at runtime by monitor
```

---

## Author

Stylianos Athanasiou — CSD4581
