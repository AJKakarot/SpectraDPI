# SpectraDPI

**Multi-threaded Deep Packet Inspection (DPI) & Zero-Decryption Traffic Filtering Engine** built with **Java 17**, **Spring Boot 3.5**, **React + Vite**, **JUnit 5**, and **Docker**.

SpectraDPI reads `.pcap` packet captures (Wireshark / `tcpdump`), decodes Ethernet, IPv4, TCP, and UDP layers, inspects application payloads without decrypting TLS traffic (extracting TLS `ClientHello` SNI, HTTP `Host` headers, and UDP DNS queries), enforces live blocking rules, and exports filtered `.pcap` traces alongside flow analytics.

---

## Architecture

```text
PCAP Input ──► PcapReader & PacketParser (L2 / L3 / L4 + 5-Tuple)
                   │
                   ▼  hash(5-tuple) % numLoadBalancers
           LoadBalancer Threads (LB0 .. LBn)
                   │
                   ▼  mixedHash(5-tuple) % fpsPerLb
           FastPathProcessor Threads (FP0 .. FPm)
             ├── Per-worker ConnectionTracker (lock-free, LRU eviction)
             ├── L7 Inspection (SNIExtractor, HTTPHostExtractor, DNSExtractor)
             └── RuleManager (IP, App, Port, Wildcard Domain via ReadWriteLock)
                   │
                   ▼
           Output Queue ──► PcapWriter (filtered .pcap) + REST API / React UI
```

---

## Key Features

- **Zero-Decryption L7 Classification**: Extracts TLS `ClientHello` Server Name Indication (SNI), HTTP `Host` headers, and DNS queries across 18+ application signatures (`YouTube`, `Google`, `Facebook`, `Instagram`, `Twitter/X`, `Netflix`, `Amazon`, `Microsoft`, `Apple`, `WhatsApp`, `Telegram`, `TikTok`, `Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`).
- **Multi-Threaded Consistent Routing**: Two-tier `LoadBalancer` → `FastPathProcessor` pipeline guarantees all packets for a 5-tuple flow land on the same worker thread, avoiding flow-table lock contention.
- **Live Rule Engine**: Thread-safe `RuleManager` (`ReentrantReadWriteLock`) supporting Source IP, Application, Destination Port, and wildcard Domain (`*.tiktok.com`) rules.
- **Spring Boot REST API & React Console**: Night-mode React + Tailwind dashboard for uploading `.pcap` files, running the built-in `test_dpi.pcap` sample trace, managing blocking rules, inspecting packet-level decisions, and downloading filtered `.pcap` files.
- **Reproducible Test Suite & Docker Packaging**: 5 JUnit 5 test suites (`mvn test`), synthetic traffic generator (`generate_test_pcap.py`), and a multi-stage `Dockerfile` + `docker-compose.yml`.

---

## Project Structure

```text
SpectraDPI/
├── Dockerfile
├── docker-compose.yml
├── generate_test_pcap.py        # Generates sample test_dpi.pcap (77 packets)
├── test_dpi.pcap                # Built-in sample capture (TLS SNI, HTTP, DNS, blocked IP)
├── frontend/                    # React + Vite + Tailwind web dashboard
│   ├── src/
│   │   ├── App.jsx
│   │   ├── api.js
│   │   └── components/
│   └── vite.config.js           # Builds directly into java/src/main/resources/static
└── java/
    ├── pom.xml                  # Java 17 + Spring Boot 3.5.5 + JUnit 5
    └── src/
        ├── main/java/com/packetanalyzer/
        │   ├── pcap/            # PcapReader, PcapWriter, PCAP headers
        │   ├── parser/          # PacketParser (Ethernet, IPv4, TCP, UDP)
        │   ├── dpi/             # DPIEngine, LoadBalancer, FastPathProcessor, SNIExtractor, RuleManager
        │   ├── web/             # DpiWebApplication, DpiController, DpiWebService
        │   └── app/             # CLI runners (MainDPI, MainWorking, MainSimple, MainPacketAnalyzer)
        └── test/java/com/packetanalyzer/
            ├── dpi/             # SNIExtractorTest, RuleManagerTest, DPIEngineTest
            ├── parser/          # PacketParserTest
            └── web/             # DpiControllerTest
```

---

## Quick Start

### 1. Run with Docker (Recommended)
```bash
docker compose up --build
```
Open `http://localhost:8080`.

### 2. Run Locally (Maven + Node)
```bash
# Build React UI into Spring Boot static resources
cd frontend && npm ci && npm run build && cd ..

# Run JUnit 5 test suite
cd java && mvn test

# Start Spring Boot + UI on http://localhost:8080
mvn spring-boot:run
```

### 3. Run via CLI
```bash
cd java && mvn -q compile && cd ..
java -cp java/target/classes com.packetanalyzer.app.MainDPI test_dpi.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
```

---

## REST API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Server health and sample PCAP metadata |
| `GET` | `/api/apps` | List supported application signatures |
| `GET` / `POST` / `DELETE` | `/api/rules` | Inspect, add, or remove blocking rules |
| `DELETE` | `/api/rules/all` | Clear all active rules |
| `POST` | `/api/analyze/sample` | Run DPI on built-in `test_dpi.pcap` |
| `POST` | `/api/analyze/upload` | Upload and analyze a custom `.pcap` file |
| `GET` | `/api/jobs/{jobId}/output.pcap` | Download filtered `.pcap` output |
