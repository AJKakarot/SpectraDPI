package com.packetanalyzer.app;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HTTPHostExtractor;
import com.packetanalyzer.dpi.SNIExtractor;
import com.packetanalyzer.dpi.ThreadSafeQueue;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Java port of src/dpi_mt.cpp: standalone multi-threaded DPI Engine v2.0.
 */
public class DpiMtMain {

    private static class Packet {
        long id;
        long tsSec;
        long tsUsec;
        FiveTuple tuple;
        byte[] data;
        int tcpFlags;
        int payloadOffset;
        int payloadLength;
    }

    private static class FlowEntry {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
        boolean classified = false;
    }

    private static class Rules {
        private final Set<Integer> blockedIps = new HashSet<>();
        private final Set<AppType> blockedApps = new HashSet<>();
        private final List<String> blockedDomains = new ArrayList<>();

        synchronized void blockIP(String ip) {
            blockedIps.add(FiveTuple.parseIp(ip));
            System.out.println("[Rules] Blocked IP: " + ip);
        }

        synchronized void blockApp(String app) {
            Optional<AppType> parsed = AppType.fromDisplayName(app);
            if (parsed.isPresent()) {
                blockedApps.add(parsed.get());
                System.out.println("[Rules] Blocked app: " + app);
            } else {
                System.err.println("[Rules] Unknown app: " + app);
            }
        }

        synchronized void blockDomain(String domain) {
            blockedDomains.add(domain);
            System.out.println("[Rules] Blocked domain: " + domain);
        }

        synchronized boolean isBlocked(int srcIp, AppType app, String sni) {
            if (blockedIps.contains(srcIp)) return true;
            if (blockedApps.contains(app)) return true;
            if (sni != null && !sni.isEmpty()) {
                for (String dom : blockedDomains) {
                    if (sni.contains(dom)) return true;
                }
            }
            return false;
        }
    }

    private static class Stats {
        final AtomicLong totalPackets = new AtomicLong(0);
        final AtomicLong totalBytes = new AtomicLong(0);
        final AtomicLong forwarded = new AtomicLong(0);
        final AtomicLong dropped = new AtomicLong(0);
        final AtomicLong tcpPackets = new AtomicLong(0);
        final AtomicLong udpPackets = new AtomicLong(0);

        final Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        final Map<String, AppType> detectedSnis = new HashMap<>();

        synchronized void recordApp(AppType app, String sni) {
            appCounts.merge(app, 1L, Long::sum);
            if (sni != null && !sni.isEmpty()) {
                detectedSnis.put(sni, app);
            }
        }
    }

    private static class FastPath {
        private final int id;
        private final Rules rules;
        private final Stats stats;
        private final ThreadSafeQueue<Packet> outputQueue;
        private final ThreadSafeQueue<Packet> inputQueue = new ThreadSafeQueue<>(10000);
        private final Map<FiveTuple, FlowEntry> flows = new HashMap<>();
        private final AtomicBoolean running = new AtomicBoolean(false);
        private final AtomicLong processed = new AtomicLong(0);
        private Thread thread;

        FastPath(int id, Rules rules, Stats stats, ThreadSafeQueue<Packet> outputQueue) {
            this.id = id;
            this.rules = rules;
            this.stats = stats;
            this.outputQueue = outputQueue;
        }

        void start() {
            running.set(true);
            thread = new Thread(this::run, "FP2-" + id);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            if (thread != null) {
                try {
                    thread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        ThreadSafeQueue<Packet> queue() {
            return inputQueue;
        }

        long processed() {
            return processed.get();
        }

        private void run() {
            while (running.get() || !inputQueue.isEmpty()) {
                Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    if (!running.get()) break;
                    continue;
                }
                processed.incrementAndGet();
                Packet pkt = pktOpt.get();

                FlowEntry flow = flows.computeIfAbsent(pkt.tuple, t -> {
                    FlowEntry f = new FlowEntry();
                    f.tuple = t;
                    return f;
                });
                flow.packets++;
                flow.bytes += pkt.data.length;

                if (!flow.classified) {
                    classifyFlow(pkt, flow);
                }
                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(pkt.tuple.srcIp, flow.appType, flow.sni);
                }

                stats.recordApp(flow.appType, flow.sni);

                if (flow.blocked) {
                    stats.dropped.incrementAndGet();
                } else {
                    stats.forwarded.incrementAndGet();
                    outputQueue.push(pkt);
                }
            }
        }

        private void classifyFlow(Packet pkt, FlowEntry flow) {
            if (pkt.tuple.dstPort == 443 && pkt.payloadLength > 5) {
                Optional<String> sni = SNIExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (sni.isPresent()) {
                    flow.sni = sni.get();
                    flow.appType = AppType.fromSni(sni.get());
                    flow.classified = true;
                    return;
                }
            }
            if (pkt.tuple.dstPort == 80 && pkt.payloadLength > 10) {
                Optional<String> host = HTTPHostExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (host.isPresent()) {
                    flow.sni = host.get();
                    flow.appType = AppType.fromSni(host.get());
                    flow.classified = true;
                    return;
                }
            }
            if (pkt.tuple.dstPort == 53 || pkt.tuple.srcPort == 53) {
                flow.appType = AppType.DNS;
                flow.classified = true;
                return;
            }
            if (pkt.tuple.dstPort == 443) {
                flow.appType = AppType.HTTPS;
            } else if (pkt.tuple.dstPort == 80) {
                flow.appType = AppType.HTTP;
            }
        }
    }

    private static class LoadBalancer {
        private final int id;
        private final List<FastPath> fps;
        private final ThreadSafeQueue<Packet> inputQueue = new ThreadSafeQueue<>(10000);
        private final AtomicBoolean running = new AtomicBoolean(false);
        private final AtomicLong dispatched = new AtomicLong(0);
        private Thread thread;

        LoadBalancer(int id, List<FastPath> fps) {
            this.id = id;
            this.fps = fps;
        }

        void start() {
            running.set(true);
            thread = new Thread(this::run, "LB2-" + id);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            if (thread != null) {
                try {
                    thread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        ThreadSafeQueue<Packet> queue() {
            return inputQueue;
        }

        long dispatched() {
            return dispatched.get();
        }

        private void run() {
            while (running.get() || !inputQueue.isEmpty()) {
                Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    if (!running.get()) break;
                    continue;
                }
                Packet pkt = pktOpt.get();
                long h = pkt.tuple.unsignedHash();
                long mixed = ((h ^ (h >>> 16)) * 0x45d9f3bL) & 0xFFFFFFFFL;
                int fpIdx = (int) (mixed % fps.size());
                fps.get(fpIdx).queue().push(pkt);
                dispatched.incrementAndGet();
            }
        }
    }

    public static class Config {
        public int numLbs = 2;
        public int fpsPerLb = 2;
    }

    private final Rules rules = new Rules();
    private final Stats stats = new Stats();
    private final ThreadSafeQueue<Packet> outputQueue = new ThreadSafeQueue<>(10000);
    private final List<FastPath> fps = new ArrayList<>();
    private final List<LoadBalancer> lbs = new ArrayList<>();

    public DpiMtMain(Config cfg) {
        int totalFps = cfg.numLbs * cfg.fpsPerLb;

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Multi-threaded)                 ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d     ║%n",
                cfg.numLbs, cfg.fpsPerLb, totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        for (int i = 0; i < totalFps; i++) {
            fps.add(new FastPath(i, rules, stats, outputQueue));
        }
        for (int lb = 0; lb < cfg.numLbs; lb++) {
            int start = lb * cfg.fpsPerLb;
            List<FastPath> lbFps = new ArrayList<>(cfg.fpsPerLb);
            for (int i = 0; i < cfg.fpsPerLb; i++) {
                lbFps.add(fps.get(start + i));
            }
            lbs.add(new LoadBalancer(lb, lbFps));
        }
    }

    public void blockIP(String ip) { rules.blockIP(ip); }
    public void blockApp(String app) { rules.blockApp(app); }
    public void blockDomain(String dom) { rules.blockDomain(dom); }

    public boolean process(String inputFile, String outputFile) {
        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            if (!reader.open(inputFile)) return false;
            if (!writer.open(outputFile)) {
                System.err.println("Cannot open output file");
                return false;
            }

            writer.writeGlobalHeader(reader.getGlobalHeader());

            for (FastPath fp : fps) fp.start();
            for (LoadBalancer lb : lbs) lb.start();

            AtomicBoolean outputRunning = new AtomicBoolean(true);
            Thread outputThread = new Thread(() -> {
                while (outputRunning.get() || !outputQueue.isEmpty()) {
                    Optional<Packet> pktOpt = outputQueue.popWithTimeout(50);
                    pktOpt.ifPresent(pkt -> writer.writePacket(pkt.tsSec, pkt.tsUsec, pkt.data));
                }
            }, "OutputWriter");
            outputThread.start();

            System.out.println("[Reader] Processing packets...");
            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            long pktId = 0;

            while (reader.readNextPacket(raw)) {
                if (!PacketParser.parse(raw, parsed)) continue;
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

                Packet pkt = new Packet();
                pkt.id = pktId++;
                pkt.tsSec = raw.header.tsSec;
                pkt.tsUsec = raw.header.tsUsec;
                pkt.tcpFlags = parsed.tcpFlags;
                pkt.data = raw.data;
                pkt.payloadOffset = parsed.payloadOffset;
                pkt.payloadLength = parsed.payloadLength;
                pkt.tuple = new FiveTuple(
                        parsed.srcIpRaw,
                        parsed.destIpRaw,
                        parsed.srcPort,
                        parsed.destPort,
                        parsed.protocol
                );

                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(pkt.data.length);
                if (parsed.hasTcp) stats.tcpPackets.incrementAndGet();
                else if (parsed.hasUdp) stats.udpPackets.incrementAndGet();

                int lbIdx = (int) (pkt.tuple.unsignedHash() % lbs.size());
                lbs.get(lbIdx).queue().push(pkt);
            }

            System.out.println("[Reader] Done reading " + pktId + " packets");

            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }

            for (LoadBalancer lb : lbs) lb.stop();
            for (FastPath fp : fps) fp.stop();

            outputRunning.set(false);
            outputQueue.shutdown();
            try {
                outputThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        printReport();
        return true;
    }

    private void printReport() {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                        ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %12d                           ║%n", stats.totalPackets.get());
        System.out.printf("║ Total Bytes:        %12d                           ║%n", stats.totalBytes.get());
        System.out.printf("║ TCP Packets:        %12d                           ║%n", stats.tcpPackets.get());
        System.out.printf("║ UDP Packets:        %12d                           ║%n", stats.udpPackets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:          %12d                           ║%n", stats.forwarded.get());
        System.out.printf("║ Dropped:            %12d                           ║%n", stats.dropped.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ THREAD STATISTICS                                             ║");
        for (int i = 0; i < lbs.size(); i++) {
            System.out.printf("║   LB%d dispatched:   %12d                           ║%n", i, lbs.get(i).dispatched());
        }
        for (int i = 0; i < fps.size(); i++) {
            System.out.printf("║   FP%d processed:    %12d                           ║%n", i, fps.get(i).processed());
        }
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                   APPLICATION BREAKDOWN                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        synchronized (stats) {
            List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appCounts.entrySet());
            sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            long total = stats.totalPackets.get();
            for (Map.Entry<AppType, Long> entry : sortedApps) {
                double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
                int bar = (int) (pct / 5.0);
                String barStr = "#".repeat(Math.max(0, bar));
                System.out.printf("║ %-15s%8d %5.1f%% %-20s  ║%n",
                        entry.getKey().getDisplayName(), entry.getValue(), pct, barStr);
            }

            System.out.println("╚══════════════════════════════════════════════════════════════╝");

            if (!stats.detectedSnis.isEmpty()) {
                System.out.println("\n[Detected Domains/SNIs]");
                for (Map.Entry<String, AppType> entry : stats.detectedSnis.entrySet()) {
                    System.out.println("  - " + entry.getKey() + " -> " + entry.getValue().getDisplayName());
                }
            }
        }
    }

    private static void printUsage() {
        System.out.println("""

                DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
                ========================================================

                Usage: DpiMtMain <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (substring match)
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)

                Example:
                  DpiMtMain capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String input = args[0];
        String output = args[1];

        Config cfg = new Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if ("--block-ip".equals(arg) && i + 1 < args.length) blockIps.add(args[++i]);
            else if ("--block-app".equals(arg) && i + 1 < args.length) blockApps.add(args[++i]);
            else if ("--block-domain".equals(arg) && i + 1 < args.length) blockDomains.add(args[++i]);
            else if ("--lbs".equals(arg) && i + 1 < args.length) cfg.numLbs = Integer.parseInt(args[++i]);
            else if ("--fps".equals(arg) && i + 1 < args.length) cfg.fpsPerLb = Integer.parseInt(args[++i]);
        }

        DpiMtMain engine = new DpiMtMain(cfg);
        for (String ip : blockIps) engine.blockIP(ip);
        for (String app : blockApps) engine.blockApp(app);
        for (String dom : blockDomains) engine.blockDomain(dom);

        if (!engine.process(input, output)) {
            System.exit(1);
        }

        System.out.println("\nOutput written to: " + output);
    }
}
