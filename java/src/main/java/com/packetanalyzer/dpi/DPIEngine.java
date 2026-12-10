package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapGlobalHeader;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main multi-threaded DPI Engine orchestrator.
 * Architecture: PcapReader -> LoadBalancers -> FastPathProcessors -> OutputQueue -> PcapWriter.
 */
public class DPIEngine {

    public static class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10000;
        public String rulesFile = "";
        public boolean verbose = false;
    }

    private final Config config;
    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnTable;
    private FPManager fpManager;
    private LBManager lbManager;

    private final ThreadSafeQueue<PacketJob> outputQueue;
    private Thread outputThread;
    private Thread readerThread;
    private final PcapWriter pcapWriter = new PcapWriter();

    private final DPIStats stats = new DPIStats();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);

    public DPIEngine(Config config) {
        this.config = config;
        this.outputQueue = new ThreadSafeQueue<>(config.queueSize);

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ Configuration:                                                ║");
        System.out.printf("║   Load Balancers:    %3d                                       ║%n", config.numLoadBalancers);
        System.out.printf("║   FPs per LB:        %3d                                       ║%n", config.fpsPerLb);
        System.out.printf("║   Total FP threads:  %3d                                       ║%n",
                config.numLoadBalancers * config.fpsPerLb);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    public boolean initialize() {
        ruleManager = new RuleManager();

        if (config.rulesFile != null && !config.rulesFile.isEmpty()) {
            ruleManager.loadRules(config.rulesFile);
        }

        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        fpManager = new FPManager(totalFps, ruleManager, this::handleOutput);

        lbManager = new LBManager(config.numLoadBalancers, config.fpsPerLb, fpManager.getQueuePtrs());

        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }

        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    public void start() {
        if (running.getAndSet(true)) {
            return;
        }
        processingComplete.set(false);

        outputThread = new Thread(this::outputThreadFunc, "DPI-Output");
        outputThread.start();

        fpManager.startAll();
        lbManager.startAll();

        System.out.println("[DPIEngine] All threads started");
    }

    public void stop() {
        if (!running.getAndSet(false)) {
            return;
        }

        if (lbManager != null) {
            lbManager.stopAll();
        }
        if (fpManager != null) {
            fpManager.stopAll();
        }

        outputQueue.shutdown();
        if (outputThread != null) {
            try {
                outputThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        System.out.println("[DPIEngine] All threads stopped");
    }

    public void waitForCompletion() {
        if (readerThread != null) {
            try {
                readerThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        try {
            Thread.sleep(500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        processingComplete.set(true);
    }

    public boolean processFile(String inputFile, String outputFile) {
        System.out.println("\n[DPIEngine] Processing: " + inputFile);
        System.out.println("[DPIEngine] Output to:  " + outputFile + "\n");

        if (ruleManager == null && !initialize()) {
            return false;
        }

        if (!pcapWriter.open(outputFile)) {
            System.err.println("[DPIEngine] Error: Cannot open output file");
            return false;
        }

        start();

        readerThread = new Thread(() -> readerThreadFunc(inputFile), "DPI-Reader");
        readerThread.start();

        waitForCompletion();

        try {
            Thread.sleep(200);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        stop();
        pcapWriter.close();

        System.out.print(generateReport());
        System.out.print(fpManager.generateClassificationReport());

        return true;
    }

    private void readerThreadFunc(String inputFile) {
        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputFile)) {
                System.err.println("[Reader] Error: Cannot open input file");
                return;
            }

            writeOutputHeader(reader.getGlobalHeader());

            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            long packetId = 0;

            System.out.println("[Reader] Starting packet processing...");

            while (reader.readNextPacket(raw)) {
                if (!PacketParser.parse(raw, parsed)) {
                    continue;
                }
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                    continue;
                }

                PacketJob job = createPacketJob(raw, parsed, packetId++);

                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(raw.data.length);

                if (parsed.hasTcp) {
                    stats.tcpPackets.incrementAndGet();
                } else if (parsed.hasUdp) {
                    stats.udpPackets.incrementAndGet();
                }

                LoadBalancer lb = lbManager.getLBForPacket(job.tuple);
                lb.getInputQueue().push(job);
            }

            System.out.println("[Reader] Finished reading " + packetId + " packets");
        }
    }

    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, long packetId) {
        PacketJob job = new PacketJob();
        job.packetId = packetId;
        job.tsSec = raw.header.tsSec;
        job.tsUsec = raw.header.tsUsec;

        job.tuple = new FiveTuple(
                parsed.srcIpRaw,
                parsed.destIpRaw,
                parsed.srcPort,
                parsed.destPort,
                parsed.protocol
        );
        job.tcpFlags = parsed.tcpFlags;
        job.data = raw.data;

        job.ethOffset = 0;
        job.ipOffset = 14;
        if (job.data.length > 14) {
            int ipIhl = job.data[14] & 0x0F;
            int ipHeaderLen = ipIhl * 4;
            job.transportOffset = 14 + ipHeaderLen;

            if (parsed.hasTcp && job.data.length > job.transportOffset + 12) {
                int tcpDataOffset = (job.data[job.transportOffset + 12] >> 4) & 0x0F;
                job.payloadOffset = job.transportOffset + tcpDataOffset * 4;
            } else if (parsed.hasUdp) {
                job.payloadOffset = job.transportOffset + 8;
            }

            if (job.payloadOffset < job.data.length) {
                job.payloadLength = job.data.length - job.payloadOffset;
            }
        }

        return job;
    }

    private void outputThreadFunc() {
        while (running.get() || !outputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);
            jobOpt.ifPresent(this::writeOutputPacket);
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets.incrementAndGet();
            return;
        }
        stats.forwardedPackets.incrementAndGet();
        outputQueue.push(job);
    }

    private boolean writeOutputHeader(PcapGlobalHeader header) {
        return pcapWriter.writeGlobalHeader(header);
    }

    private void writeOutputPacket(PacketJob job) {
        pcapWriter.writePacket(job.tsSec, job.tsUsec, job.data);
    }

    // ========== Rule Management API ==========

    public void blockIP(String ip) {
        if (ruleManager != null) ruleManager.blockIP(ip);
    }

    public void unblockIP(String ip) {
        if (ruleManager != null) ruleManager.unblockIP(ip);
    }

    public void blockApp(AppType app) {
        if (ruleManager != null) ruleManager.blockApp(app);
    }

    public void blockApp(String appName) {
        Optional<AppType> app = AppType.fromDisplayName(appName);
        if (app.isPresent()) {
            blockApp(app.get());
        } else {
            System.err.println("[DPIEngine] Unknown app: " + appName);
        }
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null) ruleManager.unblockApp(app);
    }

    public void unblockApp(String appName) {
        AppType.fromDisplayName(appName).ifPresent(this::unblockApp);
    }

    public void blockDomain(String domain) {
        if (ruleManager != null) ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null) ruleManager.unblockDomain(domain);
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    // ========== Reporting ==========

    public String generateReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    DPI ENGINE STATISTICS                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ PACKET STATISTICS                                             ║\n");
        sb.append(String.format("║   Total Packets:      %12d                        ║%n", stats.totalPackets.get()));
        sb.append(String.format("║   Total Bytes:        %12d                        ║%n", stats.totalBytes.get()));
        sb.append(String.format("║   TCP Packets:        %12d                        ║%n", stats.tcpPackets.get()));
        sb.append(String.format("║   UDP Packets:        %12d                        ║%n", stats.udpPackets.get()));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ FILTERING STATISTICS                                          ║\n");
        sb.append(String.format("║   Forwarded:          %12d                        ║%n", stats.forwardedPackets.get()));
        sb.append(String.format("║   Dropped/Blocked:    %12d                        ║%n", stats.droppedPackets.get()));

        long total = stats.totalPackets.get();
        if (total > 0) {
            double dropRate = 100.0 * stats.droppedPackets.get() / total;
            sb.append(String.format("║   Drop Rate:          %11.2f%%                        ║%n", dropRate));
        }

        if (lbManager != null) {
            LBManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ LOAD BALANCER STATISTICS                                      ║\n");
            sb.append(String.format("║   LB Received:        %12d                        ║%n", lbStats.totalReceived));
            sb.append(String.format("║   LB Dispatched:      %12d                        ║%n", lbStats.totalDispatched));
        }

        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ FAST PATH STATISTICS                                          ║\n");
            sb.append(String.format("║   FP Processed:       %12d                        ║%n", fpStats.totalProcessed));
            sb.append(String.format("║   FP Forwarded:       %12d                        ║%n", fpStats.totalForwarded));
            sb.append(String.format("║   FP Dropped:         %12d                        ║%n", fpStats.totalDropped));
            sb.append(String.format("║   Active Connections: %12d                        ║%n", fpStats.totalConnections));
        }

        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ BLOCKING RULES                                                ║\n");
            sb.append(String.format("║   Blocked IPs:        %12d                        ║%n", ruleStats.blockedIps));
            sb.append(String.format("║   Blocked Apps:       %12d                        ║%n", ruleStats.blockedApps));
            sb.append(String.format("║   Blocked Domains:    %12d                        ║%n", ruleStats.blockedDomains));
            sb.append(String.format("║   Blocked Ports:      %12d                        ║%n", ruleStats.blockedPorts));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    public String generateClassificationReport() {
        return fpManager != null ? fpManager.generateClassificationReport() : "";
    }

    public DPIStats getStats() {
        return stats;
    }

    public void printStatus() {
        System.out.println("\n--- Live Status ---");
        System.out.println("Packets: " + stats.totalPackets.get()
                + " | Forwarded: " + stats.forwardedPackets.get()
                + " | Dropped: " + stats.droppedPackets.get());
        if (fpManager != null) {
            System.out.println("Connections: " + fpManager.getAggregatedStats().totalConnections);
        }
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public FPManager getFpManager() {
        return fpManager;
    }

    public LBManager getLbManager() {
        return lbManager;
    }

    public GlobalConnectionTable getGlobalConnTable() {
        return globalConnTable;
    }

    public void setPacketInspectionListener(FastPathProcessor.PacketInspectionListener listener) {
        if (fpManager != null) {
            fpManager.setInspectionListener(listener);
        }
    }

    public Config getConfig() {
        return config;
    }

    public boolean isRunning() {
        return running.get();
    }
}
