package com.packetanalyzer.web;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.DPIEngine;
import com.packetanalyzer.dpi.DPIStats;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.FPManager;
import com.packetanalyzer.dpi.GlobalConnectionTable;
import com.packetanalyzer.dpi.LoadBalancer;
import com.packetanalyzer.dpi.PacketAction;
import com.packetanalyzer.dpi.PacketJob;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.parser.PacketParser;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Orchestrates DPIEngine execution and rule persistence for the Spring Boot REST layer.
 */
@Service
public class DpiWebService {

    private final List<String> blockedIps = new CopyOnWriteArrayList<>();
    private final List<String> blockedApps = new CopyOnWriteArrayList<>();
    private final List<String> blockedDomains = new CopyOnWriteArrayList<>();
    private final List<Integer> blockedPorts = new CopyOnWriteArrayList<>();

    private final Map<String, Path> outputFiles = new ConcurrentHashMap<>();

    public DpiModels.RulesState getRules() {
        return new DpiModels.RulesState(
                List.copyOf(blockedIps),
                List.copyOf(blockedApps),
                List.copyOf(blockedDomains),
                List.copyOf(blockedPorts)
        );
    }

    public DpiModels.RulesState addRule(DpiModels.RuleRequest req) {
        if (req == null || req.type() == null || req.value() == null) {
            throw new IllegalArgumentException("Rule type and value are required.");
        }
        String type = req.type().trim().toLowerCase();
        String value = req.value().trim();
        if (value.isEmpty()) {
            throw new IllegalArgumentException("Rule value cannot be empty.");
        }

        switch (type) {
            case "ip" -> {
                if (!value.matches("^(\\d{1,3}\\.){3}\\d{1,3}$")) {
                    throw new IllegalArgumentException("Enter a valid IPv4 address such as 192.168.1.50.");
                }
                if (!blockedIps.contains(value)) blockedIps.add(value);
            }
            case "app" -> {
                Optional<AppType> app = AppType.fromDisplayName(value);
                if (app.isEmpty()) {
                    throw new IllegalArgumentException("Unknown application: " + value);
                }
                String canonical = app.get().getDisplayName();
                if (!blockedApps.contains(canonical)) blockedApps.add(canonical);
            }
            case "domain" -> {
                if (!blockedDomains.contains(value)) blockedDomains.add(value);
            }
            case "port" -> {
                int port;
                try {
                    port = Integer.parseInt(value);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Port must be a number between 1 and 65535.");
                }
                if (port < 1 || port > 65535) {
                    throw new IllegalArgumentException("Port must be between 1 and 65535.");
                }
                if (!blockedPorts.contains(port)) blockedPorts.add(port);
            }
            default -> throw new IllegalArgumentException("Unsupported rule type: " + req.type());
        }

        return getRules();
    }

    public DpiModels.RulesState removeRule(String type, String value) {
        if (type == null || value == null) {
            return getRules();
        }
        switch (type.trim().toLowerCase()) {
            case "ip" -> blockedIps.remove(value.trim());
            case "app" -> blockedApps.remove(value.trim());
            case "domain" -> blockedDomains.remove(value.trim());
            case "port" -> {
                try {
                    blockedPorts.remove(Integer.valueOf(value.trim()));
                } catch (NumberFormatException ignored) {
                }
            }
            default -> {
            }
        }
        return getRules();
    }

    public DpiModels.RulesState clearRules() {
        blockedIps.clear();
        blockedApps.clear();
        blockedDomains.clear();
        blockedPorts.clear();
        return getRules();
    }

    public List<String> getSupportedApps() {
        List<String> apps = new ArrayList<>();
        for (AppType type : AppType.values()) {
            if (type != AppType.UNKNOWN) {
                apps.add(type.getDisplayName());
            }
        }
        return apps;
    }

    public DpiModels.SampleInfo getSampleInfo() {
        Optional<Path> sample = findSamplePcap();
        if (sample.isEmpty()) {
            return new DpiModels.SampleInfo(false, "", 0);
        }
        try {
            Path path = sample.get();
            return new DpiModels.SampleInfo(true, path.getFileName().toString(), Files.size(path));
        } catch (IOException e) {
            return new DpiModels.SampleInfo(false, "", 0);
        }
    }

    public DpiModels.AnalysisResponse analyzeSample(int lbs, int fps) throws IOException {
        Path sample = findSamplePcap().orElseThrow(() ->
                new IllegalStateException("Sample capture test_dpi.pcap was not found in the workspace."));
        return runEngine(sample, "test_dpi.pcap", lbs, fps);
    }

    public DpiModels.AnalysisResponse analyzeUpload(MultipartFile file, int lbs, int fps) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Select a non-empty .pcap file to analyze.");
        }
        String originalName = file.getOriginalFilename() != null ? file.getOriginalFilename() : "upload.pcap";
        Path tempInput = Files.createTempFile("dpi-in-", ".pcap");
        try {
            file.transferTo(tempInput);
            return runEngine(tempInput, originalName, lbs, fps);
        } finally {
            Files.deleteIfExists(tempInput);
        }
    }

    public Optional<Path> getOutputFile(String jobId) {
        Path path = outputFiles.get(jobId);
        if (path != null && Files.exists(path)) {
            return Optional.of(path);
        }
        return Optional.empty();
    }

    private DpiModels.AnalysisResponse runEngine(Path inputPath, String sourceName, int lbs, int fps) throws IOException {
        int safeLbs = Math.max(1, Math.min(8, lbs));
        int safeFps = Math.max(1, Math.min(8, fps));

        String jobId = UUID.randomUUID().toString().substring(0, 8);
        Path outputPath = Files.createTempFile("dpi-out-" + jobId + "-", ".pcap");

        DPIEngine.Config config = new DPIEngine.Config();
        config.numLoadBalancers = safeLbs;
        config.fpsPerLb = safeFps;

        DPIEngine engine = new DPIEngine(config);
        engine.initialize();

        RuleManager rm = engine.getRuleManager();
        for (String ip : blockedIps) rm.blockIP(ip);
        for (String app : blockedApps) {
            AppType.fromDisplayName(app).ifPresent(rm::blockApp);
        }
        for (String domain : blockedDomains) rm.blockDomain(domain);
        for (Integer port : blockedPorts) rm.blockPort(port);

        List<DpiModels.PacketItem> packetItems = Collections.synchronizedList(new ArrayList<>());
        engine.setPacketInspectionListener((PacketJob job, PacketAction action, AppType appType, String sni) -> {
            packetItems.add(new DpiModels.PacketItem(
                    job.packetId + 1,
                    job.tsSec,
                    job.tsUsec,
                    FiveTuple.formatIp(job.tuple.srcIp),
                    job.tuple.srcPort,
                    FiveTuple.formatIp(job.tuple.dstIp),
                    job.tuple.dstPort,
                    PacketParser.protocolToString(job.tuple.protocol),
                    appType.getDisplayName(),
                    sni != null ? sni : "",
                    job.data != null ? job.data.length : 0,
                    action.name()
            ));
        });

        long startMs = System.currentTimeMillis();
        boolean ok = engine.processFile(inputPath.toString(), outputPath.toString());
        long durationMs = System.currentTimeMillis() - startMs;

        if (!ok) {
            Files.deleteIfExists(outputPath);
            throw new IllegalArgumentException("Could not parse the selected file as a valid PCAP capture.");
        }

        outputFiles.put(jobId, outputPath);

        packetItems.sort(Comparator.comparingLong(DpiModels.PacketItem::packetId));

        DPIStats stats = engine.getStats();
        long totalPackets = stats.totalPackets.get();
        long dropped = stats.droppedPackets.get();
        double dropRate = totalPackets > 0 ? (100.0 * dropped / totalPackets) : 0.0;

        GlobalConnectionTable.GlobalStats globalStats = engine.getGlobalConnTable().getGlobalStats();
        long totalConns = globalStats.appDistribution.values().stream().mapToLong(Long::longValue).sum();
        long unknownConns = globalStats.appDistribution.getOrDefault(AppType.UNKNOWN, 0L);
        long classifiedConns = totalConns - unknownConns;

        List<DpiModels.AppDistributionItem> appDist = globalStats.appDistribution.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .map(e -> new DpiModels.AppDistributionItem(
                        e.getKey().getDisplayName(),
                        e.getValue(),
                        totalConns > 0 ? (100.0 * e.getValue() / totalConns) : 0.0
                ))
                .toList();

        List<DpiModels.DomainStatItem> topDomains = globalStats.topDomains.stream()
                .map(e -> new DpiModels.DomainStatItem(e.getKey(), e.getValue()))
                .toList();

        List<DpiModels.ThreadStatItem> lbStats = new ArrayList<>();
        for (int i = 0; i < engine.getLbManager().getNumLBs(); i++) {
            LoadBalancer.LBStats s = engine.getLbManager().getLB(i).getStats();
            lbStats.add(new DpiModels.ThreadStatItem("LB" + i, s.packetsDispatched));
        }

        List<DpiModels.ThreadStatItem> fpStats = new ArrayList<>();
        FPManager fpManager = engine.getFpManager();
        for (int i = 0; i < fpManager.getNumFPs(); i++) {
            fpStats.add(new DpiModels.ThreadStatItem("FP" + i, fpManager.getFP(i).getStats().packetsProcessed));
        }

        return new DpiModels.AnalysisResponse(
                jobId,
                sourceName,
                durationMs,
                safeLbs,
                safeFps,
                totalPackets,
                stats.totalBytes.get(),
                stats.tcpPackets.get(),
                stats.udpPackets.get(),
                stats.forwardedPackets.get(),
                dropped,
                dropRate,
                globalStats.totalActiveConnections,
                classifiedConns,
                unknownConns,
                appDist,
                topDomains,
                lbStats,
                fpStats,
                packetItems,
                getRules(),
                Files.exists(outputPath)
        );
    }

    private Optional<Path> findSamplePcap() {
        List<Path> candidates = List.of(
                Paths.get("test_dpi.pcap"),
                Paths.get("..", "test_dpi.pcap")
        );
        for (Path p : candidates) {
            if (Files.exists(p) && Files.isRegularFile(p)) {
                return Optional.of(p.toAbsolutePath().normalize());
            }
        }
        return Optional.empty();
    }
}
