package com.packetanalyzer.web;

import java.util.List;

/**
 * JSON DTOs for the DPI Web Dashboard API.
 */
public final class DpiModels {
    private DpiModels() {}

    public record RuleRequest(String type, String value) {}

    public record RulesState(
            List<String> blockedIps,
            List<String> blockedApps,
            List<String> blockedDomains,
            List<Integer> blockedPorts
    ) {}

    public record AppDistributionItem(String app, long connections, double percentage) {}

    public record DomainStatItem(String domain, long connections) {}

    public record ThreadStatItem(String name, long count) {}

    public record PacketItem(
            long packetId,
            long timestampSec,
            long timestampUsec,
            String srcIp,
            int srcPort,
            String dstIp,
            int dstPort,
            String protocol,
            String app,
            String sni,
            int length,
            String action
    ) {}

    public record AnalysisResponse(
            String jobId,
            String sourceName,
            long durationMs,
            int numLoadBalancers,
            int fpsPerLb,
            long totalPackets,
            long totalBytes,
            long tcpPackets,
            long udpPackets,
            long forwardedPackets,
            long droppedPackets,
            double dropRate,
            long activeConnections,
            long classifiedConnections,
            long unidentifiedConnections,
            List<AppDistributionItem> appDistribution,
            List<DomainStatItem> topDomains,
            List<ThreadStatItem> lbStats,
            List<ThreadStatItem> fpStats,
            List<PacketItem> packets,
            RulesState appliedRules,
            boolean outputAvailable
    ) {}

    public record SampleInfo(boolean available, String path, long sizeBytes) {}
}
