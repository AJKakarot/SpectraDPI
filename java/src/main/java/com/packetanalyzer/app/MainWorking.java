package com.packetanalyzer.app;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HTTPHostExtractor;
import com.packetanalyzer.dpi.SNIExtractor;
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

/**
 * Java port of src/main_working.cpp: single-threaded DPI Engine v1.0.
 */
public class MainWorking {

    private static class Flow {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
    }

    private static class BlockingRules {
        final Set<Integer> blockedIps = new HashSet<>();
        final Set<AppType> blockedApps = new HashSet<>();
        final List<String> blockedDomains = new ArrayList<>();

        void blockIP(String ip) {
            blockedIps.add(FiveTuple.parseIp(ip));
            System.out.println("[Rules] Blocked IP: " + ip);
        }

        void blockApp(String app) {
            Optional<AppType> parsed = AppType.fromDisplayName(app);
            if (parsed.isPresent()) {
                blockedApps.add(parsed.get());
                System.out.println("[Rules] Blocked app: " + app);
            } else {
                System.err.println("[Rules] Unknown app: " + app);
            }
        }

        void blockDomain(String domain) {
            blockedDomains.add(domain);
            System.out.println("[Rules] Blocked domain: " + domain);
        }

        boolean isBlocked(int srcIp, AppType app, String sni) {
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

    private static void printUsage() {
        System.out.println("""

                DPI Engine - Deep Packet Inspection System
                ==========================================

                Usage: MainWorking <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block traffic from source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (substring match)

                Example:
                  MainWorking capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];
        BlockingRules rules = new BlockingRules();

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip" -> {
                    if (i + 1 < args.length) rules.blockIP(args[++i]);
                }
                case "--block-app" -> {
                    if (i + 1 < args.length) rules.blockApp(args[++i]);
                }
                case "--block-domain" -> {
                    if (i + 1 < args.length) rules.blockDomain(args[++i]);
                }
                default -> {
                }
            }
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        Map<FiveTuple, Flow> flows = new HashMap<>();
        long totalPackets = 0;
        long forwarded = 0;
        long dropped = 0;
        Map<AppType, Long> appStats = new EnumMap<>(AppType.class);

        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            if (!reader.open(inputFile)) {
                System.exit(1);
            }
            if (!writer.open(outputFile)) {
                System.err.println("Error: Cannot open output file");
                System.exit(1);
            }

            writer.writeGlobalHeader(reader.getGlobalHeader());

            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();

            System.out.println("[DPI] Processing packets...");

            while (reader.readNextPacket(raw)) {
                totalPackets++;

                if (!PacketParser.parse(raw, parsed)) continue;
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

                FiveTuple tuple = new FiveTuple(
                        parsed.srcIpRaw,
                        parsed.destIpRaw,
                        parsed.srcPort,
                        parsed.destPort,
                        parsed.protocol
                );

                Flow flow = flows.computeIfAbsent(tuple, t -> {
                    Flow f = new Flow();
                    f.tuple = t;
                    return f;
                });
                flow.packets++;
                flow.bytes += raw.data.length;

                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS)
                        && flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 443
                        && parsed.payloadLength > 5) {
                    Optional<String> sni = SNIExtractor.extract(
                            raw.data, parsed.payloadOffset, parsed.payloadLength);
                    if (sni.isPresent()) {
                        flow.sni = sni.get();
                        flow.appType = AppType.fromSni(sni.get());
                    }
                }

                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP)
                        && flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 80
                        && parsed.payloadLength > 0) {
                    Optional<String> host = HTTPHostExtractor.extract(
                            raw.data, parsed.payloadOffset, parsed.payloadLength);
                    if (host.isPresent()) {
                        flow.sni = host.get();
                        flow.appType = AppType.fromSni(host.get());
                    }
                }

                if (flow.appType == AppType.UNKNOWN && (parsed.destPort == 53 || parsed.srcPort == 53)) {
                    flow.appType = AppType.DNS;
                }

                if (flow.appType == AppType.UNKNOWN) {
                    if (parsed.destPort == 443) flow.appType = AppType.HTTPS;
                    else if (parsed.destPort == 80) flow.appType = AppType.HTTP;
                }

                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(tuple.srcIp, flow.appType, flow.sni);
                    if (flow.blocked) {
                        System.out.print("[BLOCKED] " + parsed.srcIp + " -> " + parsed.destIp
                                + " (" + flow.appType.getDisplayName());
                        if (!flow.sni.isEmpty()) {
                            System.out.print(": " + flow.sni);
                        }
                        System.out.println(")");
                    }
                }

                appStats.merge(flow.appType, 1L, Long::sum);

                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    writer.writePacket(raw.header.tsSec, raw.header.tsUsec, raw.data);
                }
            }
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %10d                             ║%n", totalPackets);
        System.out.printf("║ Forwarded:          %10d                             ║%n", forwarded);
        System.out.printf("║ Dropped:            %10d                             ║%n", dropped);
        System.out.printf("║ Active Flows:       %10d                             ║%n", flows.size());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                    APPLICATION BREAKDOWN                     ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appStats.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = totalPackets > 0 ? (100.0 * entry.getValue() / totalPackets) : 0.0;
            int barLen = (int) (pct / 5.0);
            String bar = "#".repeat(Math.max(0, barLen));
            System.out.printf("║ %-15s%8d %5.1f%% %-20s  ║%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct, bar);
        }

        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        System.out.println("\n[Detected Applications/Domains]");
        Map<String, AppType> uniqueSnis = new HashMap<>();
        for (Flow flow : flows.values()) {
            if (!flow.sni.isEmpty()) {
                uniqueSnis.put(flow.sni, flow.appType);
            }
        }
        for (Map.Entry<String, AppType> entry : uniqueSnis.entrySet()) {
            System.out.println("  - " + entry.getKey() + " -> " + entry.getValue().getDisplayName());
        }

        System.out.println("\nOutput written to: " + outputFile);
    }
}
