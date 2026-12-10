package com.packetanalyzer.app;

import com.packetanalyzer.dpi.DPIEngine;

import java.util.ArrayList;
import java.util.List;

/**
 * Java port of src/main_dpi.cpp: full multi-threaded DPI Engine CLI.
 */
public class MainDPI {

    private static void printUsage() {
        System.out.println("""

                ╔══════════════════════════════════════════════════════════════╗
                ║                    DPI ENGINE v1.0                            ║
                ║               Deep Packet Inspection System                   ║
                ╚══════════════════════════════════════════════════════════════╝

                Usage: MainDPI <input.pcap> <output.pcap> [options]

                Arguments:
                  input.pcap     Input PCAP file (captured user traffic)
                  output.pcap    Output PCAP file (filtered traffic to internet)

                Options:
                  --block-ip <ip>        Block packets from source IP
                  --block-app <app>      Block application (e.g., YouTube, Facebook)
                  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)
                  --verbose              Enable verbose output

                Examples:
                  MainDPI capture.pcap filtered.pcap
                  MainDPI capture.pcap filtered.pcap --block-app YouTube
                  MainDPI capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
                  MainDPI capture.pcap filtered.pcap --rules blocking_rules.txt

                Supported Apps for Blocking:
                  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
                  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub
                """);
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DPIEngine.Config config = new DPIEngine.Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if ("--block-ip".equals(arg) && i + 1 < args.length) {
                blockIps.add(args[++i]);
            } else if ("--block-app".equals(arg) && i + 1 < args.length) {
                blockApps.add(args[++i]);
            } else if ("--block-domain".equals(arg) && i + 1 < args.length) {
                blockDomains.add(args[++i]);
            } else if ("--rules".equals(arg) && i + 1 < args.length) {
                rulesFile = args[++i];
            } else if ("--lbs".equals(arg) && i + 1 < args.length) {
                config.numLoadBalancers = Integer.parseInt(args[++i]);
            } else if ("--fps".equals(arg) && i + 1 < args.length) {
                config.fpsPerLb = Integer.parseInt(args[++i]);
            } else if ("--verbose".equals(arg)) {
                config.verbose = true;
            } else if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return;
            }
        }

        DPIEngine engine = new DPIEngine(config);

        if (!engine.initialize()) {
            System.err.println("Failed to initialize DPI engine");
            System.exit(1);
        }

        if (!rulesFile.isEmpty()) {
            engine.loadRules(rulesFile);
        }

        for (String ip : blockIps) {
            engine.blockIP(ip);
        }
        for (String app : blockApps) {
            engine.blockApp(app);
        }
        for (String domain : blockDomains) {
            engine.blockDomain(domain);
        }

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            System.exit(1);
        }

        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }
}
