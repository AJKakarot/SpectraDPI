package com.packetanalyzer.app;

import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Java port of src/main.cpp: detailed packet-by-packet PCAP inspector.
 */
public class MainPacketAnalyzer {
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    public static void printPacketSummary(ParsedPacket pkt, int packetNum) {
        String timeStr = TIME_FMT.format(Instant.ofEpochSecond(pkt.timestampSec));

        System.out.println("\n========== Packet #" + packetNum + " ==========");
        System.out.printf("Time: %s.%06d%n", timeStr, pkt.timestampUsec);

        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + pkt.srcMac);
        System.out.println("  Destination MAC: " + pkt.destMac);
        System.out.printf("  EtherType:       0x%04x", pkt.etherType);
        if (pkt.etherType == PacketParser.EtherType.IPv4) {
            System.out.print(" (IPv4)");
        } else if (pkt.etherType == PacketParser.EtherType.IPv6) {
            System.out.print(" (IPv6)");
        } else if (pkt.etherType == PacketParser.EtherType.ARP) {
            System.out.print(" (ARP)");
        }
        System.out.println();

        if (pkt.hasIp) {
            System.out.println("\n[IPv" + pkt.ipVersion + "]");
            System.out.println("  Source IP:      " + pkt.srcIp);
            System.out.println("  Destination IP: " + pkt.destIp);
            System.out.println("  Protocol:       " + PacketParser.protocolToString(pkt.protocol));
            System.out.println("  TTL:            " + pkt.ttl);
        }

        if (pkt.hasTcp) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + pkt.srcPort);
            System.out.println("  Destination Port: " + pkt.destPort);
            System.out.println("  Sequence Number:  " + pkt.seqNumber);
            System.out.println("  Ack Number:       " + pkt.ackNumber);
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(pkt.tcpFlags));
        }

        if (pkt.hasUdp) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + pkt.srcPort);
            System.out.println("  Destination Port: " + pkt.destPort);
        }

        if (pkt.payloadLength > 0 && pkt.packetData != null) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + pkt.payloadLength + " bytes");
            System.out.print("  Preview: ");
            int previewLen = Math.min(pkt.payloadLength, 32);
            for (int i = 0; i < previewLen; i++) {
                System.out.printf("%02x ", pkt.packetData[pkt.payloadOffset + i] & 0xFF);
            }
            if (pkt.payloadLength > 32) {
                System.out.print("...");
            }
            System.out.println();
        }
    }

    private static void printUsage() {
        System.out.println("Usage: MainPacketAnalyzer <pcap_file> [max_packets]");
        System.out.println("\nArguments:");
        System.out.println("  pcap_file   - Path to a .pcap file captured by Wireshark");
        System.out.println("  max_packets - (Optional) Maximum number of packets to display");
        System.out.println("\nExample:");
        System.out.println("  MainPacketAnalyzer capture.pcap");
        System.out.println("  MainPacketAnalyzer capture.pcap 10");
    }

    public static void main(String[] args) {
        System.out.println("====================================");
        System.out.println("     Packet Analyzer v1.0");
        System.out.println("====================================\n");

        if (args.length < 1) {
            printUsage();
            System.exit(1);
        }

        String filename = args[0];
        int maxPackets = -1;
        if (args.length >= 2) {
            maxPackets = Integer.parseInt(args[1]);
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(filename)) {
                System.exit(1);
            }

            System.out.println("\n--- Reading packets ---");
            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            int packetCount = 0;
            int parseErrors = 0;

            while (reader.readNextPacket(raw)) {
                packetCount++;
                if (PacketParser.parse(raw, parsed)) {
                    printPacketSummary(parsed, packetCount);
                } else {
                    System.err.println("Warning: Failed to parse packet #" + packetCount);
                    parseErrors++;
                }

                if (maxPackets > 0 && packetCount >= maxPackets) {
                    System.out.println("\n(Stopped after " + maxPackets + " packets)");
                    break;
                }
            }

            System.out.println("\n====================================");
            System.out.println("Summary:");
            System.out.println("  Total packets read:  " + packetCount);
            System.out.println("  Parse errors:        " + parseErrors);
            System.out.println("====================================");
        }
    }
}
