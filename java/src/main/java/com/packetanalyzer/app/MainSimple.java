package com.packetanalyzer.app;

import com.packetanalyzer.dpi.SNIExtractor;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;

import java.util.Optional;

/**
 * Java port of src/main_simple.cpp: simple single-threaded packet + SNI printer.
 */
public class MainSimple {
    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: MainSimple <pcap_file>");
            System.exit(1);
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(args[0])) {
                System.exit(1);
            }

            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            int count = 0;
            int tlsCount = 0;

            System.out.println("Processing packets...");

            while (reader.readNextPacket(raw)) {
                count++;
                if (!PacketParser.parse(raw, parsed) || !parsed.hasIp) {
                    continue;
                }

                System.out.print("Packet " + count + ": "
                        + parsed.srcIp + ":" + parsed.srcPort
                        + " -> " + parsed.destIp + ":" + parsed.destPort);

                if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 0) {
                    Optional<String> sni = SNIExtractor.extract(
                            raw.data, parsed.payloadOffset, parsed.payloadLength);
                    if (sni.isPresent()) {
                        System.out.print(" [SNI: " + sni.get() + "]");
                        tlsCount++;
                    }
                }
                System.out.println();
            }

            System.out.println("\nTotal packets: " + count);
            System.out.println("SNI extracted: " + tlsCount);
        }
    }
}
