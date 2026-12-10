package com.packetanalyzer.parser;

import com.packetanalyzer.dpi.SNIExtractor;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PacketParserTest {

    @Test
    void parsesAllPacketsAndExtractsSniFromSamplePcap() {
        Path sample = Files.exists(Paths.get("test_dpi.pcap"))
                ? Paths.get("test_dpi.pcap")
                : Paths.get("..", "test_dpi.pcap");
        assertTrue(Files.exists(sample), "test_dpi.pcap should exist");

        int total = 0;
        int tcpCount = 0;
        int udpCount = 0;
        int sniCount = 0;

        try (PcapReader reader = new PcapReader()) {
            assertTrue(reader.open(sample.toString()));
            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();

            while (reader.readNextPacket(raw)) {
                total++;
                assertTrue(PacketParser.parse(raw, parsed));
                assertTrue(parsed.hasIp);
                if (parsed.hasTcp) tcpCount++;
                if (parsed.hasUdp) udpCount++;

                if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 0) {
                    Optional<String> sni = SNIExtractor.extract(
                            raw.data, parsed.payloadOffset, parsed.payloadLength);
                    if (sni.isPresent()) {
                        sniCount++;
                    }
                }
            }
        }

        assertEquals(77, total);
        assertEquals(73, tcpCount);
        assertEquals(4, udpCount);
        assertEquals(16, sniCount);
    }
}
