package com.packetanalyzer.dpi;

import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DPIEngineTest {

    @Test
    void filtersBlockedAppAndSourceIpAndWritesValidOutputPcap(@TempDir Path tempDir) {
        Path sample = Files.exists(Paths.get("test_dpi.pcap"))
                ? Paths.get("test_dpi.pcap")
                : Paths.get("..", "test_dpi.pcap");
        assertTrue(Files.exists(sample), "test_dpi.pcap should exist");

        Path output = tempDir.resolve("filtered.pcap");

        DPIEngine.Config config = new DPIEngine.Config();
        config.numLoadBalancers = 2;
        config.fpsPerLb = 2;

        DPIEngine engine = new DPIEngine(config);
        assertTrue(engine.initialize());
        engine.blockApp("YouTube");
        engine.blockIP("192.168.1.50");

        assertTrue(engine.processFile(sample.toString(), output.toString()));

        DPIStats stats = engine.getStats();
        assertEquals(77, stats.totalPackets.get());
        assertEquals(6, stats.droppedPackets.get());
        assertEquals(71, stats.forwardedPackets.get());

        int writtenPackets = 0;
        try (PcapReader reader = new PcapReader()) {
            assertTrue(reader.open(output.toString()));
            RawPacket raw = new RawPacket();
            while (reader.readNextPacket(raw)) {
                writtenPackets++;
            }
        }
        assertEquals(71, writtenPackets);
    }
}
