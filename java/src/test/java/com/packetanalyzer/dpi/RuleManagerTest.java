package com.packetanalyzer.dpi;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleManagerTest {

    @Test
    void enforcesIpAppWildcardDomainPortRulesAndPersists(@TempDir Path tempDir) {
        RuleManager manager = new RuleManager();
        manager.blockIP("192.168.1.50");
        manager.blockApp(AppType.YOUTUBE);
        manager.blockDomain("*.tiktok.com");
        manager.blockPort(23);

        int blockedIp = FiveTuple.parseIp("192.168.1.50");
        int allowedIp = FiveTuple.parseIp("192.168.1.100");

        Optional<RuleManager.BlockReason> ipReason =
                manager.shouldBlock(blockedIp, 443, AppType.HTTPS, "www.google.com");
        assertTrue(ipReason.isPresent());
        assertEquals(RuleManager.BlockReason.Type.IP, ipReason.get().type);

        Optional<RuleManager.BlockReason> portReason =
                manager.shouldBlock(allowedIp, 23, AppType.UNKNOWN, "");
        assertTrue(portReason.isPresent());
        assertEquals(RuleManager.BlockReason.Type.PORT, portReason.get().type);

        Optional<RuleManager.BlockReason> appReason =
                manager.shouldBlock(allowedIp, 443, AppType.YOUTUBE, "www.youtube.com");
        assertTrue(appReason.isPresent());
        assertEquals(RuleManager.BlockReason.Type.APP, appReason.get().type);

        assertTrue(manager.isDomainBlocked("www.tiktok.com"));
        assertTrue(manager.isDomainBlocked("tiktok.com"));
        assertFalse(manager.isDomainBlocked("www.google.com"));

        Path rulesFile = tempDir.resolve("rules.txt");
        assertTrue(manager.saveRules(rulesFile.toString()));

        RuleManager reloaded = new RuleManager();
        assertTrue(reloaded.loadRules(rulesFile.toString()));
        assertTrue(reloaded.isIPBlocked(blockedIp));
        assertTrue(reloaded.isAppBlocked(AppType.YOUTUBE));
        assertTrue(reloaded.isDomainBlocked("m.tiktok.com"));
        assertTrue(reloaded.isPortBlocked(23));
    }
}
