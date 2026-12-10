package com.packetanalyzer.dpi;

import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Aggregates connection statistics across all Fast Path connection trackers.
 */
public class GlobalConnectionTable {

    public static class GlobalStats {
        public long totalActiveConnections;
        public long totalConnectionsSeen;
        public final Map<AppType, Long> appDistribution = new EnumMap<>(AppType.class);
        public final List<Map.Entry<String, Long>> topDomains = new ArrayList<>();
    }

    private final List<ConnectionTracker> trackers;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    public GlobalConnectionTable(int numFps) {
        this.trackers = new ArrayList<>(numFps);
        for (int i = 0; i < numFps; i++) {
            trackers.add(null);
        }
    }

    public void registerTracker(int fpId, ConnectionTracker tracker) {
        lock.writeLock().lock();
        try {
            if (fpId >= 0 && fpId < trackers.size()) {
                trackers.set(fpId, tracker);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public GlobalStats getGlobalStats() {
        lock.readLock().lock();
        try {
            GlobalStats stats = new GlobalStats();
            Map<String, Long> domainCounts = new HashMap<>();

            for (ConnectionTracker tracker : trackers) {
                if (tracker == null) continue;

                ConnectionTracker.TrackerStats trackerStats = tracker.getStats();
                stats.totalActiveConnections += trackerStats.activeConnections;
                stats.totalConnectionsSeen += trackerStats.totalConnectionsSeen;

                tracker.forEach(conn -> {
                    stats.appDistribution.merge(conn.appType, 1L, Long::sum);
                    if (conn.sni != null && !conn.sni.isEmpty()) {
                        domainCounts.merge(conn.sni, 1L, Long::sum);
                    }
                });
            }

            List<Map.Entry<String, Long>> sortedDomains = new ArrayList<>(domainCounts.entrySet());
            sortedDomains.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            int limit = Math.min(sortedDomains.size(), 20);
            for (int i = 0; i < limit; i++) {
                Map.Entry<String, Long> e = sortedDomains.get(i);
                stats.topDomains.add(new AbstractMap.SimpleEntry<>(e.getKey(), e.getValue()));
            }

            return stats;
        } finally {
            lock.readLock().unlock();
        }
    }

    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder sb = new StringBuilder();

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Active Connections:     %10d                          ║%n", stats.totalActiveConnections));
        sb.append(String.format("║ Total Connections Seen: %10d                          ║%n", stats.totalConnectionsSeen));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION BREAKDOWN                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = stats.appDistribution.values().stream().mapToLong(Long::longValue).sum();
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appDistribution.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
            sb.append(String.format("║ %-20s%10d (%5.1f%%)           ║%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct));
        }

        if (!stats.topDomains.isEmpty()) {
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║                      TOP DOMAINS                             ║\n");
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            for (Map.Entry<String, Long> entry : stats.topDomains) {
                String domain = entry.getKey();
                if (domain.length() > 35) {
                    domain = domain.substring(0, 32) + "...";
                }
                sb.append(String.format("║ %-40s%10d           ║%n", domain, entry.getValue()));
            }
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
