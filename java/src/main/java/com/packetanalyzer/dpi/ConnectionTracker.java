package com.packetanalyzer.dpi;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Per-FP flow table tracking active connections, classification, and timeouts.
 */
public class ConnectionTracker {

    public static class TrackerStats {
        public final int activeConnections;
        public final long totalConnectionsSeen;
        public final long classifiedConnections;
        public final long blockedConnections;

        public TrackerStats(int activeConnections, long totalConnectionsSeen,
                            long classifiedConnections, long blockedConnections) {
            this.activeConnections = activeConnections;
            this.totalConnectionsSeen = totalConnectionsSeen;
            this.classifiedConnections = classifiedConnections;
            this.blockedConnections = blockedConnections;
        }
    }

    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    public synchronized Connection getOrCreateConnection(FiveTuple tuple) {
        Connection existing = connections.get(tuple);
        if (existing != null) {
            return existing;
        }

        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        Connection conn = new Connection(tuple);
        connections.put(tuple, conn);
        totalSeen++;
        return conn;
    }

    public synchronized Connection getConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            return conn;
        }
        return connections.get(tuple.reverse());
    }

    public synchronized void updateConnection(Connection conn, int packetSize, boolean isOutbound) {
        if (conn == null) return;
        conn.lastSeenNanos = System.nanoTime();
        if (isOutbound) {
            conn.packetsOut++;
            conn.bytesOut += packetSize;
        } else {
            conn.packetsIn++;
            conn.bytesIn += packetSize;
        }
    }

    public synchronized void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) return;
        if (conn.state != ConnectionState.CLASSIFIED) {
            conn.appType = app;
            conn.sni = sni != null ? sni : "";
            conn.state = ConnectionState.CLASSIFIED;
            classifiedCount++;
        }
    }

    public synchronized void blockConnection(Connection conn) {
        if (conn == null) return;
        conn.state = ConnectionState.BLOCKED;
        conn.action = PacketAction.DROP;
        blockedCount++;
    }

    public synchronized void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    public synchronized int cleanupStale(long timeoutSeconds) {
        long now = System.nanoTime();
        long timeoutNanos = TimeUnit.SECONDS.toNanos(timeoutSeconds);
        int removed = 0;

        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection conn = it.next().getValue();
            if ((now - conn.lastSeenNanos) > timeoutNanos || conn.state == ConnectionState.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public synchronized List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    public synchronized int getActiveCount() {
        return connections.size();
    }

    public synchronized TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount);
    }

    public synchronized void clear() {
        connections.clear();
    }

    public synchronized void forEach(Consumer<Connection> callback) {
        for (Connection conn : connections.values()) {
            callback.accept(conn);
        }
    }

    public int getFpId() {
        return fpId;
    }

    private void evictOldest() {
        if (connections.isEmpty()) return;
        FiveTuple oldestKey = null;
        long oldestTime = Long.MAX_VALUE;
        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            if (entry.getValue().lastSeenNanos < oldestTime) {
                oldestTime = entry.getValue().lastSeenNanos;
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }
}
