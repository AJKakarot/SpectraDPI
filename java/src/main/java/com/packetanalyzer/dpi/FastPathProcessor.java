package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

/**
 * Fast Path Processor thread: handles connection tracking, payload inspection, and rule checks.
 */
public class FastPathProcessor {

    public static class FPStats {
        public final long packetsProcessed;
        public final long packetsForwarded;
        public final long packetsDropped;
        public final long connectionsTracked;
        public final long sniExtractions;
        public final long classificationHits;

        public FPStats(long packetsProcessed, long packetsForwarded, long packetsDropped,
                       long connectionsTracked, long sniExtractions, long classificationHits) {
            this.packetsProcessed = packetsProcessed;
            this.packetsForwarded = packetsForwarded;
            this.packetsDropped = packetsDropped;
            this.connectionsTracked = connectionsTracked;
            this.sniExtractions = sniExtractions;
            this.classificationHits = classificationHits;
        }
    }

    @FunctionalInterface
    public interface PacketInspectionListener {
        void onPacketInspected(PacketJob job, PacketAction action, AppType appType, String sni);
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10000);
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final BiConsumer<PacketJob, PacketAction> outputCallback;
    private volatile PacketInspectionListener inspectionListener;

    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager,
                             BiConsumer<PacketJob, PacketAction> outputCallback) {
        this.fpId = fpId;
        this.connTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() {
        if (running.getAndSet(true)) {
            return;
        }
        thread = new Thread(this::run, "FP-" + fpId);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
    }

    public void stop() {
        if (!running.getAndSet(false)) {
            return;
        }
        inputQueue.shutdown();
        if (thread != null) {
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    public void setInspectionListener(PacketInspectionListener listener) {
        this.inspectionListener = listener;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }

    public FPStats getStats() {
        return new FPStats(
                packetsProcessed.get(),
                packetsForwarded.get(),
                packetsDropped.get(),
                connTracker.getActiveCount(),
                sniExtractions.get(),
                classificationHits.get()
        );
    }

    private void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                if (!running.get()) {
                    break;
                }
                connTracker.cleanupStale(300);
                continue;
            }

            PacketJob job = jobOpt.get();
            packetsProcessed.incrementAndGet();

            PacketAction action = processPacket(job);
            PacketInspectionListener listener = this.inspectionListener;
            if (listener != null) {
                Connection conn = connTracker.getConnection(job.tuple);
                AppType app = conn != null ? conn.appType : AppType.UNKNOWN;
                String sni = conn != null ? conn.sni : "";
                listener.onPacketInspected(job, action, app, sni);
            }
            if (outputCallback != null) {
                outputCallback.accept(job, action);
            }

            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null) {
            return PacketAction.FORWARD;
        }

        connTracker.updateConnection(conn, job.data.length, true);

        if (job.tuple.protocol == PacketParser.Protocol.TCP) {
            updateTCPState(conn, job.tcpFlags);
        }

        if (conn.state == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        if (conn.state != ConnectionState.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength <= 0 || job.payloadOffset >= job.data.length) {
            return;
        }

        if (tryExtractSNI(job, conn)) {
            return;
        }

        if (tryExtractHTTPHost(job, conn)) {
            return;
        }

        if (job.tuple.dstPort == 53 || job.tuple.srcPort == 53) {
            Optional<String> domain = DNSExtractor.extractQuery(job.data, job.payloadOffset, job.payloadLength);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        if (job.tuple.dstPort == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.tuple.dstPort == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSNI(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 443 && job.payloadLength < 50) {
            return false;
        }
        if (job.payloadOffset >= job.data.length || job.payloadLength <= 0) {
            return false;
        }

        Optional<String> sni = SNIExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.fromSni(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHTTPHost(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 80) {
            return false;
        }
        if (job.payloadOffset >= job.data.length || job.payloadLength <= 0) {
            return false;
        }

        Optional<String> host = HTTPHostExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (host.isPresent()) {
            AppType app = AppType.fromSni(host.get());
            connTracker.classifyConnection(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }

        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
                job.tuple.srcIp,
                job.tuple.dstPort,
                conn.appType,
                conn.sni
        );

        if (reason.isPresent()) {
            RuleManager.BlockReason r = reason.get();
            String label = switch (r.type) {
                case IP -> "IP " + r.detail;
                case APP -> "App " + r.detail;
                case DOMAIN -> "Domain " + r.detail;
                case PORT -> "Port " + r.detail;
            };
            System.out.println("[FP" + fpId + "] BLOCKED packet: " + label);
            connTracker.blockConnection(conn);
            return PacketAction.DROP;
        }

        return PacketAction.FORWARD;
    }

    private void updateTCPState(Connection conn, int tcpFlags) {
        if ((tcpFlags & PacketParser.TCPFlags.SYN) != 0) {
            if ((tcpFlags & PacketParser.TCPFlags.ACK) != 0) {
                conn.synAckSeen = true;
            } else {
                conn.synSeen = true;
            }
        }

        if (conn.synSeen && conn.synAckSeen && (tcpFlags & PacketParser.TCPFlags.ACK) != 0) {
            if (conn.state == ConnectionState.NEW) {
                conn.state = ConnectionState.ESTABLISHED;
            }
        }

        if ((tcpFlags & PacketParser.TCPFlags.FIN) != 0) {
            conn.finSeen = true;
        }

        if ((tcpFlags & PacketParser.TCPFlags.RST) != 0) {
            conn.state = ConnectionState.CLOSED;
        }

        if (conn.finSeen && (tcpFlags & PacketParser.TCPFlags.ACK) != 0) {
            conn.state = ConnectionState.CLOSED;
        }
    }
}
