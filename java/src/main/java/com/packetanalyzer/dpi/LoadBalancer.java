package com.packetanalyzer.dpi;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Load Balancer thread: hashes the 5-tuple to consistently route flows to FP queues.
 */
public class LoadBalancer {

    public static class LBStats {
        public final long packetsReceived;
        public final long packetsDispatched;
        public final long[] perFpPackets;

        public LBStats(long packetsReceived, long packetsDispatched, long[] perFpPackets) {
            this.packetsReceived = packetsReceived;
            this.packetsDispatched = packetsDispatched;
            this.perFpPackets = perFpPackets;
        }
    }

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10000);
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    private final AtomicLong packetsReceived = new AtomicLong(0);
    private final AtomicLong packetsDispatched = new AtomicLong(0);
    private final long[] perFpCounts;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.numFps = fpQueues.size();
        this.fpQueues = fpQueues;
        this.perFpCounts = new long[numFps];
    }

    public void start() {
        if (running.getAndSet(true)) {
            return;
        }
        thread = new Thread(this::run, "LB-" + lbId);
        thread.start();
        System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId + "-FP" + (fpStartId + numFps - 1) + ")");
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
        System.out.println("[LB" + lbId + "] Stopped");
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }

    public LBStats getStats() {
        return new LBStats(packetsReceived.get(), packetsDispatched.get(), perFpCounts.clone());
    }

    private void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                if (!running.get()) {
                    break;
                }
                continue;
            }

            PacketJob job = jobOpt.get();
            packetsReceived.incrementAndGet();

            int fpIndex = selectFP(job.tuple);
            fpQueues.get(fpIndex).push(job);

            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    private int selectFP(FiveTuple tuple) {
        long h = tuple.unsignedHash();
        long mixed = ((h ^ (h >>> 16)) * 0x45d9f3bL) & 0xFFFFFFFFL;
        return (int) (mixed % numFps);
    }
}
