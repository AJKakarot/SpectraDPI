package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser;

import java.util.Objects;

/**
 * Uniquely identifies a network connection / flow by its 5-tuple.
 */
public final class FiveTuple {
    public final int srcIp;
    public final int dstIp;
    public final int srcPort;
    public final int dstPort;
    public final int protocol; // TCP=6, UDP=17

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    public static int parseIp(String ip) {
        if (ip == null || ip.isEmpty()) {
            return 0;
        }
        int result = 0;
        int octet = 0;
        int shift = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        return result | (octet << shift);
    }

    public static String formatIp(int ip) {
        return PacketParser.ipToString(ip);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple other)) return false;
        return srcIp == other.srcIp
                && dstIp == other.dstIp
                && srcPort == other.srcPort
                && dstPort == other.dstPort
                && protocol == other.protocol;
    }

    @Override
    public int hashCode() {
        long h = 0;
        h ^= (Integer.hashCode(srcIp) & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= (Integer.hashCode(dstIp) & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= (Integer.hashCode(srcPort) & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= (Integer.hashCode(dstPort) & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= (Integer.hashCode(protocol) & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        return Long.hashCode(h);
    }

    /**
     * Returns an unsigned 64-bit hash suitable for modulo load-balancing.
     */
    public long unsignedHash() {
        return Integer.toUnsignedLong(hashCode());
    }

    @Override
    public String toString() {
        String proto = protocol == 6 ? "TCP" : (protocol == 17 ? "UDP" : "?");
        return formatIp(srcIp) + ":" + srcPort + " -> " + formatIp(dstIp) + ":" + dstPort + " (" + proto + ")";
    }
}
