package com.packetanalyzer.parser;

import com.packetanalyzer.pcap.RawPacket;

/**
 * Parses raw Ethernet / IPv4 / TCP / UDP packets into {@link ParsedPacket}.
 */
public final class PacketParser {

    public static final class TCPFlags {
        public static final int FIN = 0x01;
        public static final int SYN = 0x02;
        public static final int RST = 0x04;
        public static final int PSH = 0x08;
        public static final int ACK = 0x10;
        public static final int URG = 0x20;

        private TCPFlags() {}
    }

    public static final class Protocol {
        public static final int ICMP = 1;
        public static final int TCP = 6;
        public static final int UDP = 17;

        private Protocol() {}
    }

    public static final class EtherType {
        public static final int IPv4 = 0x0800;
        public static final int IPv6 = 0x86DD;
        public static final int ARP = 0x0806;

        private EtherType() {}
    }

    private static final int ETH_HEADER_LEN = 14;
    private static final int MIN_IP_HEADER_LEN = 20;
    private static final int MIN_TCP_HEADER_LEN = 20;
    private static final int UDP_HEADER_LEN = 8;

    private PacketParser() {}

    public static boolean parse(RawPacket raw, ParsedPacket parsed) {
        if (raw == null || raw.data == null) {
            return false;
        }
        reset(parsed);
        parsed.timestampSec = raw.header.tsSec;
        parsed.timestampUsec = raw.header.tsUsec;
        parsed.packetData = raw.data;

        byte[] data = raw.data;
        int len = data.length;
        int[] offset = new int[]{0};

        if (!parseEthernet(data, len, parsed, offset)) {
            return false;
        }

        if (parsed.etherType == EtherType.IPv4) {
            if (!parseIPv4(data, len, parsed, offset)) {
                return false;
            }

            if (parsed.protocol == Protocol.TCP) {
                if (!parseTCP(data, len, parsed, offset)) {
                    return false;
                }
            } else if (parsed.protocol == Protocol.UDP) {
                if (!parseUDP(data, len, parsed, offset)) {
                    return false;
                }
            }
        }

        if (offset[0] < len) {
            parsed.payloadOffset = offset[0];
            parsed.payloadLength = len - offset[0];
        } else {
            parsed.payloadOffset = len;
            parsed.payloadLength = 0;
        }

        return true;
    }

    private static void reset(ParsedPacket p) {
        p.timestampSec = 0;
        p.timestampUsec = 0;
        p.srcMac = "";
        p.destMac = "";
        p.etherType = 0;
        p.hasIp = false;
        p.ipVersion = 0;
        p.srcIp = "";
        p.destIp = "";
        p.srcIpRaw = 0;
        p.destIpRaw = 0;
        p.protocol = 0;
        p.ttl = 0;
        p.hasTcp = false;
        p.hasUdp = false;
        p.srcPort = 0;
        p.destPort = 0;
        p.tcpFlags = 0;
        p.seqNumber = 0;
        p.ackNumber = 0;
        p.payloadOffset = 0;
        p.payloadLength = 0;
        p.packetData = null;
    }

    private static boolean parseEthernet(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        if (len < ETH_HEADER_LEN) {
            return false;
        }
        parsed.destMac = macToString(data, 0);
        parsed.srcMac = macToString(data, 6);
        parsed.etherType = readUint16BE(data, 12);
        offset[0] = ETH_HEADER_LEN;
        return true;
    }

    private static boolean parseIPv4(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        int off = offset[0];
        if (len < off + MIN_IP_HEADER_LEN) {
            return false;
        }

        int versionIhl = data[off] & 0xFF;
        parsed.ipVersion = (versionIhl >> 4) & 0x0F;
        int ihl = versionIhl & 0x0F;

        if (parsed.ipVersion != 4) {
            return false;
        }

        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || len < off + ipHeaderLen) {
            return false;
        }

        parsed.ttl = data[off + 8] & 0xFF;
        parsed.protocol = data[off + 9] & 0xFF;

        int srcRaw = packIpBytesLE(data, off + 12);
        int dstRaw = packIpBytesLE(data, off + 16);
        parsed.srcIpRaw = srcRaw;
        parsed.destIpRaw = dstRaw;
        parsed.srcIp = ipToString(srcRaw);
        parsed.destIp = ipToString(dstRaw);

        parsed.hasIp = true;
        offset[0] = off + ipHeaderLen;
        return true;
    }

    private static boolean parseTCP(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        int off = offset[0];
        if (len < off + MIN_TCP_HEADER_LEN) {
            return false;
        }

        parsed.srcPort = readUint16BE(data, off);
        parsed.destPort = readUint16BE(data, off + 2);
        parsed.seqNumber = readUint32BE(data, off + 4);
        parsed.ackNumber = readUint32BE(data, off + 8);

        int dataOffset = (data[off + 12] >> 4) & 0x0F;
        int tcpHeaderLen = dataOffset * 4;
        parsed.tcpFlags = data[off + 13] & 0xFF;

        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || len < off + tcpHeaderLen) {
            return false;
        }

        parsed.hasTcp = true;
        offset[0] = off + tcpHeaderLen;
        return true;
    }

    private static boolean parseUDP(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        int off = offset[0];
        if (len < off + UDP_HEADER_LEN) {
            return false;
        }

        parsed.srcPort = readUint16BE(data, off);
        parsed.destPort = readUint16BE(data, off + 2);
        parsed.hasUdp = true;
        offset[0] = off + UDP_HEADER_LEN;
        return true;
    }

    public static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    public static long readUint32BE(byte[] data, int offset) {
        return ((long) (data[offset] & 0xFF) << 24)
                | ((long) (data[offset + 1] & 0xFF) << 16)
                | ((long) (data[offset + 2] & 0xFF) << 8)
                | (data[offset + 3] & 0xFFL);
    }

    /**
     * Packs 4 IPv4 bytes into a 32-bit int matching the C++ little-endian memcpy layout.
     */
    public static int packIpBytesLE(byte[] data, int offset) {
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }

    public static String macToString(byte[] mac, int offset) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
                mac[offset] & 0xFF, mac[offset + 1] & 0xFF, mac[offset + 2] & 0xFF,
                mac[offset + 3] & 0xFF, mac[offset + 4] & 0xFF, mac[offset + 5] & 0xFF);
    }

    public static String ipToString(int ip) {
        return ((ip) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 24) & 0xFF);
    }

    public static String protocolToString(int protocol) {
        return switch (protocol) {
            case Protocol.ICMP -> "ICMP";
            case Protocol.TCP -> "TCP";
            case Protocol.UDP -> "UDP";
            default -> "Unknown(" + protocol + ")";
        };
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCPFlags.SYN) != 0) sb.append("SYN ");
        if ((flags & TCPFlags.ACK) != 0) sb.append("ACK ");
        if ((flags & TCPFlags.FIN) != 0) sb.append("FIN ");
        if ((flags & TCPFlags.RST) != 0) sb.append("RST ");
        if ((flags & TCPFlags.PSH) != 0) sb.append("PSH ");
        if ((flags & TCPFlags.URG) != 0) sb.append("URG ");
        if (sb.length() == 0) {
            return "none";
        }
        sb.setLength(sb.length() - 1);
        return sb.toString();
    }
}
