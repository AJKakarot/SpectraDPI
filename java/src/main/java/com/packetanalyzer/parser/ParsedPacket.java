package com.packetanalyzer.parser;

/**
 * Human-readable parsed representation of Ethernet, IPv4, and TCP/UDP headers + payload slice.
 */
public class ParsedPacket {
    // Timestamps
    public long timestampSec;
    public long timestampUsec;

    // Ethernet layer
    public String srcMac = "";
    public String destMac = "";
    public int etherType;

    // IP layer (if present)
    public boolean hasIp = false;
    public int ipVersion;
    public String srcIp = "";
    public String destIp = "";
    public int srcIpRaw;
    public int destIpRaw;
    public int protocol; // TCP=6, UDP=17, ICMP=1
    public int ttl;

    // Transport layer (if present)
    public boolean hasTcp = false;
    public boolean hasUdp = false;
    public int srcPort;
    public int destPort;

    // TCP-specific
    public int tcpFlags;
    public long seqNumber;
    public long ackNumber;

    // Payload slice into original packet data
    public int payloadOffset;
    public int payloadLength;
    public byte[] packetData;
}
