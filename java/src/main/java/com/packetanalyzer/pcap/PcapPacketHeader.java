package com.packetanalyzer.pcap;

/**
 * PCAP Packet Header (16 bytes) preceding each packet record.
 */
public class PcapPacketHeader {
    public static final int SIZE = 16;

    public long tsSec;
    public long tsUsec;
    public long inclLen;
    public long origLen;

    public PcapPacketHeader() {
    }

    public PcapPacketHeader(long tsSec, long tsUsec, long inclLen, long origLen) {
        this.tsSec = tsSec;
        this.tsUsec = tsUsec;
        this.inclLen = inclLen;
        this.origLen = origLen;
    }
}
