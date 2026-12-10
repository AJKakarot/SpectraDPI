package com.packetanalyzer.pcap;

/**
 * Represents a single captured packet with its PCAP header and raw payload bytes.
 */
public class RawPacket {
    public PcapPacketHeader header;
    public byte[] data;

    public RawPacket() {
        this.header = new PcapPacketHeader();
        this.data = new byte[0];
    }

    public RawPacket(PcapPacketHeader header, byte[] data) {
        this.header = header;
        this.data = data;
    }
}
