package com.packetanalyzer.pcap;

import java.nio.ByteOrder;

/**
 * PCAP Global Header (24 bytes) at the start of every .pcap file.
 */
public class PcapGlobalHeader {
    public static final int SIZE = 24;
    public static final int MAGIC_NATIVE = 0xa1b2c3d4;
    public static final int MAGIC_SWAPPED = 0xd4c3b2a1;

    public int magicNumber;
    public int versionMajor;
    public int versionMinor;
    public int thiszone;
    public long sigfigs;
    public long snaplen;
    public long network;
    public ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;

    public PcapGlobalHeader() {
    }

    public PcapGlobalHeader(int magicNumber, int versionMajor, int versionMinor,
                            int thiszone, long sigfigs, long snaplen, long network,
                            ByteOrder byteOrder) {
        this.magicNumber = magicNumber;
        this.versionMajor = versionMajor;
        this.versionMinor = versionMinor;
        this.thiszone = thiszone;
        this.sigfigs = sigfigs;
        this.snaplen = snaplen;
        this.network = network;
        this.byteOrder = byteOrder;
    }
}
