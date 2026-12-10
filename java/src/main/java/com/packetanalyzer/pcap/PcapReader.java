package com.packetanalyzer.pcap;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads packets sequentially from a standard libpcap (.pcap) file.
 */
public class PcapReader implements AutoCloseable {
    private DataInputStream input;
    private PcapGlobalHeader globalHeader = new PcapGlobalHeader();
    private boolean needsByteSwap = false;
    private ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;

    public boolean open(String filename) {
        close();

        try {
            input = new DataInputStream(new BufferedInputStream(new FileInputStream(filename)));
            byte[] hdrBytes = new byte[PcapGlobalHeader.SIZE];
            input.readFully(hdrBytes);

            // Detect byte order from magic number assuming native little-endian first
            ByteBuffer magicBuf = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN);
            int rawMagic = magicBuf.getInt(0);

            if (rawMagic == PcapGlobalHeader.MAGIC_NATIVE) {
                needsByteSwap = false;
                byteOrder = ByteOrder.LITTLE_ENDIAN;
            } else if (rawMagic == PcapGlobalHeader.MAGIC_SWAPPED) {
                needsByteSwap = true;
                byteOrder = ByteOrder.BIG_ENDIAN;
            } else {
                System.err.printf("Error: Invalid PCAP magic number: 0x%08x%n", rawMagic);
                close();
                return false;
            }

            ByteBuffer buf = ByteBuffer.wrap(hdrBytes).order(byteOrder);
            globalHeader = new PcapGlobalHeader();
            globalHeader.magicNumber = PcapGlobalHeader.MAGIC_NATIVE;
            globalHeader.versionMajor = buf.getShort(4) & 0xFFFF;
            globalHeader.versionMinor = buf.getShort(6) & 0xFFFF;
            globalHeader.thiszone = buf.getInt(8);
            globalHeader.sigfigs = buf.getInt(12) & 0xFFFFFFFFL;
            globalHeader.snaplen = buf.getInt(16) & 0xFFFFFFFFL;
            globalHeader.network = buf.getInt(20) & 0xFFFFFFFFL;
            globalHeader.byteOrder = byteOrder;

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + globalHeader.versionMajor + "." + globalHeader.versionMinor);
            System.out.println("  Snaplen: " + globalHeader.snaplen + " bytes");
            System.out.println("  Link type: " + globalHeader.network
                    + (globalHeader.network == 1 ? " (Ethernet)" : ""));

            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open or read PCAP file: " + filename + " (" + e.getMessage() + ")");
            close();
            return false;
        }
    }

    @Override
    public void close() {
        if (input != null) {
            try {
                input.close();
            } catch (IOException ignored) {
            }
            input = null;
        }
        needsByteSwap = false;
    }

    public boolean readNextPacket(RawPacket packet) {
        if (input == null) {
            return false;
        }

        try {
            byte[] pktHdrBytes = new byte[PcapPacketHeader.SIZE];
            input.readFully(pktHdrBytes);

            ByteBuffer buf = ByteBuffer.wrap(pktHdrBytes).order(byteOrder);
            PcapPacketHeader hdr = new PcapPacketHeader(
                    buf.getInt(0) & 0xFFFFFFFFL,
                    buf.getInt(4) & 0xFFFFFFFFL,
                    buf.getInt(8) & 0xFFFFFFFFL,
                    buf.getInt(12) & 0xFFFFFFFFL
            );

            if (hdr.inclLen > globalHeader.snaplen || hdr.inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + hdr.inclLen);
                return false;
            }

            byte[] data = new byte[(int) hdr.inclLen];
            input.readFully(data);

            packet.header = hdr;
            packet.data = data;
            return true;
        } catch (EOFException e) {
            return false;
        } catch (IOException e) {
            System.err.println("Error: Could not read packet data: " + e.getMessage());
            return false;
        }
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isOpen() {
        return input != null;
    }

    public boolean needsByteSwap() {
        return needsByteSwap;
    }
}
