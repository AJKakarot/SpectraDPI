package com.packetanalyzer.pcap;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Writes standard libpcap (.pcap) global headers and packet records.
 */
public class PcapWriter implements AutoCloseable {
    private OutputStream output;
    private ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;

    public boolean open(String filename) {
        close();
        try {
            output = new BufferedOutputStream(new FileOutputStream(filename));
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public synchronized boolean writeGlobalHeader(PcapGlobalHeader header) {
        if (output == null) {
            return false;
        }
        this.byteOrder = header.byteOrder != null ? header.byteOrder : ByteOrder.LITTLE_ENDIAN;
        ByteBuffer buf = ByteBuffer.allocate(PcapGlobalHeader.SIZE).order(byteOrder);
        buf.putInt(header.magicNumber);
        buf.putShort((short) header.versionMajor);
        buf.putShort((short) header.versionMinor);
        buf.putInt(header.thiszone);
        buf.putInt((int) header.sigfigs);
        buf.putInt((int) header.snaplen);
        buf.putInt((int) header.network);

        try {
            output.write(buf.array());
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public synchronized boolean writePacket(long tsSec, long tsUsec, byte[] data) {
        if (output == null) {
            return false;
        }
        ByteBuffer buf = ByteBuffer.allocate(PcapPacketHeader.SIZE).order(byteOrder);
        buf.putInt((int) tsSec);
        buf.putInt((int) tsUsec);
        buf.putInt(data.length);
        buf.putInt(data.length);

        try {
            output.write(buf.array());
            output.write(data);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public synchronized boolean isOpen() {
        return output != null;
    }

    @Override
    public synchronized void close() {
        if (output != null) {
            try {
                output.flush();
                output.close();
            } catch (IOException ignored) {
            }
            output = null;
        }
    }
}
