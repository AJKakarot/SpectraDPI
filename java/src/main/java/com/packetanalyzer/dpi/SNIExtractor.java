package com.packetanalyzer.dpi;

import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Extracts Server Name Indication (SNI) from TLS Client Hello payloads.
 */
public final class SNIExtractor {
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    private SNIExtractor() {}

    public static boolean isTLSClientHello(byte[] payload, int offset, int length) {
        if (payload == null || length < 9 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        if ((payload[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) {
            return false;
        }
        int version = readUint16BE(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304) {
            return false;
        }
        int recordLength = readUint16BE(payload, offset + 3);
        if (recordLength > length - 5) {
            return false;
        }
        return (payload[offset + 5] & 0xFF) == HANDSHAKE_CLIENT_HELLO;
    }

    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isTLSClientHello(payload, offset, length)) {
            return Optional.empty();
        }

        int endLimit = offset + length;
        // Skip TLS record header (5 bytes) + handshake header (4 bytes)
        int pos = offset + 5 + 4;

        // Skip Client Version (2 bytes) + Random (32 bytes)
        pos += 2 + 32;

        // Session ID
        if (pos >= endLimit) return Optional.empty();
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites
        if (pos + 2 > endLimit) return Optional.empty();
        int cipherSuitesLen = readUint16BE(payload, pos);
        pos += 2 + cipherSuitesLen;

        // Compression methods
        if (pos >= endLimit) return Optional.empty();
        int compressionMethodsLen = payload[pos] & 0xFF;
        pos += 1 + compressionMethodsLen;

        // Extensions
        if (pos + 2 > endLimit) return Optional.empty();
        int extensionsLen = readUint16BE(payload, pos);
        pos += 2;

        int extensionsEnd = Math.min(pos + extensionsLen, endLimit);

        while (pos + 4 <= extensionsEnd) {
            int extType = readUint16BE(payload, pos);
            int extLen = readUint16BE(payload, pos + 2);
            pos += 4;

            if (pos + extLen > extensionsEnd) {
                break;
            }

            if (extType == EXTENSION_SNI) {
                if (extLen < 5) break;

                int sniListLen = readUint16BE(payload, pos);
                if (sniListLen < 3) break;

                int sniType = payload[pos + 2] & 0xFF;
                int sniLen = readUint16BE(payload, pos + 3);

                if (sniType != SNI_TYPE_HOSTNAME) break;
                if (sniLen > extLen - 5) break;

                return Optional.of(new String(payload, pos + 5, sniLen, StandardCharsets.UTF_8));
            }

            pos += extLen;
        }

        return Optional.empty();
    }

    public static List<Map.Entry<Integer, String>> extractExtensions(byte[] payload, int offset, int length) {
        List<Map.Entry<Integer, String>> extensions = new ArrayList<>();
        if (!isTLSClientHello(payload, offset, length)) {
            return extensions;
        }

        int endLimit = offset + length;
        int pos = offset + 5 + 4 + 2 + 32;
        if (pos >= endLimit) return extensions;
        pos += 1 + (payload[pos] & 0xFF);
        if (pos + 2 > endLimit) return extensions;
        pos += 2 + readUint16BE(payload, pos);
        if (pos >= endLimit) return extensions;
        pos += 1 + (payload[pos] & 0xFF);
        if (pos + 2 > endLimit) return extensions;
        int extensionsLen = readUint16BE(payload, pos);
        pos += 2;
        int extensionsEnd = Math.min(pos + extensionsLen, endLimit);

        while (pos + 4 <= extensionsEnd) {
            int extType = readUint16BE(payload, pos);
            int extLen = readUint16BE(payload, pos + 2);
            pos += 4;
            if (pos + extLen > extensionsEnd) break;

            String val = new String(payload, pos, extLen, StandardCharsets.ISO_8859_1);
            extensions.add(new AbstractMap.SimpleEntry<>(extType, val));
            pos += extLen;
        }

        return extensions;
    }

    private static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}
