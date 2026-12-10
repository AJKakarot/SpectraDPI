package com.packetanalyzer.dpi;

import java.util.Optional;

/**
 * Extracts SNI from QUIC Initial packets containing embedded TLS Client Hello data.
 */
public final class QUICSNIExtractor {
    private QUICSNIExtractor() {}

    public static boolean isQUICInitial(byte[] payload, int offset, int length) {
        if (payload == null || length < 5 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        return (payload[offset] & 0x80) != 0;
    }

    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isQUICInitial(payload, offset, length)) {
            return Optional.empty();
        }
        int end = offset + length;
        for (int i = offset; i + 50 < end; i++) {
            if ((payload[i] & 0xFF) == 0x01 && i - 5 >= offset) {
                Optional<String> result = SNIExtractor.extract(payload, i - 5, end - (i - 5));
                if (result.isPresent()) {
                    return result;
                }
            }
        }
        return Optional.empty();
    }
}
