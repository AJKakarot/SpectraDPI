package com.packetanalyzer.dpi;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts queried domain names from DNS query packets.
 */
public final class DNSExtractor {
    private DNSExtractor() {}

    public static boolean isDNSQuery(byte[] payload, int offset, int length) {
        if (payload == null || length < 12 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        int flags = payload[offset + 2] & 0xFF;
        if ((flags & 0x80) != 0) {
            return false;
        }
        int qdcount = ((payload[offset + 4] & 0xFF) << 8) | (payload[offset + 5] & 0xFF);
        return qdcount > 0;
    }

    public static Optional<String> extractQuery(byte[] payload, int offset, int length) {
        if (!isDNSQuery(payload, offset, length)) {
            return Optional.empty();
        }

        int pos = offset + 12;
        int endLimit = offset + length;
        StringBuilder domain = new StringBuilder();

        while (pos < endLimit) {
            int labelLen = payload[pos] & 0xFF;
            if (labelLen == 0 || labelLen > 63) {
                break;
            }
            pos++;
            if (pos + labelLen > endLimit) {
                break;
            }
            if (domain.length() > 0) {
                domain.append('.');
            }
            domain.append(new String(payload, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;
        }

        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }
}
