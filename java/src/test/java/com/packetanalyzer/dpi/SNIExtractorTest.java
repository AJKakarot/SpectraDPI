package com.packetanalyzer.dpi;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SNIExtractorTest {

    @Test
    void extractsSniHttpHostAndDnsQuery() {
        byte[] tlsPayload = buildClientHello("www.youtube.com");
        Optional<String> sni = SNIExtractor.extract(tlsPayload, 0, tlsPayload.length);
        assertEquals(Optional.of("www.youtube.com"), sni);
        assertEquals(AppType.YOUTUBE, AppType.fromSni(sni.get()));

        byte[] httpPayload = "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII);
        Optional<String> host = HTTPHostExtractor.extract(httpPayload, 0, httpPayload.length);
        assertEquals(Optional.of("example.com"), host);

        byte[] dnsPayload = buildDnsQuery("api.twitter.com");
        Optional<String> query = DNSExtractor.extractQuery(dnsPayload, 0, dnsPayload.length);
        assertEquals(Optional.of("api.twitter.com"), query);
        assertTrue(AppType.fromSni("www.netflix.com") == AppType.NETFLIX);
        assertTrue(AppType.fromSni("www.microsoft.com") == AppType.MICROSOFT);
    }

    private static byte[] buildClientHello(String hostname) {
        byte[] hostBytes = hostname.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream sniExt = new ByteArrayOutputStream();
        int listLen = 3 + hostBytes.length;
        int extLen = 2 + listLen;
        // Extension type 0x0000 (SNI)
        sniExt.write(0x00);
        sniExt.write(0x00);
        sniExt.write((extLen >> 8) & 0xFF);
        sniExt.write(extLen & 0xFF);
        sniExt.write((listLen >> 8) & 0xFF);
        sniExt.write(listLen & 0xFF);
        sniExt.write(0x00); // host_name
        sniExt.write((hostBytes.length >> 8) & 0xFF);
        sniExt.write(hostBytes.length & 0xFF);
        sniExt.writeBytes(hostBytes);

        byte[] extBytes = sniExt.toByteArray();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03);
        body.write(0x03); // TLS 1.2
        for (int i = 0; i < 32; i++) body.write(i); // Random
        body.write(0x00); // Session ID length
        body.write(0x00);
        body.write(0x02); // Cipher suites length
        body.write(0x13);
        body.write(0x01); // TLS_AES_128_GCM_SHA256
        body.write(0x01);
        body.write(0x00); // Compression methods
        body.write((extBytes.length >> 8) & 0xFF);
        body.write(extBytes.length & 0xFF);
        body.writeBytes(extBytes);

        byte[] bodyBytes = body.toByteArray();
        int handshakeLen = bodyBytes.length;
        int recordLen = 4 + handshakeLen;

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16); // Handshake
        record.write(0x03);
        record.write(0x01); // TLS 1.0 record layer
        record.write((recordLen >> 8) & 0xFF);
        record.write(recordLen & 0xFF);
        record.write(0x01); // Client Hello
        record.write((handshakeLen >> 16) & 0xFF);
        record.write((handshakeLen >> 8) & 0xFF);
        record.write(handshakeLen & 0xFF);
        record.writeBytes(bodyBytes);
        return record.toByteArray();
    }

    private static byte[] buildDnsQuery(String domain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x12);
        out.write(0x34); // Tx ID
        out.write(0x01);
        out.write(0x00); // Standard query (QR=0)
        out.write(0x00);
        out.write(0x01); // QDCOUNT=1
        for (int i = 0; i < 6; i++) out.write(0x00); // AN/NS/AR counts
        for (String label : domain.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.writeBytes(bytes);
        }
        out.write(0x00);
        out.write(0x00);
        out.write(0x01);
        out.write(0x00);
        out.write(0x01);
        return out.toByteArray();
    }
}
