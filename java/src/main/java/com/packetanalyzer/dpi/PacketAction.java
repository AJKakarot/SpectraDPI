package com.packetanalyzer.dpi;

/**
 * Action decided for a packet by the fast-path processor.
 */
public enum PacketAction {
    FORWARD,
    DROP,
    INSPECT,
    LOG_ONLY
}
