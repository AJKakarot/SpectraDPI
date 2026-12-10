package com.packetanalyzer.dpi;

/**
 * Lifecycle states of a tracked connection.
 */
public enum ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
}
