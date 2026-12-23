package com.networkanalyzer;

import java.util.List;

public class AnalysisResult {

    private final List<NetworkPacket> packets;
    private final ConnectionTracker tracker;
    private final TrafficStatistics statistics;
    private final List<Boolean> packetStatuses;

    public AnalysisResult(
            List<NetworkPacket> packets,
            ConnectionTracker tracker,
            TrafficStatistics statistics,
            List<Boolean> packetStatuses) {

        this.packets = List.copyOf(packets);
        this.tracker = tracker;
        this.statistics = statistics;
        this.packetStatuses = List.copyOf(packetStatuses);
    }

    public List<NetworkPacket> getPackets() {
        return packets;
    }

    public ConnectionTracker getTracker() {
        return tracker;
    }

    public TrafficStatistics getStatistics() {
        return statistics;
    }

    public List<Boolean> getPacketStatuses() {
        return packetStatuses;
    }
}