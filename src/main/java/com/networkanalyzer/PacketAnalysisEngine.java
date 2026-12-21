package com.networkanalyzer;

import java.io.IOException;
import java.util.List;

public class PacketAnalysisEngine {

    public AnalysisResult analyze(String filePath) throws IOException {

        PcapFileReader reader = new PcapFileReader();
        PacketParser parser = new PacketParser();
        ConnectionTracker tracker = new ConnectionTracker();
        PacketFilter filter = new PacketFilter();
        TrafficStatistics statistics = new TrafficStatistics();

        // Configure filtering rules
        filter.addRule(
                "UDP", null, null, null, null,
                PacketFilter.Action.BLOCK
        );

        filter.addRule(
                null, null, null, null, 23,
                PacketFilter.Action.BLOCK
        );

        filter.addRule(
                "TCP", null, null, null, null,
                PacketFilter.Action.ALLOW
        );

        // Read PCAP file
        List<byte[]> rawPackets = reader.readPackets(filePath);

        // Process every packet
        for (byte[] rawPacket : rawPackets) {

            NetworkPacket packet = parser.parse(rawPacket);

            tracker.track(packet);

            boolean allowed = filter.isAllowed(packet);

            statistics.recordPacket(packet, allowed);
        }

        return new AnalysisResult(tracker, statistics);
    }
}