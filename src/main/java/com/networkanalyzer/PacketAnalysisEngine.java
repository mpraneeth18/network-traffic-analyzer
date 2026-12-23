package com.networkanalyzer;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class PacketAnalysisEngine {

    private final List<CustomRule> customRules = new ArrayList<>();
    private List<NetworkPacket> lastPackets = new ArrayList<>();

    public AnalysisResult analyze(String filePath) throws IOException {

        PcapFileReader reader = new PcapFileReader();
        PacketParser parser = new PacketParser();

        customRules.clear();
        lastPackets.clear();

        List<byte[]> rawPackets = reader.readPackets(filePath);

        for (byte[] rawPacket : rawPackets) {
            NetworkPacket packet = parser.parse(rawPacket);
            lastPackets.add(packet);
        }

        return buildResult();
    }

    public AnalysisResult addRule(
            String protocol,
            String sourceIp,
            String destinationIp,
            Integer sourcePort,
            Integer destinationPort,
            PacketFilter.Action action) {

        customRules.add(new CustomRule(
                protocol,
                sourceIp,
                destinationIp,
                sourcePort,
                destinationPort,
                action
        ));

        return buildResult();
    }

    private AnalysisResult buildResult() {

        ConnectionTracker tracker = new ConnectionTracker();
        PacketFilter filter = new PacketFilter();
        TrafficStatistics statistics = new TrafficStatistics();

        // Default filtering rules.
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

        // Custom rules have priority over default rules.
        for (CustomRule rule : customRules) {
            filter.addPriorityRule(
                    rule.protocol,
                    rule.sourceIp,
                    rule.destinationIp,
                    rule.sourcePort,
                    rule.destinationPort,
                    rule.action
            );
        }

        List<Boolean> packetStatuses = new ArrayList<>();

        for (NetworkPacket packet : lastPackets) {

            tracker.track(packet);

            boolean allowed = filter.isAllowed(packet);

            packetStatuses.add(allowed);
            statistics.recordPacket(packet, allowed);
        }

        return new AnalysisResult(
                lastPackets,
                tracker,
                statistics,
                packetStatuses
        );
    }

    private static class CustomRule {

        private final String protocol;
        private final String sourceIp;
        private final String destinationIp;
        private final Integer sourcePort;
        private final Integer destinationPort;
        private final PacketFilter.Action action;

        private CustomRule(
                String protocol,
                String sourceIp,
                String destinationIp,
                Integer sourcePort,
                Integer destinationPort,
                PacketFilter.Action action) {

            this.protocol = protocol;
            this.sourceIp = sourceIp;
            this.destinationIp = destinationIp;
            this.sourcePort = sourcePort;
            this.destinationPort = destinationPort;
            this.action = action;
        }
    }
}