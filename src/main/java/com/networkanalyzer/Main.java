package com.networkanalyzer;

import java.io.IOException;
import java.util.List;

public class Main {

    public static void main(String[] args) {

        PcapFileReader reader = new PcapFileReader();
        PacketParser parser = new PacketParser();
        ConnectionTracker tracker = new ConnectionTracker();
        PacketFilter filter = new PacketFilter();
        TrafficStatistics statistics = new TrafficStatistics();
        AnalysisReport report = new AnalysisReport();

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

        try {

            String filePath = args.length > 0
                    ? args[0]
                    : "samples/http (2).cap";

            // Read PCAP file
            List<byte[]> rawPackets = reader.readPackets(filePath);

            // Display packet details
            System.out.println("\n================ PACKET ANALYSIS ================");

            System.out.printf(
                    "%-15s %-15s %-8s %-8s %-8s %-8s%n",
                    "SOURCE IP",
                    "DESTINATION IP",
                    "PROTOCOL",
                    "SRC PORT",
                    "DST PORT",
                    "LENGTH"
            );

            System.out.println(
                    "---------------------------------------------------------------"
            );

            // Process every packet
            for (byte[] rawPacket : rawPackets) {

                NetworkPacket packet = parser.parse(rawPacket);

                System.out.println(packet);

                // Track network connections
                tracker.track(packet);

                // Apply filtering rules
                boolean allowed = filter.isAllowed(packet);

                // Record traffic statistics
                statistics.recordPacket(packet, allowed);
            }

            // Display connection tracking
            tracker.printConnections();

            // Display filtering rules and results
            filter.printRules();
            filter.printStatistics();

            // Display traffic statistics
            statistics.printStatistics();

            // Generate consolidated analysis report
            report.generateReport(statistics, tracker);

        } catch (IOException e) {

            System.out.println(
                    "Error reading or analysing PCAP file: "
                            + e.getMessage()
            );
        }
    }
}