package com.networkanalyzer;

import java.util.Comparator;
import java.util.Map;

public class AnalysisReport {

    public void generateReport(
            TrafficStatistics statistics,
            ConnectionTracker tracker) {

        System.out.println("\n");
        System.out.println("==================================================");
        System.out.println("             NETWORK ANALYSIS REPORT");
        System.out.println("==================================================");

        // Capture overview
        System.out.println("\n1. CAPTURE OVERVIEW");
        System.out.println("----------------------------------------");
        System.out.println("Total packets       : "
                + statistics.getTotalPackets());
        System.out.println("Total bytes         : "
                + statistics.getTotalBytes());
        System.out.println("Unique connections  : "
                + tracker.getConnectionCount());

        // Protocol distribution
        System.out.println("\n2. PROTOCOL DISTRIBUTION");
        System.out.println("----------------------------------------");

        System.out.println("TCP packets         : "
                + statistics.getTcpPackets());
        System.out.println("UDP packets         : "
                + statistics.getUdpPackets());
        System.out.println("Other packets       : "
                + statistics.getOtherPackets());

        for (Map.Entry<String, Integer> entry
                : statistics.getProtocolCounts().entrySet()) {

            double percentage = statistics.getTotalPackets() == 0
                    ? 0
                    : entry.getValue() * 100.0
                    / statistics.getTotalPackets();

            System.out.printf(
                    "%-15s : %d (%.2f%%)%n",
                    entry.getKey(),
                    entry.getValue(),
                    percentage
            );
        }

        // Filtering results
        System.out.println("\n3. FILTERING RESULTS");
        System.out.println("----------------------------------------");

        System.out.println("Allowed packets     : "
                + statistics.getAllowedPackets());
        System.out.println("Blocked packets     : "
                + statistics.getBlockedPackets());
        System.out.println("Allowed bytes       : "
                + statistics.getAllowedBytes());
        System.out.println("Blocked bytes       : "
                + statistics.getBlockedBytes());

        // Top IP addresses
        System.out.println("\n4. TOP SOURCE IP ADDRESSES");
        printTopAddresses(statistics.getSourceIpBytes());

        System.out.println("\n5. TOP DESTINATION IP ADDRESSES");
        printTopAddresses(statistics.getDestinationIpBytes());

        // Observations
        System.out.println("\n6. ANALYSIS OBSERVATIONS");
        System.out.println("----------------------------------------");

        if (statistics.getTotalPackets() == 0) {
            System.out.println("No packets were available for analysis.");
        } else {

            System.out.println(
                    "The capture contains "
                            + statistics.getTotalPackets()
                            + " packets."
            );

            System.out.println(
                    "TCP accounts for "
                            + percentage(
                                    statistics.getTcpPackets(),
                                    statistics.getTotalPackets()
                            )
                            + "% of packets."
            );

            System.out.println(
                    "UDP accounts for "
                            + percentage(
                                    statistics.getUdpPackets(),
                                    statistics.getTotalPackets()
                            )
                            + "% of packets."
            );

            System.out.println(
                    statistics.getBlockedPackets()
                            + " packets were classified as blocked "
                            + "by the configured filtering rules."
            );
        }

        System.out.println("\n==================================================");
        System.out.println("             END OF ANALYSIS REPORT");
        System.out.println("==================================================");
    }

    private void printTopAddresses(Map<String, Long> addresses) {

        addresses.entrySet()
                .stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(
                        Comparator.reverseOrder()))
                .limit(5)
                .forEach(entry -> System.out.println(
                        entry.getKey() + " : "
                                + entry.getValue() + " bytes"
                ));
    }

    private double percentage(int value, int total) {

        if (total == 0) {
            return 0;
        }

        return Math.round(value * 10000.0 / total) / 100.0;
    }
}