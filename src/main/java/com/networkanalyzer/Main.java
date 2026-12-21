package com.networkanalyzer;

import java.io.IOException;

public class Main {

    public static void main(String[] args) {

        String filePath = args.length > 0
                ? args[0]
                : "samples/http (2).cap";

        PacketAnalysisEngine engine = new PacketAnalysisEngine();
        AnalysisReport report = new AnalysisReport();

        try {

            // Execute packet analysis
            AnalysisResult result = engine.analyze(filePath);

            // Retrieve analysis results
            ConnectionTracker tracker = result.getTracker();
            TrafficStatistics statistics = result.getStatistics();

            // Display results
            tracker.printConnections();
            statistics.printStatistics();

            // Generate consolidated report
            report.generateReport(statistics, tracker);

        } catch (IOException e) {

            System.out.println(
                    "Error reading or analysing PCAP file: "
                            + e.getMessage()
            );
        }
    }
}