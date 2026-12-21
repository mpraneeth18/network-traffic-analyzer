package com.networkanalyzer;

public class AnalysisResult {

    private final ConnectionTracker tracker;
    private final TrafficStatistics statistics;

    public AnalysisResult(
            ConnectionTracker tracker,
            TrafficStatistics statistics) {

        this.tracker = tracker;
        this.statistics = statistics;
    }

    public ConnectionTracker getTracker() {
        return tracker;
    }

    public TrafficStatistics getStatistics() {
        return statistics;
    }
}