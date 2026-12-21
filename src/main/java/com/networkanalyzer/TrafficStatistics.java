package com.networkanalyzer;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;

public class TrafficStatistics {

    private int totalPackets;
    private long totalBytes;

    private int tcpPackets;
    private int udpPackets;
    private int otherPackets;

    private int allowedPackets;
    private int blockedPackets;

    private long allowedBytes;
    private long blockedBytes;

    private final Map<String, Integer> protocolCounts = new LinkedHashMap<>();
    private final Map<String, Long> sourceIpBytes = new LinkedHashMap<>();
    private final Map<String, Long> destinationIpBytes = new LinkedHashMap<>();

    // Record each analysed packet and its filtering result
    public void recordPacket(NetworkPacket packet, boolean allowed) {

        totalPackets++;
        totalBytes += packet.getPacketLength();

        String protocol = packet.getProtocol();

        protocolCounts.merge(protocol, 1, Integer::sum);

        if ("TCP".equals(protocol)) {
            tcpPackets++;
        } else if ("UDP".equals(protocol)) {
            udpPackets++;
        } else {
            otherPackets++;
        }

        if (allowed) {
            allowedPackets++;
            allowedBytes += packet.getPacketLength();
        } else {
            blockedPackets++;
            blockedBytes += packet.getPacketLength();
        }

        if (packet.getSourceIp() != null) {
            sourceIpBytes.merge(
                    packet.getSourceIp(),
                    (long) packet.getPacketLength(),
                    Long::sum
            );
        }

        if (packet.getDestinationIp() != null) {
            destinationIpBytes.merge(
                    packet.getDestinationIp(),
                    (long) packet.getPacketLength(),
                    Long::sum
            );
        }
    }

    public void printStatistics() {

        System.out.println("\n========== TRAFFIC STATISTICS ==========");

        System.out.println("Total packets       : " + totalPackets);
        System.out.println("Total bytes         : " + totalBytes);

        System.out.println("\nProtocol Distribution:");
        System.out.println("TCP packets         : " + tcpPackets);
        System.out.println("UDP packets         : " + udpPackets);
        System.out.println("Other packets       : " + otherPackets);

        System.out.println("\nFiltering Statistics:");
        System.out.println("Allowed packets     : " + allowedPackets);
        System.out.println("Blocked packets     : " + blockedPackets);
        System.out.println("Allowed bytes       : " + allowedBytes);
        System.out.println("Blocked bytes       : " + blockedBytes);

        printTopIps("Top Source IPs", sourceIpBytes);
        printTopIps("Top Destination IPs", destinationIpBytes);

        System.out.println("========================================");
    }

    private void printTopIps(String title, Map<String, Long> ipBytes) {

        System.out.println("\n" + title + " (by packet bytes):");

        ipBytes.entrySet()
                .stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(
                        Comparator.reverseOrder()))
                .limit(5)
                .forEach(entry -> System.out.println(
                        entry.getKey() + " : " + entry.getValue() + " bytes"
                ));
    }

    public int getTotalPackets() {
        return totalPackets;
    }

    public long getTotalBytes() {
        return totalBytes;
    }

    public int getTcpPackets() {
        return tcpPackets;
    }

    public int getUdpPackets() {
        return udpPackets;
    }

    public int getOtherPackets() {
        return otherPackets;
    }

    public int getAllowedPackets() {
        return allowedPackets;
    }

    public int getBlockedPackets() {
        return blockedPackets;
    }

    public long getAllowedBytes() {
        return allowedBytes;
    }

    public long getBlockedBytes() {
        return blockedBytes;
    }

    public Map<String, Integer> getProtocolCounts() {
        return new LinkedHashMap<>(protocolCounts);
    }

    public Map<String, Long> getSourceIpBytes() {
        return new LinkedHashMap<>(sourceIpBytes);
    }

    public Map<String, Long> getDestinationIpBytes() {
        return new LinkedHashMap<>(destinationIpBytes);
    }
}