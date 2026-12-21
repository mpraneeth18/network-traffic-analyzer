package com.networkanalyzer;

import java.util.LinkedHashMap;
import java.util.Map;

public class ConnectionTracker {

    private final Map<String, Connection> connections = new LinkedHashMap<>();

    public void track(NetworkPacket packet) {

        if (packet.getSourceIp() == null
                || packet.getDestinationIp() == null) {
            return;
        }

        String source = packet.getSourceIp() + ":" + packet.getSourcePort();
        String destination = packet.getDestinationIp() + ":" + packet.getDestinationPort();

        // Create the same key for both directions of a connection
        boolean forward = source.compareTo(destination) <= 0;

        String endpointA = forward ? source : destination;
        String endpointB = forward ? destination : source;

        String key = packet.getProtocol() + "|" + endpointA + "|" + endpointB;

        Connection connection = connections.get(key);

        if (connection == null) {
            connection = new Connection(
                    packet.getProtocol(),
                    endpointA,
                    endpointB
            );
            connections.put(key, connection);
        }

        connection.addPacket(packet.getPacketLength(), forward);
    }

    public void printConnections() {

        System.out.println("\n============== CONNECTION TRACKING ==============");

        System.out.printf(
                "%-8s %-24s %-24s %-10s %-10s %-12s%n",
                "PROTOCOL", "ENDPOINT A", "ENDPOINT B",
                "PACKETS", "BYTES", "DIRECTION"
        );

        System.out.println(
                "--------------------------------------------------------------------------"
        );

        for (Connection connection : connections.values()) {

            System.out.printf(
                    "%-8s %-24s %-24s %-10d %-10d %d -> %d%n",
                    connection.protocol,
                    connection.endpointA,
                    connection.endpointB,
                    connection.totalPackets,
                    connection.totalBytes,
                    connection.packetsAToB,
                    connection.packetsBToA
            );
        }

        System.out.println("--------------------------------------------------");
        System.out.println("Unique connections: " + connections.size());
    }

    public int getConnectionCount() {
        return connections.size();
    }

    private static class Connection {

        private final String protocol;
        private final String endpointA;
        private final String endpointB;

        private int totalPackets;
        private long totalBytes;
        private int packetsAToB;
        private int packetsBToA;

        public Connection(String protocol, String endpointA, String endpointB) {
            this.protocol = protocol;
            this.endpointA = endpointA;
            this.endpointB = endpointB;
        }

        public void addPacket(int packetLength, boolean forward) {

            totalPackets++;
            totalBytes += packetLength;

            if (forward) {
                packetsAToB++;
            } else {
                packetsBToA++;
            }
        }
    }
}
