package com.networkanalyzer;

import java.io.IOException;
import java.util.List;

public class Main {

    public static void main(String[] args) {

        PcapFileReader reader = new PcapFileReader();
        PacketParser parser = new PacketParser();
        ConnectionTracker tracker = new ConnectionTracker();

        try {

            List<byte[]> rawPackets =
                    reader.readPackets("samples/http (2).cap");

            System.out.println("\n================ PACKET ANALYSIS ================");

            System.out.printf(
                    "%-15s %-15s %-8s %-8s %-8s %-8s%n",
                    "SOURCE IP", "DESTINATION IP",
                    "PROTOCOL", "SRC PORT", "DST PORT", "LENGTH"
            );

            System.out.println(
                    "---------------------------------------------------------------"
            );

            for (byte[] rawPacket : rawPackets) {

                NetworkPacket packet = parser.parse(rawPacket);

                System.out.println(packet);

                tracker.track(packet);
            }

            System.out.println(
                    "\nTotal packets analysed: " + rawPackets.size()
            );

            tracker.printConnections();

        } catch (IOException e) {

            System.out.println("Error: " + e.getMessage());
        }
    }
}
