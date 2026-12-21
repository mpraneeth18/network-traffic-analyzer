package com.networkanalyzer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class PcapFileReader {

    public List<byte[]> readPackets(String filePath) throws IOException {

        Path path = Path.of(filePath);
        List<byte[]> packets = new ArrayList<>();

        try (InputStream input = Files.newInputStream(path)) {

            // Read the 24-byte global header
            byte[] header = input.readNBytes(24);

            if (header.length != 24) {
                throw new IOException("Invalid or incomplete PCAP global header");
            }

            ByteOrder byteOrder;
            String timestampPrecision;

            if ((header[0] & 0xFF) == 0xD4
                    && (header[1] & 0xFF) == 0xC3
                    && (header[2] & 0xFF) == 0xB2
                    && (header[3] & 0xFF) == 0xA1) {

                byteOrder = ByteOrder.LITTLE_ENDIAN;
                timestampPrecision = "Microseconds";

            } else if ((header[0] & 0xFF) == 0xA1
                    && (header[1] & 0xFF) == 0xB2
                    && (header[2] & 0xFF) == 0xC3
                    && (header[3] & 0xFF) == 0xD4) {

                byteOrder = ByteOrder.BIG_ENDIAN;
                timestampPrecision = "Microseconds";

            } else if ((header[0] & 0xFF) == 0x4D
                    && (header[1] & 0xFF) == 0x3C
                    && (header[2] & 0xFF) == 0xB2
                    && (header[3] & 0xFF) == 0xA1) {

                byteOrder = ByteOrder.LITTLE_ENDIAN;
                timestampPrecision = "Nanoseconds";

            } else if ((header[0] & 0xFF) == 0xA1
                    && (header[1] & 0xFF) == 0xB2
                    && (header[2] & 0xFF) == 0x3C
                    && (header[3] & 0xFF) == 0x4D) {

                byteOrder = ByteOrder.BIG_ENDIAN;
                timestampPrecision = "Nanoseconds";

            } else {
                throw new IOException("Unsupported or invalid PCAP file format");
            }

            ByteBuffer buffer = ByteBuffer.wrap(header);
            buffer.order(byteOrder);

            buffer.position(4);

            int versionMajor = Short.toUnsignedInt(buffer.getShort());
            int versionMinor = Short.toUnsignedInt(buffer.getShort());

            int timezoneOffset = buffer.getInt();
            long timestampAccuracy = Integer.toUnsignedLong(buffer.getInt());
            long snapshotLength = Integer.toUnsignedLong(buffer.getInt());
            long linkLayerType = Integer.toUnsignedLong(buffer.getInt());

            if (snapshotLength == 0 || snapshotLength > Integer.MAX_VALUE) {
                throw new IOException("Unsupported PCAP snapshot length");
            }

            System.out.println("\n========== PCAP FILE DETAILS ==========");
            System.out.println("Version          : " + versionMajor + "." + versionMinor);
            System.out.println("Byte Order       : " + byteOrder);
            System.out.println("Timestamp        : " + timestampPrecision);
            System.out.println("Timezone Offset  : " + timezoneOffset);
            System.out.println("Timestamp Accuracy: " + timestampAccuracy);
            System.out.println("Snapshot Length  : " + snapshotLength);
            System.out.println("Link Layer Type  : " + linkLayerType);
            System.out.println("=======================================\n");

            while (true) {

                byte[] recordHeader = input.readNBytes(16);

                if (recordHeader.length == 0) {
                    break;
                }

                if (recordHeader.length != 16) {
                    throw new IOException("Incomplete packet record header");
                }

                ByteBuffer recordBuffer = ByteBuffer.wrap(recordHeader);
                recordBuffer.order(byteOrder);

                long timestampSeconds =
                        Integer.toUnsignedLong(recordBuffer.getInt());

                long timestampFraction =
                        Integer.toUnsignedLong(recordBuffer.getInt());

                long capturedLength =
                        Integer.toUnsignedLong(recordBuffer.getInt());

                long originalLength =
                        Integer.toUnsignedLong(recordBuffer.getInt());

                if (capturedLength > snapshotLength
                        || capturedLength > 16 * 1024 * 1024) {
                    throw new IOException("Invalid or unsupported packet length: "
                            + capturedLength);
                }

                byte[] packetData = input.readNBytes((int) capturedLength);

                if (packetData.length != capturedLength) {
                    throw new IOException("Incomplete packet data");
                }

                packets.add(packetData);
            }

            System.out.println("Total packets read: " + packets.size());
            System.out.println("PCAP reading completed successfully!");

        }

        return packets;
    }
}