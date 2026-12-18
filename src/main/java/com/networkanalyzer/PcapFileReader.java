
package com.networkanalyzer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public class PcapFileReader {

    public void readHeader(String filePath) throws IOException {

        Path path = Path.of(filePath);

        try (InputStream input = Files.newInputStream(path)) {

            byte[] header = input.readNBytes(24);

            System.out.println("PCAP File Reader");
            System.out.println("----------------");

            System.out.println("Bytes read: " + header.length);

            if (header.length != 24) {
                throw new IOException("Invalid PCAP file header");
            }

            System.out.println("PCAP header read successfully!");
        }
    }
}