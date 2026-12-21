package com.networkanalyzer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class PacketParser {

    public NetworkPacket parse(byte[] data) {

        NetworkPacket packet = new NetworkPacket();
        packet.setPacketLength(data.length);

        // Minimum Ethernet header is 14 bytes
        if (data.length < 14) {
            return packet;
        }

        // Extract Ethernet MAC addresses
        packet.setDestinationMac(getMacAddress(data, 0));
        packet.setSourceMac(getMacAddress(data, 6));

        int etherType = readUnsignedShort(data, 12);

        // Support IPv4 packets only
        if (etherType != 0x0800 || data.length < 34) {
            return packet;
        }

        int ipStart = 14;

        int versionAndHeaderLength = data[ipStart] & 0xFF;
        int ipVersion = (versionAndHeaderLength >> 4) & 0x0F;
        int ipHeaderLength = (versionAndHeaderLength & 0x0F) * 4;

        if (ipVersion != 4 || ipHeaderLength < 20
                || data.length < ipStart + ipHeaderLength) {
            return packet;
        }

        int totalIpLength = readUnsignedShort(data, ipStart + 2);

        if (totalIpLength < ipHeaderLength
                || totalIpLength > data.length - ipStart) {
            return packet;
        }

        // Extract IPv4 addresses
        packet.setSourceIp(getIpAddress(data, ipStart + 12));
        packet.setDestinationIp(getIpAddress(data, ipStart + 16));

        int protocolNumber = data[ipStart + 9] & 0xFF;

        int transportStart = ipStart + ipHeaderLength;

        // Do not parse transport headers in fragmented IPv4 packets
        int fragmentField = readUnsignedShort(data, ipStart + 6);
        boolean fragmented = (fragmentField & 0x3FFF) != 0;

        if (fragmented) {
            packet.setProtocol("IP-" + protocolNumber + " (FRAGMENT)");
            return packet;
        }

        // TCP
        if (protocolNumber == 6) {

            packet.setProtocol("TCP");

            if (totalIpLength < ipHeaderLength + 20
                    || data.length < transportStart + 20) {
                return packet;
            }

            int tcpHeaderLength =
                    ((data[transportStart + 12] & 0xFF) >> 4) * 4;

            if (tcpHeaderLength < 20
                    || totalIpLength < ipHeaderLength + tcpHeaderLength
                    || data.length < transportStart + tcpHeaderLength) {
                return packet;
            }

            packet.setSourcePort(readUnsignedShort(data, transportStart));
            packet.setDestinationPort(
                    readUnsignedShort(data, transportStart + 2));

        }

        // UDP
        else if (protocolNumber == 17) {

            packet.setProtocol("UDP");

            if (totalIpLength < ipHeaderLength + 8
                    || data.length < transportStart + 8) {
                return packet;
            }

            packet.setSourcePort(readUnsignedShort(data, transportStart));
            packet.setDestinationPort(
                    readUnsignedShort(data, transportStart + 2));

        }

        // Other IPv4 protocols
        else {
            packet.setProtocol("IP-" + protocolNumber);
        }

        return packet;
    }

    private String getMacAddress(byte[] data, int start) {

        StringBuilder mac = new StringBuilder();

        for (int i = 0; i < 6; i++) {

            if (i > 0) {
                mac.append(":");
            }

            mac.append(String.format("%02X", data[start + i] & 0xFF));
        }

        return mac.toString();
    }

    private String getIpAddress(byte[] data, int start) {

        return (data[start] & 0xFF) + "."
                + (data[start + 1] & 0xFF) + "."
                + (data[start + 2] & 0xFF) + "."
                + (data[start + 3] & 0xFF);
    }

    private int readUnsignedShort(byte[] data, int offset) {

        return ((data[offset] & 0xFF) << 8)
                | (data[offset + 1] & 0xFF);
    }
}