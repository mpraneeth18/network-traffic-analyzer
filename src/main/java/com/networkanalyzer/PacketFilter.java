package com.networkanalyzer;

import java.util.ArrayList;
import java.util.List;

public class PacketFilter {

    public enum Action {
        ALLOW,
        BLOCK
    }

    private final List<Rule> rules = new ArrayList<>();

    private int allowedPackets;
    private int blockedPackets;

    // Add a normal rule at the end.
    public void addRule(
            String protocol,
            String sourceIp,
            String destinationIp,
            Integer sourcePort,
            Integer destinationPort,
            Action action) {

        rules.add(new Rule(
                protocol,
                sourceIp,
                destinationIp,
                sourcePort,
                destinationPort,
                action
        ));
    }

    // Custom rules get priority over existing rules.
    public void addPriorityRule(
            String protocol,
            String sourceIp,
            String destinationIp,
            Integer sourcePort,
            Integer destinationPort,
            Action action) {

        rules.add(0, new Rule(
                protocol,
                sourceIp,
                destinationIp,
                sourcePort,
                destinationPort,
                action
        ));
    }

    // Check whether a packet matches a rule.
    public boolean isAllowed(NetworkPacket packet) {

        for (Rule rule : rules) {

            if (rule.matches(packet)) {

                if (rule.action == Action.ALLOW) {
                    allowedPackets++;
                    return true;
                } else {
                    blockedPackets++;
                    return false;
                }
            }
        }

        // Default action: allow if no rule matches.
        allowedPackets++;
        return true;
    }

    public void resetStatistics() {
        allowedPackets = 0;
        blockedPackets = 0;
    }

    public void clearRules() {
        rules.clear();
    }

    public void printRules() {

        System.out.println("\n========== FILTER RULES ==========");

        if (rules.isEmpty()) {
            System.out.println("No rules configured.");
        }

        int number = 1;

        for (Rule rule : rules) {
            System.out.println(number++ + ". " + rule);
        }
    }

    public void printStatistics() {

        System.out.println("\n========== FILTER STATISTICS ==========");
        System.out.println("Allowed packets : " + allowedPackets);
        System.out.println("Blocked packets : " + blockedPackets);
        System.out.println("Total evaluated : "
                + (allowedPackets + blockedPackets));
        System.out.println("=======================================");
    }

    private static class Rule {

        private final String protocol;
        private final String sourceIp;
        private final String destinationIp;
        private final Integer sourcePort;
        private final Integer destinationPort;
        private final Action action;

        public Rule(
                String protocol,
                String sourceIp,
                String destinationIp,
                Integer sourcePort,
                Integer destinationPort,
                Action action) {

            this.protocol = protocol;
            this.sourceIp = sourceIp;
            this.destinationIp = destinationIp;
            this.sourcePort = sourcePort;
            this.destinationPort = destinationPort;
            this.action = action;
        }

        public boolean matches(NetworkPacket packet) {

            return matchesText(protocol, packet.getProtocol())
                    && matchesText(sourceIp, packet.getSourceIp())
                    && matchesText(destinationIp, packet.getDestinationIp())
                    && matchesNumber(sourcePort, packet.getSourcePort())
                    && matchesNumber(destinationPort, packet.getDestinationPort());
        }

        private boolean matchesText(String expected, String actual) {

            return expected == null
                    || expected.equalsIgnoreCase(actual);
        }

        private boolean matchesNumber(Integer expected, int actual) {

            return expected == null || expected == actual;
        }

        @Override
        public String toString() {

            return action
                    + " | Protocol: " + (protocol == null ? "ANY" : protocol)
                    + " | Source IP: " + (sourceIp == null ? "ANY" : sourceIp)
                    + " | Destination IP: "
                    + (destinationIp == null ? "ANY" : destinationIp)
                    + " | Source Port: "
                    + (sourcePort == null ? "ANY" : sourcePort)
                    + " | Destination Port: "
                    + (destinationPort == null ? "ANY" : destinationPort);
        }
    }
}