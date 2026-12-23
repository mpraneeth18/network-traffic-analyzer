package com.networkanalyzer;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

@RestController
@RequestMapping("/api")
public class AnalysisController {

    private final PacketAnalysisEngine engine = new PacketAnalysisEngine();

    private AnalysisResult latestResult;

    @PostMapping(
            value = "/analyze",
            consumes = MediaType.MULTIPART_FORM_DATA_VALUE
    )
    public ResponseEntity<?> analyzeFile(
            @RequestParam("file") MultipartFile file) {

        if (file.isEmpty()) {
            return ResponseEntity.badRequest()
                    .body("Please upload a PCAP file.");
        }

        String filename = file.getOriginalFilename();

        if (filename == null ||
                !(filename.toLowerCase().endsWith(".pcap")
                || filename.toLowerCase().endsWith(".cap"))) {

            return ResponseEntity.badRequest()
                    .body("Only .pcap and .cap files are supported.");
        }

        Path temporaryFile = null;

        try {
            temporaryFile = Files.createTempFile(
                    "network-analysis-", ".pcap"
            );

            file.transferTo(temporaryFile);

            latestResult = engine.analyze(temporaryFile.toString());

            return ResponseEntity.ok(latestResult);

        } catch (IOException e) {

            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Unable to analyse PCAP file: " + e.getMessage());

        } finally {

            if (temporaryFile != null) {
                try {
                    Files.deleteIfExists(temporaryFile);
                } catch (IOException e) {
                    System.err.println(
                            "Unable to delete temporary file: "
                                    + e.getMessage()
                    );
                }
            }
        }
    }

    // Return the latest packet analysis.
    @GetMapping("/packets")
    public ResponseEntity<?> getPackets() {

        if (latestResult == null) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body("Please upload a PCAP file first.");
        }

        return ResponseEntity.ok(latestResult);
    }

    // Apply a custom Allow/Block rule.
    @PostMapping("/rules")
    public ResponseEntity<?> addRule(
            @RequestBody RuleRequest request) {

        if (latestResult == null) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body("Please upload a PCAP file first.");
        }

        if (request.getAction() == null ||
                request.getAction().isBlank()) {

            return ResponseEntity.badRequest()
                    .body("Rule action is required.");
        }

        PacketFilter.Action action;

        try {
            action = PacketFilter.Action.valueOf(
                    request.getAction().toUpperCase()
            );
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest()
                    .body("Action must be ALLOW or BLOCK.");
        }

        latestResult = engine.addRule(
                request.getProtocol(),
                request.getSourceIp(),
                request.getDestinationIp(),
                request.getSourcePort(),
                request.getDestinationPort(),
                action
        );

        return ResponseEntity.ok(latestResult);
    }

    // Request structure for custom filtering rules.
    public static class RuleRequest {

        private String protocol;
        private String sourceIp;
        private String destinationIp;
        private Integer sourcePort;
        private Integer destinationPort;
        private String action;

        public String getProtocol() {
            return protocol;
        }

        public void setProtocol(String protocol) {
            this.protocol = protocol;
        }

        public String getSourceIp() {
            return sourceIp;
        }

        public void setSourceIp(String sourceIp) {
            this.sourceIp = sourceIp;
        }

        public String getDestinationIp() {
            return destinationIp;
        }

        public void setDestinationIp(String destinationIp) {
            this.destinationIp = destinationIp;
        }

        public Integer getSourcePort() {
            return sourcePort;
        }

        public void setSourcePort(Integer sourcePort) {
            this.sourcePort = sourcePort;
        }

        public Integer getDestinationPort() {
            return destinationPort;
        }

        public void setDestinationPort(Integer destinationPort) {
            this.destinationPort = destinationPort;
        }

        public String getAction() {
            return action;
        }

        public void setAction(String action) {
            this.action = action;
        }
    }
}