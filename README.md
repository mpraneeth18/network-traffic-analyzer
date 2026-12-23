# NetScope

NetScope is a network traffic analyzer developed using Java 21 and Spring Boot. It analyzes PCAP files, extracts packet information, tracks network connections, and filters packets based on predefined rules.

## Features

- PCAP file upload and analysis
- Ethernet, IPv4, TCP and UDP packet parsing
- Network connection tracking
- Rule-based packet filtering
- Traffic statistics and protocol distribution
- Packet search and inspection
- Web-based dashboard

## Technologies Used

Java 21, Spring Boot, Maven, HTML, CSS and JavaScript.

## How It Works

1. The user uploads a PCAP file through the web dashboard.
2. The Spring Boot backend receives the uploaded file.
3. PcapFileReader reads the raw packet data from the file.
4. PacketParser extracts information such as IP addresses, ports and protocols.
5. ConnectionTracker groups packets belonging to the same network connection.
6. PacketFilter checks packets against the configured filtering rules.
7. TrafficStatistics calculates traffic and filtering statistics.
8. The analysis results are returned to the dashboard for display.

## Project Structure

```text
network-traffic-analyzer/
│
├── src/
│   └── main/
│       ├── java/
│       │   └── com/
│       │       └── networkanalyzer/
│       │           ├── Main.java
│       │           ├── PcapFileReader.java
│       │           ├── PacketParser.java
│       │           ├── NetworkPacket.java
│       │           ├── ConnectionTracker.java
│       │           ├── PacketFilter.java
│       │           ├── TrafficStatistics.java
│       │           ├── AnalysisReport.java
│       │           ├── PacketAnalysisEngine.java
│       │           ├── AnalysisResult.java
│       │           └── AnalysisController.java
│       │
│       └── resources/
│           └── static/
│               ├── index.html
│               ├── css/
│               │   └── style.css
│               └── js/
│                   └── app.js
│
├── pom.xml
└── README.md
```

## How to Run

Requirements: JDK 21, Maven 3.9 or later, and Git.

1. Clone the repository.

   git clone https://github.com/mpraneeth18/network-traffic-analyzer.git

2. Open the project directory.

   cd network-traffic-analyzer

3. Build the project.

   mvn clean package

4. Start the application.

   mvn spring-boot:run

5. Open http://localhost:8080 in your browser.

Upload a PCAP file to view the analysis results.

## Limitations

- Supports offline PCAP analysis only.
- Does not currently support live packet capture.
- IPv6 and VLAN parsing are not implemented.

## Live Demo

https://netscope-az3j.onrender.com/

## Author

Praneeth

GitHub: https://github.com/mpraneeth18
