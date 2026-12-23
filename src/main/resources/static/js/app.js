const fileInput = document.getElementById("pcapFile");
const uploadStatus = document.getElementById("uploadStatus");
const packetSearch = document.getElementById("packetSearch");
const packetTableBody = document.getElementById("packetTableBody");

let trafficChart = null;
let analysisResult = null;
let selectedPacketIndex = null;
let activeFilter = "ALL";
let applyingRule = false;

// ==========================================
// PCAP UPLOAD
// ==========================================

fileInput.addEventListener("change", async () => {

    const file = fileInput.files[0];

    if (!file) return;

    uploadStatus.textContent = `Analysing ${file.name}...`;

    const formData = new FormData();
    formData.append("file", file);

    try {

        const response = await fetch("/api/analyze", {
            method: "POST",
            body: formData
        });

        if (!response.ok) {
            throw new Error(await response.text());
        }

        const result = await response.json();

        analysisResult = result;
        selectedPacketIndex = null;
        activeFilter = "ALL";

        packetSearch.value = "";

        updateFilterButtons();
        resetPacketDetails();
        displayResults(result);

        uploadStatus.textContent =
            `Successfully analysed: ${file.name}`;

    } catch (error) {

        console.error("Analysis failed:", error);

        uploadStatus.textContent =
            `Analysis failed: ${error.message}`;

    }

});

// ==========================================
// DASHBOARD DISPLAY
// ==========================================

function displayResults(result) {

    const statistics = result.statistics || {};
    const tracker = result.tracker || {};

    setText("totalPackets", statistics.totalPackets);
    setText("totalBytes", formatBytes(statistics.totalBytes));
    setText("totalConnections", tracker.connectionCount);

    setText("tcpPackets", statistics.tcpPackets);
    setText("udpPackets", statistics.udpPackets);
    setText("otherPackets", statistics.otherPackets);

    setText("allowedPackets", statistics.allowedPackets);
    setText("blockedPackets", statistics.blockedPackets);
    setText("blockedSummary", statistics.blockedPackets);

    setText("allowedBytes", formatBytes(statistics.allowedBytes));
    setText("blockedBytes", formatBytes(statistics.blockedBytes));

    const total = Number(statistics.totalPackets || 0);
    const allowed = Number(statistics.allowedPackets || 0);
    const blocked = Number(statistics.blockedPackets || 0);

    const allowedPercentage = total
        ? ((allowed / total) * 100).toFixed(1)
        : "0.0";

    const blockedPercentage = total
        ? ((blocked / total) * 100).toFixed(1)
        : "0.0";

    setText("allowedPercentage", `${allowedPercentage}% of packets`);
    setText("blockedPercentage", `${blockedPercentage}% of packets`);

    updateChart(statistics);
    renderPackets();

}

// ==========================================
// PACKET TABLE
// ==========================================

function renderPackets() {

    if (!analysisResult) return;

    const packets = analysisResult.packets || [];
    const statuses = analysisResult.packetStatuses || [];

    const searchValue = packetSearch.value
        .trim()
        .toLowerCase();

    const filteredPackets = packets
        .map((packet, index) => ({
            packet,
            index,
            allowed: statuses[index] !== false
        }))
        .filter(item => {

            const status = item.allowed ? "ALLOWED" : "BLOCKED";

            const matchesFilter =
                activeFilter === "ALL" ||
                activeFilter === status;

            const packet = item.packet;

            const searchableText = [
                packet.sourceIp,
                packet.destinationIp,
                packet.sourcePort,
                packet.destinationPort,
                packet.protocol
            ].join(" ").toLowerCase();

            const matchesSearch =
                searchableText.includes(searchValue);

            return matchesFilter && matchesSearch;

        });

    setText(
        "packetCount",
        `${filteredPackets.length} / ${packets.length} PACKETS`
    );

    if (filteredPackets.length === 0) {

        packetTableBody.innerHTML = `
            <tr>
                <td colspan="8" class="empty-packets">
                    No matching packets found.
                </td>
            </tr>
        `;

        return;
    }

    packetTableBody.innerHTML = filteredPackets.map(item => {

        const packet = item.packet;
        const status = item.allowed ? "ALLOWED" : "BLOCKED";

        return `
            <tr
                class="${selectedPacketIndex === item.index ? "selected-row" : ""}"
                data-index="${item.index}"
                title="Click to inspect packet #${item.index + 1}"
            >
                <td>${item.index + 1}</td>

                <td>${escapeHtml(packet.sourceIp || "-")}</td>

                <td>${escapeHtml(packet.destinationIp || "-")}</td>

                <td>${escapeHtml(packet.protocol || "OTHER")}</td>

                <td>${displayPort(packet.sourcePort)}</td>

                <td>${displayPort(packet.destinationPort)}</td>

                <td>${Number(packet.packetLength || 0)} B</td>

                <td>
                    <span class="packet-status ${status.toLowerCase()}">
                        ${status}
                    </span>
                </td>
            </tr>
        `;

    }).join("");

}

// ==========================================
// PACKET ROW SELECTION
// ==========================================

packetTableBody.addEventListener("click", event => {

    const row = event.target.closest("tr[data-index]");

    if (!row) return;

    selectPacket(Number(row.dataset.index));

});

function selectPacket(index, preserveMessage = false) {

    if (!analysisResult ||
        index < 0 ||
        index >= analysisResult.packets.length) {
        return;
    }

    selectedPacketIndex = index;

    const packet = analysisResult.packets[index];

    const allowed =
        analysisResult.packetStatuses[index] !== false;

    setText(
        "selectedPacketMessage",
        `Packet #${index + 1}`
    );

    setText("detailSourceIp", packet.sourceIp || "-");

    setText(
        "detailDestinationIp",
        packet.destinationIp || "-"
    );

    setText("detailProtocol", packet.protocol || "OTHER");

    setText(
        "detailSourcePort",
        displayPort(packet.sourcePort)
    );

    setText(
        "detailDestinationPort",
        displayPort(packet.destinationPort)
    );

    setText(
        "detailPacketLength",
        `${Number(packet.packetLength || 0)} bytes`
    );

    setText(
        "detailStatus",
        allowed ? "ALLOWED" : "BLOCKED"
    );

    // Disable the action that is already applied.
    document.getElementById("allowPacketBtn").disabled =
        allowed || applyingRule;

    document.getElementById("blockPacketBtn").disabled =
        !allowed || applyingRule;

    if (!preserveMessage) {

        setText(
            "ruleStatus",
            "Select an action to update matching traffic."
        );

    }

    renderPackets();

}

// ==========================================
// RESET PACKET DETAILS
// ==========================================

function resetPacketDetails() {

    setText("selectedPacketMessage", "Select any packet row to view its information.");

    setText("detailSourceIp", "--");
    setText("detailDestinationIp", "--");
    setText("detailProtocol", "--");
    setText("detailSourcePort", "--");
    setText("detailDestinationPort", "--");
    setText("detailPacketLength", "--");
    setText("detailStatus", "--");

    setText("ruleStatus", "Select a packet to enable traffic controls.");

    document.getElementById("allowPacketBtn").disabled = true;
    document.getElementById("blockPacketBtn").disabled = true;

}

// ==========================================
// PACKET SEARCH
// ==========================================

packetSearch.addEventListener("input", renderPackets);

// ==========================================
// PACKET FILTERS
// ==========================================

document.querySelectorAll(".packet-filter-btn")
    .forEach(button => {

        button.addEventListener("click", () => {

            activeFilter = button.dataset.filter;

            updateFilterButtons();
            renderPackets();

        });

    });

function updateFilterButtons() {

    document.querySelectorAll(".packet-filter-btn")
        .forEach(button => {

            button.classList.toggle(
                "active",
                button.dataset.filter === activeFilter
            );

        });

}

// ==========================================
// ALLOW / BLOCK BUTTONS
// ==========================================

document.getElementById("allowPacketBtn")
    .addEventListener("click", () => {

        applyPacketRule("ALLOW");

    });

document.getElementById("blockPacketBtn")
    .addEventListener("click", () => {

        applyPacketRule("BLOCK");

    });

// ==========================================
// APPLY FILTERING RULE
// ==========================================

async function applyPacketRule(action) {

    if (selectedPacketIndex === null ||
        !analysisResult ||
        applyingRule) {
        return;
    }

    const packet =
        analysisResult.packets[selectedPacketIndex];

    const selectedIndex = selectedPacketIndex;

    const requestData = {
        protocol: packet.protocol,
        sourceIp: packet.sourceIp,
        destinationIp: packet.destinationIp,
        sourcePort: packet.sourcePort,
        destinationPort: packet.destinationPort,
        action: action
    };

    applyingRule = true;

    document.getElementById("allowPacketBtn").disabled = true;
    document.getElementById("blockPacketBtn").disabled = true;

    setText("ruleStatus", `Applying ${action} rule...`);

    try {

        const response = await fetch("/api/rules", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify(requestData)

        });

        if (!response.ok) {
            throw new Error(await response.text());
        }

        const result = await response.json();

        analysisResult = result;

        // Refresh dashboard and packet statuses.
        displayResults(result);

        // Restore selected packet details.
        selectPacket(selectedIndex, true);

        const nowAllowed =
            result.packetStatuses[selectedIndex] !== false;

        setText(
            "ruleStatus",
            `Rule applied successfully. Matching traffic is now ${
                nowAllowed ? "ALLOWED" : "BLOCKED"
            }.`
        );

    } catch (error) {

        console.error("Rule application failed:", error);

        setText(
            "ruleStatus",
            `Unable to apply rule: ${error.message}`
        );

        if (analysisResult) {
            selectPacket(selectedIndex, true);
        }

    } finally {

        applyingRule = false;

        if (analysisResult) {
            selectPacket(selectedIndex, true);
        }

    }

}

// ==========================================
// TRAFFIC CHART
// ==========================================

function updateChart(statistics) {

    const canvas = document.getElementById("trafficChart");

    if (!canvas || typeof Chart === "undefined") return;

    const labels = ["TCP", "UDP", "Other"];

    const values = [
        Number(statistics.tcpPackets || 0),
        Number(statistics.udpPackets || 0),
        Number(statistics.otherPackets || 0)
    ];

    if (trafficChart) {
        trafficChart.destroy();
    }

    trafficChart = new Chart(canvas, {

        type: "line",

        data: {

            labels,

            datasets: [{

                label: "Packets",

                data: values,

                borderColor: "#d9aeca",

                backgroundColor: "rgba(201, 160, 189, 0.18)",

                borderWidth: 3,

                fill: true,

                tension: 0.4,

                pointRadius: 5,

                pointBackgroundColor: "#e8c4dc"

            }]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

                legend: {

                    labels: {
                        color: "#c5bbc5"
                    }

                }

            },

            scales: {

                x: {
                    ticks: { color: "#9a9199" },
                    grid: { color: "rgba(255,255,255,0.04)" }
                },

                y: {
                    beginAtZero: true,
                    ticks: { color: "#9a9199" },
                    grid: { color: "rgba(255,255,255,0.06)" }
                }

            }

        }

    });

}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function setText(elementId, value) {

    const element = document.getElementById(elementId);

    if (!element) return;

    element.textContent =
        value === undefined || value === null
            ? "N/A"
            : value;

}

function formatBytes(bytes) {

    if (bytes === undefined || bytes === null) {
        return "N/A";
    }

    if (bytes < 1024) {
        return `${bytes} B`;
    }

    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(2)} KB`;
    }

    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;

}

function displayPort(port) {

    return port === undefined || port === null || port === 0
        ? "-"
        : port;

}

function escapeHtml(value) {

    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");

}