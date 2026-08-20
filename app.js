/* -------------------------------------------------------------
   AegisX AI - Interactive Web Application Engine
   ------------------------------------------------------------- */

// Embedded Mock Dataset Sampler representing 105,000 security logs
const mockIncidents = [
    { timestamp: "2026-06-25 14:32:01", entity_id: "USR-1042", type: "user", country: "Russia", attack: "Impossible Travel", score: 96.5, tier: "CRITICAL", action: "Automated Session Termination & Account Freeze", lat: 55.7558, lon: 37.6173 },
    { timestamp: "2026-06-25 14:30:12", entity_id: "USR-2091", type: "user", country: "North Korea", attack: "Credential Theft", score: 94.2, tier: "CRITICAL", action: "Automated Session Termination & Account Freeze", lat: 39.0392, lon: 125.7625 },
    { timestamp: "2026-06-25 14:28:45", entity_id: "SVC-3004", type: "service_account", country: "Unknown Proxy", attack: "Password Spray", score: 88.7, tier: "CRITICAL", action: "Automated Session Termination & Account Freeze", lat: 52.3676, lon: 4.9041 },
    { timestamp: "2026-06-25 14:25:19", entity_id: "USR-1105", type: "user", country: "United States", attack: "Privilege Escalation", score: 78.4, tier: "HIGH", action: "Step-up MFA Challenge & SOC Alert", lat: 37.7749, lon: -122.4194 },
    { timestamp: "2026-06-25 14:22:04", entity_id: "DEV-4012", type: "edge_device", country: "Germany", attack: "Device Spoofing", score: 72.1, tier: "HIGH", action: "Step-up MFA Challenge & SOC Alert", lat: 50.1109, lon: 8.6821 },
    { timestamp: "2026-06-25 14:18:30", entity_id: "USR-1088", type: "user", country: "Japan", attack: "Insider Threat", score: 68.9, tier: "HIGH", action: "Step-up MFA Challenge & SOC Alert", lat: 35.6762, lon: 139.6503 },
    { timestamp: "2026-06-25 14:15:10", entity_id: "USR-1055", type: "user", country: "United Kingdom", attack: "Brute Force", score: 64.3, tier: "HIGH", action: "Step-up MFA Challenge & SOC Alert", lat: 51.5074, lon: -0.1278 },
    { timestamp: "2026-06-25 14:10:00", entity_id: "USR-1002", type: "user", country: "United States", attack: "Normal", score: 12.4, tier: "LOW", action: "Allow Session Access", lat: 40.7128, lon: -74.0060 },
    { timestamp: "2026-06-25 14:05:22", entity_id: "SVC-2001", type: "service_account", country: "Germany", attack: "Normal", score: 8.1, tier: "LOW", action: "Allow Session Access", lat: 51.1657, lon: 10.4515 },
    { timestamp: "2026-06-25 14:01:05", entity_id: "USR-1014", type: "user", country: "Canada", attack: "Normal", score: 6.5, tier: "LOW", action: "Allow Session Access", lat: 45.4215, lon: -75.6972 }
];

let leafletMap = null;
let donutChart = null;
let barChart = null;

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    renderIncidentsTable();
    initCharts();
    initMap();
    initXAIReport();
});

// Tab Navigation Engine
function initNavigation() {
    const navItems = document.querySelectorAll('.nav-item');
    const sections = document.querySelectorAll('.view-section');
    const title = document.getElementById('current-view-title');
    const sub = document.getElementById('current-view-sub');

    const titles = {
        'dashboard': { title: 'SOC Real-Time Security Incident Feed', sub: 'Live streaming authentication telemetry & active SOAR automated mitigation policies' },
        'analytics': { title: 'Executive Threat Analytics & Distribution', sub: 'Aggregated risk tier distribution and multi-vector attack classification breakdown' },
        'map-view': { title: 'Geographic Telemetry Threat Map', sub: 'Global map tracing origin locations and anomalous speed velocity vectors' },
        'simulator': { title: 'Interactive Threat Ingestion Simulator', sub: 'Simulate live access events and test real-time AI risk score calculation' },
        'xai': { title: 'Explainable AI & MITRE ATT&CK Inspector', sub: 'SHAP feature attributions and standardized security taxonomy mapping' }
    };

    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const targetView = item.getAttribute('data-view');

            navItems.forEach(i => i.classList.remove('active'));
            sections.forEach(s => s.classList.remove('active'));

            item.classList.add('active');
            document.getElementById(`view-${targetView}`).classList.add('active');

            if (titles[targetView]) {
                title.innerText = titles[targetView].title;
                sub.innerText = titles[targetView].sub;
            }

            if (targetView === 'map-view' && leafletMap) {
                setTimeout(() => leafletMap.invalidateSize(), 200);
            }
        });
    });
}

// Populate Live Incidents Table
function renderIncidentsTable() {
    const tbody = document.getElementById('incidents-table-body');
    tbody.innerHTML = '';

    mockIncidents.forEach(item => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td style="color: var(--text-muted); font-size: 13px;">${item.timestamp}</td>
            <td style="font-weight: 700; color: var(--text-main);">${item.entity_id}</td>
            <td><span style="text-transform: capitalize; font-size: 12px; color: var(--text-muted);">${item.type}</span></td>
            <td>${item.country}</td>
            <td><span style="font-weight: 600;">${item.attack}</span></td>
            <td style="font-weight: 800; font-size: 15px; color: ${getRiskColor(item.tier)}">${item.score}</td>
            <td><span class="badge-risk ${item.tier.toLowerCase()}">${item.tier}</span></td>
            <td style="font-size: 12px; color: var(--text-muted);">${item.action}</td>
        `;
        tbody.appendChild(tr);
    });
}

function getRiskColor(tier) {
    switch (tier) {
        case 'CRITICAL': return 'var(--risk-critical)';
        case 'HIGH': return 'var(--risk-high)';
        case 'MEDIUM': return 'var(--risk-medium)';
        default: return 'var(--risk-low)';
    }
}

// Initialize Interactive Charts
function initCharts() {
    const ctx1 = document.getElementById('riskDonutChart').getContext('2d');
    donutChart = new Chart(ctx1, {
        type: 'doughnut',
        data: {
            labels: ['Low Risk (0-29)', 'Medium Risk (30-59)', 'High Risk (60-84)', 'Critical Risk (85-100)'],
            datasets: [{
                data: [102397, 4, 2540, 59],
                backgroundColor: ['#00e676', '#ffb300', '#ff9100', '#ff1744'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: { position: 'bottom', labels: { color: '#8a99b5', font: { family: 'Outfit', size: 12 } } }
            }
        }
    });

    const ctx2 = document.getElementById('attackTypeBarChart').getContext('2d');
    barChart = new Chart(ctx2, {
        type: 'bar',
        data: {
            labels: ['Impossible Travel', 'Credential Theft', 'Brute Force', 'Password Spray', 'Privilege Escalation', 'Device Spoofing', 'Insider Threat'],
            datasets: [{
                label: 'Injected Attack Count',
                data: [260, 260, 260, 260, 260, 260, 260],
                backgroundColor: '#00f0ff',
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            scales: {
                x: { ticks: { color: '#8a99b5' }, grid: { display: false } },
                y: { ticks: { color: '#8a99b5' }, grid: { color: 'rgba(255,255,255,0.05)' } }
            },
            plugins: { legend: { display: false } }
        }
    });
}

// Initialize Leaflet Map
function initMap() {
    leafletMap = L.map('map').setView([30.0, 10.0], 2);

    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        attribution: '&copy; OpenStreetMap &copy; CARTO',
        maxZoom: 18
    }).addTo(leafletMap);

    mockIncidents.forEach(item => {
        const color = item.tier === 'CRITICAL' ? '#ff1744' : item.tier === 'HIGH' ? '#ff9100' : '#00e676';
        const marker = L.circleMarker([item.lat, item.lon], {
            radius: item.tier === 'CRITICAL' ? 10 : 6,
            fillColor: color,
            color: color,
            weight: 2,
            opacity: 0.9,
            fillOpacity: 0.6
        }).addTo(leafletMap);

        marker.bindPopup(`
            <div style="font-family: Outfit; font-size: 13px;">
                <b>${item.entity_id}</b> (${item.country})<br>
                <b>Attack Vector:</b> ${item.attack}<br>
                <b>Risk Score:</b> <span style="color:${color}">${item.score} (${item.tier})</span>
            </div>
        `);
    });
}

// Live Threat Simulator Engine
function runLiveSimulation() {
    const speed = parseFloat(document.getElementById('sim-speed').value);
    const dev = parseFloat(document.getElementById('sim-dev').value);
    const fails = parseInt(document.getElementById('sim-fails').value);
    const proxy = document.getElementById('sim-proxy').value;

    let mlProb = 0.05;
    if (speed > 800 || proxy === 'tor' || fails >= 5) {
        mlProb = 0.95;
    } else if (dev > 0.6 || speed > 300) {
        mlProb = 0.65;
    }

    let score = mlProb * 45.0 + dev * 15.0;
    if (speed > 800) score += 15.0;
    if (proxy === 'tor') score += 10.0;
    if (fails >= 5) score += 10.0;

    score = Math.min(100.0, Math.round(score * 10) / 10);

    let tier = "LOW";
    let action = "Allow Session Access";

    if (score >= 85.0) {
        tier = "CRITICAL";
        action = "Automated Session Termination & Account Freeze";
    } else if (score >= 60.0) {
        tier = "HIGH";
        action = "Step-up MFA Challenge & SOC Alert";
    } else if (score >= 30.0) {
        tier = "MEDIUM";
        action = "Flag for Behavioral Audit Log";
    }

    const scoreDisplay = document.getElementById('gauge-score-display');
    const tierDisplay = document.getElementById('gauge-tier-display');
    const actionDisplay = document.getElementById('gauge-action-display');

    scoreDisplay.innerText = score;
    scoreDisplay.style.color = getRiskColor(tier);

    tierDisplay.innerText = tier;
    tierDisplay.className = `badge-risk ${tier.toLowerCase()}`;

    actionDisplay.innerHTML = `<b>SOAR Action:</b> ${action}`;
}

// Initialize XAI Report Inspector
function initXAIReport() {
    const container = document.getElementById('xai-report-content');
    container.innerHTML = `
<span style="color:#00f0ff">[INFO] AegisX XAI TreeExplainer Kernel Loaded</span>
--------------------------------------------------------------------------------
SAMPLE INCIDENT INSPECTOR (Index #8)
Target Entity     : USR-1042
Detected Attack   : Privilege Escalation
MITRE ATT&CK ID  : T1068 (Exploitation for Privilege Escalation)
Tactic Domain     : Privilege Escalation

SHAP FEATURE CONTRIBUTIONS:
1. travel_speed_kmh           (+0.421) -> Anomalous physical travel velocity (850.4 km/h)
2. tor_detection              (+0.284) -> Connection via known anonymous TOR exit router
3. failed_attempts_burst      (+0.185) -> 8 recent consecutive failed login attempts
4. device_risk_score          (+0.092) -> Untrusted HTTP User-Agent & device fingerprint mismatch

NATURAL LANGUAGE REPORT:
ALERT ANALYSIS: Threat event flagged with MITRE ATT&CK [T1068 - Exploitation for Privilege Escalation] 
under Tactic (Privilege Escalation). Key drivers: Anomalous physical travel velocity detected (850.4 km/h). 
Access originated from known anonymous TOR Exit Router. Elevated authentication failure burst (8 attempts).
--------------------------------------------------------------------------------
`;
}

function refreshDataset() {
    renderIncidentsTable();
    alert("Telemetry stream refreshed successfully! 105,000 records processed.");
}
