# SDN Sentinel — Component Dependency Graph

* **Document Title**: Component Dependency Graph
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [architecture_document.md](architecture_document.md), [README.md](README.md), [project_inventory.md](project_inventory.md)

---

## 1. Python Module Import Graph
`✅ Verified from Source Code`

This graph maps the import interactions between the primary backend modules and libraries.

```mermaid
graph TD
    api_server["api_server.py (Entry point)"]
    onos_client["onos_client.py (REST Client)"]
    onos_telemetry["onos_telemetry.py (Collector)"]
    policy_engine["policy_engine.py (L4 Policy)"]
    policy_state_manager["policy_state_manager.py (Firewall)"]
    anti_spoofing_detector["anti_spoofing_detector.py (Spoofing)"]
    flow_validator["flow_validator.py (Validation)"]
    db_models["db/models.py (SQLAlchemy Schema)"]
    db_conn["db/database.py (DB Connection)"]
    traffic_agent["traffic_agent.py (Packet Sniffer)"]
    inference_v2["v2_pipeline/inference_v2.py (ML Inference)"]

    %% Imports
    api_server --> db_models
    api_server --> db_conn
    api_server --> onos_client
    api_server --> policy_engine
    api_server --> anti_spoofing_detector
    api_server --> inference_v2
    
    onos_telemetry --> api_server
    onos_telemetry --> onos_client
    
    policy_engine --> onos_client
    policy_engine --> db_models
    
    traffic_agent --> flow_validator
    traffic_agent --> api_server
    
    inference_v2 --> flow_validator
```

---

## 2. Frontend React Component Graph
`✅ Verified from Source Code`

Renders the layout mapping of the Vite/React application components.

```mermaid
graph TD
    main["main.jsx (Mount Node)"]
    App["App.jsx (Main Container)"]
    Header["Header.jsx (Connection/Status)"]
    Sidebar["Sidebar.jsx (Navigation)"]
    StatGrid["StatGrid.jsx (Telemetry Cards)"]
    NetworkTopology["NetworkTopology.jsx (Cytoscape Map)"]
    HostMonitoring["HostMonitoring.jsx (Devices Grid)"]
    TrustScores["TrustScores.jsx (Decay Charts)"]
    Policies["Policies.jsx (Zone Rules Manager)"]
    ModelStats["ModelStats.jsx (Accuracy Graphs)"]
    FlowForensics["FlowForensics.jsx (CSV Search)"]
    DeviceDetailsModal["DeviceDetailsModal.jsx (Device Details)"]

    %% Node mapping
    main --> App
    App --> Header
    App --> Sidebar
    App --> StatGrid
    App --> NetworkTopology
    App --> HostMonitoring
    App --> TrustScores
    App --> Policies
    App --> ModelStats
    App --> FlowForensics
    
    HostMonitoring --> DeviceDetailsModal
    TrustScores --> DeviceDetailsModal
    NetworkTopology --> DeviceDetailsModal
```

---

## 3. Docker Compose Stack Dependencies
`✅ Verified from Source Code`

The system is deployed using Docker Compose, establishing container networking dependencies.

```mermaid
graph TD
    subgraph Host Network Namespace
        onos_controller["ONOS SDN Controller (Port 8181/6653)"]
        mininet_network["Mininet Virtual Network Topology"]
    end
    
    subgraph Docker Containers
        brain["brain (Flask/FastAPI, Port 5000)"]
        dashboard["dashboard (Vite/React App, Port 3000)"]
    end

    %% Dependencies
    dashboard -- depends_on / API requests --> brain
    brain -- REST / OpenFlow Control --> onos_controller
    mininet_network -- OpenFlow 1.3 Control Channel --> onos_controller
    brain -- Sniffing (host mode) --> mininet_network
```

---

## 4. SQLite Database Schema Relationships
`✅ Verified from Source Code`

The SQLite database (`sdnsentinel.db`) is structured using a centralized star schema, with the `hosts` table acting as the primary key anchor.

```mermaid
erDiagram
    hosts {
        string device_id PK "Canonical MAC Address"
        string mac "Raw MAC address"
        string vendor "Device OUI vendor name"
        string hostname "Resolved IP hostname"
        string primary_ip "Last seen IPv4 address"
        string status "Device status (Trusted, Blocked, etc.)"
        float trust_score "Current trust rating [0-100]"
        string lifecycle_state "initializing, monitor, rate_limit, isolate, blocked, dormant"
        string enforcement_state "normal, rate_limit, isolate, blocked"
        string associated_ips "JSON array of IPs"
        integer version "Version lock counter"
        integer manual_override "Manual override flag"
        string manual_action "Manual override status"
        integer last_seen "Unix Timestamp last activity"
    }

    alerts {
        integer id PK "Auto-increment ID"
        string device_id FK "References hosts.device_id"
        string attack_type "Anomaly category detected"
        string severity "Critical, Suspicious, Low"
        float anomaly_score "IF anomaly rating"
        string action "sdn_block, sdn_throttle, none"
        string timestamp "ISO timestamp string"
    }

    predictions {
        integer id PK "Auto-increment ID"
        string device_id FK "References hosts.device_id"
        string src_ip "Flow source IPv4"
        string dst_ip "Flow dest IPv4"
        integer src_port "Flow source TCP/UDP port"
        integer dst_port "Flow dest TCP/UDP port"
        string prediction_label "XGBoost class name"
        float anomaly_score "IF score"
        float confidence "XGBoost probability"
        string timestamp "Inference date"
    }

    actions {
        integer id PK "Auto-increment ID"
        string device_id FK "References hosts.device_id"
        string action "sdn_block, rate_limit, normal"
        string rule_details "JSON rule body"
        string execution_status "applied, verified, failed"
        string timestamp "Transaction execution date"
    }

    trust_score_history {
        integer id PK "Auto-increment ID"
        string device_id FK "References hosts.device_id"
        float trust_score "Trust score recorded"
        float previous_score "Trust score before event"
        string trigger "ML_Inference, Decay, Recovery, Spoofing"
        string timestamp "Execution time"
    }

    policy_rules {
        integer id PK "Auto-increment ID"
        string device_id FK "References hosts.device_id"
        string zone_name "Quarantine, Honeypot, Trusted, etc."
        string rule_type "ingress, egress, local"
        string action "block, rate_limit, bypass"
        string timestamp "Rule installation date"
    }

    hosts ||--o{ alerts : "tracks"
    hosts ||--o{ predictions : "has"
    hosts ||--o{ actions : "enforces"
    hosts ||--o{ trust_score_history : "logs"
    hosts ||--o{ policy_rules : "defines"
```

---

## 5. Physical Network Control Graph
`✅ Verified from Source Code`

The physical topology represents the interaction pathways of the control and data planes in Mininet.

```mermaid
graph TD
    onos["🌐 ONOS SDN Controller"]
    ovs["🔌 Open vSwitch (ovs-br0)"]
    h1["💻 Host 1 (10.0.0.1)"]
    h2["💻 Host 2 (10.0.0.2)"]
    h3["💻 Host 3 (10.0.0.3)"]
    h4["💻 Host 4 (10.0.0.4)"]

    %% Connections
    onos -- "OpenFlow 1.3 Control Interface" --> ovs
    ovs --- h1
    ovs --- h2
    ovs --- h3
    ovs --- h4

    classDef controller fill:#f9f,stroke:#333,stroke-width:2px;
    classDef switch fill:#bbf,stroke:#333,stroke-width:2px;
    classDef host fill:#cfc,stroke:#333,stroke-width:1px;
    class onos controller;
    class ovs switch;
    class h1,h2,h3,h4 host;
```

---

## 6. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Architecture Document](architecture_document.md)
- Proceed to [Database Documentation](database_documentation.md)
