import os
import random
import numpy as np
import pandas as pd
from datetime import datetime, timedelta

def generate_synthetic_security_logs(num_records=105000, seed=42):
    """
    Generates realistic, production-grade synthetic cybersecurity access logs
    for identity threat detection and behavioral analytics (UEBA / ITDR).
    
    Total records: 100,000+
    Imbalance ratio: ~97.5% Normal, ~2.5% Attack scenarios
    """
    np.random.seed(seed)
    random.seed(seed)
    
    print(f"[*] Starting synthetic security log generation ({num_records} records)...")
    
    # -------------------------------------------------------------
    # 1. Base Entity Master Setup (Users, Service Accounts, Edge Devices)
    # -------------------------------------------------------------
    num_entities = 1000
    entities = []
    
    countries = [
        {"name": "United States", "lat": 37.7749, "lon": -122.4194, "isp": "Comcast Cable", "ip_prefix": "198.51"},
        {"name": "Germany", "lat": 50.1109, "lon": 8.6821, "isp": "Deutsche Telekom", "ip_prefix": "80.187"},
        {"name": "United Kingdom", "lat": 51.5074, "lon": -0.1278, "isp": "BT Group", "ip_prefix": "81.134"},
        {"name": "Japan", "lat": 35.6762, "lon": 139.6503, "isp": "NTT Communications", "ip_prefix": "122.249"},
        {"name": "Canada", "lat": 45.4215, "lon": -75.6972, "isp": "Rogers Communications", "ip_prefix": "99.224"},
        {"name": "India", "lat": 19.0760, "lon": 72.8777, "isp": "Reliance Jio", "ip_prefix": "49.32"}
    ]
    
    suspicious_locations = [
        {"name": "Russia", "lat": 55.7558, "lon": 37.6173, "isp": "Rostelecom", "ip_prefix": "185.220"},
        {"name": "North Korea", "lat": 39.0392, "lon": 125.7625, "isp": "Star Joint Venture", "ip_prefix": "175.45"},
        {"name": "Unknown Proxy", "lat": 52.3676, "lon": 4.9041, "isp": "TOR Exit Router", "ip_prefix": "185.220"}
    ]

    os_options = ["Windows 11", "macOS Sonoma", "Ubuntu 22.04", "iOS 17", "Android 14"]
    browser_options = ["Chrome 125", "Firefox 126", "Safari 17", "Edge 125"]
    auth_methods = ["OAuth2_SSO", "Password", "MFA_TOTP", "Biometric", "API_Key"]
    networks = ["Corporate_WiFi", "Home_Broadband", "Corporate_VPN", "Cellular_5G"]
    resources = ["HR_Portal", "Finance_DB", "Production_K8s", "AWS_S3_CustomerData", "Git_Repo", "Customer_CRM", "Internal_Wiki"]
    file_options = ["None", "employee_records.csv", "db_backup.sql", "id_rsa", "confidential_roadmap.pdf", "financial_q3.xlsx"]

    # Build entity baseline registry
    for i in range(num_entities):
        e_type = np.random.choice(["user", "service_account", "edge_device"], p=[0.85, 0.10, 0.05])
        if e_type == "user":
            e_id = f"USR-{1000 + i}"
            priv = np.random.choice(["Standard", "Elevated", "Domain_Admin"], p=[0.80, 0.15, 0.05])
        elif e_type == "service_account":
            e_id = f"SVC-{2000 + i}"
            priv = np.random.choice(["Standard", "Elevated", "Root"], p=[0.50, 0.40, 0.10])
        else:
            e_id = f"DEV-{3000 + i}"
            priv = "Standard"
            
        home_country = random.choice(countries)
        base_os = random.choice(os_options)
        base_browser = random.choice(browser_options)
        fp = f"fp_{abs(hash(e_id + base_os + base_browser)) % 1000000:06d}"
        
        entities.append({
            "entity_id": e_id,
            "entity_type": e_type,
            "privilege_level": priv,
            "home_country": home_country,
            "base_os": base_os,
            "base_browser": base_browser,
            "device_fingerprint": fp,
            "hist_behavior_score": round(np.random.uniform(0.85, 0.99), 3)
        })

    # -------------------------------------------------------------
    # 2. Time Window Setup (30 days of data)
    # -------------------------------------------------------------
    start_time = datetime(2026, 6, 1, 0, 0, 0)
    end_time = datetime(2026, 6, 30, 23, 59, 59)
    total_seconds = int((end_time - start_time).total_seconds())

    # Attack types and target counts (~2,600 total attack events ~ 2.5%)
    attack_types = [
        "Credential Theft",
        "Impossible Travel",
        "Brute Force",
        "Password Spray",
        "Lateral Movement",
        "Device Spoofing",
        "Insider Threat",
        "Privilege Escalation",
        "Suspicious API Usage",
        "Unusual Login Time"
    ]

    records = []
    
    # -------------------------------------------------------------
    # 3. Generate Normal Activity Baseline (~102,400 records)
    # -------------------------------------------------------------
    num_normal = num_records - 2600
    
    timestamps = [start_time + timedelta(seconds=random.randint(0, total_seconds)) for _ in range(num_normal)]
    timestamps.sort()

    print("[*] Generating baseline normal behavioral activity...")
    for i in range(num_normal):
        ent = random.choice(entities)
        ts = timestamps[i]
        
        # Working hours preference (8 AM - 6 PM higher probability)
        hour = ts.hour
        
        c_info = ent["home_country"]
        ip = f"{c_info['ip_prefix']}.{random.randint(1,254)}.{random.randint(1,254)}"
        
        # Normal command sequences
        if ent["entity_type"] == "user":
            cmd_seq = random.choice([
                "login -> view_dashboard -> query_tickets -> logout",
                "login -> open_jira -> update_task -> logout",
                "login -> fetch_emails -> click_link -> view_doc",
                "login -> git_pull -> npm_test -> git_push -> logout"
            ])
        elif ent["entity_type"] == "service_account":
            cmd_seq = random.choice([
                "api_auth -> fetch_metrics -> push_telemetry -> disconnect",
                "oauth_token_request -> sync_db_batch -> terminate",
                "service_ping -> verify_health -> exit"
            ])
        else:
            cmd_seq = "heartbeat_ping -> send_status -> idle"

        res = random.choice(resources)
        f_access = "None" if res in ["HR_Portal", "Internal_Wiki"] else random.choice(file_options)
        
        rec = {
            "entity_id": ent["entity_id"],
            "entity_type": ent["entity_type"],
            "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "geo_location": f"{c_info['name']}",
            "ip_address": ip,
            "device_fingerprint": ent["device_fingerprint"],
            "os": ent["base_os"],
            "browser": ent["base_browser"],
            "auth_method": random.choice(["OAuth2_SSO", "Password", "Biometric"]),
            "session_duration": random.randint(120, 28800),
            "login_time": hour,
            "network": random.choice(networks),
            "isp": c_info["isp"],
            "country": c_info["name"],
            "latitude": c_info["lat"] + round(random.uniform(-0.05, 0.05), 4),
            "longitude": c_info["lon"] + round(random.uniform(-0.05, 0.05), 4),
            "vpn_detection": 1 if random.random() < 0.08 else 0,
            "tor_detection": 0,
            "mfa_used": 1 if random.random() < 0.85 else 0,
            "failed_attempts": int(np.random.poisson(0.1)),
            "command_sequence": cmd_seq,
            "privilege_level": ent["privilege_level"],
            "resource_accessed": res,
            "file_access": f_access,
            "device_risk": round(random.uniform(0.01, 0.15), 3),
            "historical_behaviour_score": ent["hist_behavior_score"],
            "label": 0,
            "attack_type": "Normal"
        }
        records.append(rec)

    print("[*] Simulating targeted attack vectors & anomalies...")
    
    # -------------------------------------------------------------
    # 4. Inject Realistic Attack Vector Patterns (~260 per attack type)
    # -------------------------------------------------------------
    for atk in attack_types:
        for _ in range(260):
            ent = random.choice(entities)
            ts = start_time + timedelta(seconds=random.randint(0, total_seconds))
            hour = ts.hour
            c_info = ent["home_country"]
            
            # Default malicious settings
            rec = {
                "entity_id": ent["entity_id"],
                "entity_type": ent["entity_type"],
                "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
                "geo_location": c_info["name"],
                "ip_address": f"{c_info['ip_prefix']}.{random.randint(1,254)}.{random.randint(1,254)}",
                "device_fingerprint": ent["device_fingerprint"],
                "os": ent["base_os"],
                "browser": ent["base_browser"],
                "auth_method": "Password",
                "session_duration": random.randint(10, 300),
                "login_time": hour,
                "network": "Public_WiFi",
                "isp": c_info["isp"],
                "country": c_info["name"],
                "latitude": c_info["lat"],
                "longitude": c_info["lon"],
                "vpn_detection": 0,
                "tor_detection": 0,
                "mfa_used": 0,
                "failed_attempts": 0,
                "command_sequence": "login -> view_dashboard",
                "privilege_level": ent["privilege_level"],
                "resource_accessed": random.choice(resources),
                "file_access": "None",
                "device_risk": round(random.uniform(0.60, 0.98), 3),
                "historical_behaviour_score": ent["hist_behavior_score"],
                "label": 1,
                "attack_type": atk
            }

            # Tailor scenario-specific characteristics
            if atk == "Credential Theft":
                rec["mfa_used"] = 0
                rec["vpn_detection"] = 1
                rec["command_sequence"] = "login -> access_sensitive_vault -> dump_credentials -> exit"
                rec["resource_accessed"] = "AWS_S3_CustomerData"
                rec["file_access"] = "id_rsa"
                rec["device_risk"] = round(random.uniform(0.80, 0.99), 3)

            elif atk == "Impossible Travel":
                susp = random.choice(suspicious_locations)
                rec["country"] = susp["name"]
                rec["geo_location"] = susp["name"]
                rec["latitude"] = susp["lat"]
                rec["longitude"] = susp["lon"]
                rec["isp"] = susp["isp"]
                rec["ip_address"] = f"{susp['ip_prefix']}.{random.randint(1,254)}.{random.randint(1,254)}"
                rec["tor_detection"] = 1 if susp["name"] == "Unknown Proxy" else 0
                rec["command_sequence"] = "rapid_auth -> query_sensitive_db -> download_all"

            elif atk == "Brute Force":
                rec["failed_attempts"] = random.randint(8, 25)
                rec["auth_method"] = "Password"
                rec["session_duration"] = random.randint(2, 20)
                rec["command_sequence"] = "failed_auth -> failed_auth -> failed_auth -> auth_success"

            elif atk == "Password Spray":
                rec["failed_attempts"] = random.randint(5, 12)
                rec["network"] = "Public_WiFi"
                rec["isp"] = "TOR Exit Router"
                rec["tor_detection"] = 1
                rec["command_sequence"] = "spray_attempt -> auth_failure -> next_account"

            elif atk == "Lateral Movement":
                rec["privilege_level"] = "Elevated"
                rec["resource_accessed"] = "Production_K8s"
                rec["file_access"] = "db_backup.sql"
                rec["command_sequence"] = "psexec_exec -> enum_shares -> invoke_mimikatz -> RDP_connect"

            elif atk == "Device Spoofing":
                rec["os"] = "Custom Python/3.10 Linux"
                rec["browser"] = "Python-requests/2.31.0"
                rec["device_fingerprint"] = f"fp_spoofed_{random.randint(1000,9999)}"
                rec["command_sequence"] = "forge_user_agent -> bypass_mfa_attempt -> inject_session_cookie"

            elif atk == "Insider Threat":
                rec["login_time"] = random.choice([1, 2, 3, 4])  # Late night
                rec["file_access"] = "confidential_roadmap.pdf"
                rec["command_sequence"] = "mass_file_download -> zip_compress -> exfiltrate_external_drive"

            elif atk == "Privilege Escalation":
                rec["command_sequence"] = "whoami -> sudo_su_root -> add_user_to_wheel -> modify_sudoers"
                rec["privilege_level"] = "Root"
                rec["file_access"] = "db_backup.sql"

            elif atk == "Suspicious API Usage":
                rec["auth_method"] = "API_Key"
                rec["browser"] = "Go-http-client/2.0"
                rec["command_sequence"] = "api_burst -> iterate_endpoints -> extract_pii -> dump_json"

            elif atk == "Unusual Login Time":
                rec["login_time"] = random.choice([2, 3, 4])  # 2 AM - 4 AM
                rec["network"] = "Cellular_5G"
                rec["command_sequence"] = "unusual_hour_login -> check_audit_logs -> erase_history"

            records.append(rec)

    # -------------------------------------------------------------
    # 5. Convert to Pandas DataFrame & Export
    # -------------------------------------------------------------
    df = pd.DataFrame(records)
    
    # Shuffle dataset
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    
    os.makedirs("data", exist_ok=True)
    output_path = os.path.join("data", "security_logs.csv")
    df.to_csv(output_path, index=False)
    
    print(f"[+] Successfully generated {len(df)} records in '{output_path}'.")
    print(f"[+] Label distribution:\n{df['label'].value_counts(normalize=True)}")
    print(f"[+] Attack types distribution:\n{df['attack_type'].value_counts()}")
    
    return df

if __name__ == "__main__":
    generate_synthetic_security_logs(num_records=105000)
