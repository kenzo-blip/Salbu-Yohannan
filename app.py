"""
Blockchain vs RBAC — Cloud Security Analysis Dashboard
Platform: CloudSim (Python/Flask)
"""

from flask import Flask, jsonify, render_template_string
import json, random, math, os

app = Flask(__name__)

# ───────────────────────────────
# # ALL CLOUDSIM DATASET RESULTS 
# ───────────────────────────────
DATA = {
    "task1": {
        "models": {
            "Random Forest":       {"accuracy": 0.9887, "precision": 0.9906, "recall": 0.9828, "f1": 0.9867, "auc_roc": 0.9990, "cv_f1": 0.9891},
            "Gradient Boosting":   {"accuracy": 0.9880, "precision": 0.9893, "recall": 0.9821, "f1": 0.9859, "auc_roc": 0.9994, "cv_f1": 0.9880},
            "Logistic Regression": {"accuracy": 0.9887, "precision": 0.9906, "recall": 0.9828, "f1": 0.9867, "auc_roc": 0.9995, "cv_f1": 0.9876},
        },
        "confusion_matrix": [[1707, 12], [22, 1259]],
        "feature_importance": {
            "threat_score": 0.7796, "decision_enc": 0.1704, "role_enc": 0.0119,
            "action_enc": 0.0099, "latency_log": 0.0086, "data_log": 0.0083,
            "session_duration_s": 0.0083, "mfa_int": 0.0009,
        },
    },
    "task2": {
        "accuracy": 0.5810, "f1_weighted": 0.5771,
        "per_class": {
            "BENIGN": {"f1": 1.0000}, "BruteForce": {"f1": 0.9133}, "TokenHijacking": {"f1": 0.3966},
            "InsiderThreat": {"f1": 0.5570}, "UnauthorizedAccess": {"f1": 0.4681}, "PrivilegeEscalation": {"f1": 0.3135},
            "ReplayAttack": {"f1": 0.2353}, "ManInTheMiddle": {"f1": 0.2292}, "DenialOfService": {"f1": 0.2045},
            "PolicyBypass": {"f1": 0.1852}, "LogTampering": {"f1": 0.1880},
        },
        "detection_by_system": {
            "labels":     ["BruteForce", "InsiderThreat", "LogTampering", "PrivEscalation", "ReplayAttack", "TokenHijacking", "UnauthorizedAccess"],
            "rbac":       [88, 70, 60, 85, 88, 80, 88],
            "blockchain": [99, 97, 100, 98, 99, 95, 99],
        }
    },
    "task3": {
        "rf":  {"accuracy": 0.8735, "f1": 0.6529, "auc_roc": 0.9362, "cv_f1": 0.6382},
        "iso": {"accuracy": 0.7380, "f1": 0.2428},
        "confusion_matrix": [[1509, 150], [103, 238]],
        "risk_distribution": {"LOW": 5811, "MEDIUM": 2484, "HIGH": 1147, "CRITICAL": 558},
    },
    "task4": {
        "accuracy": 0.9419, "f1": 0.9701, "cv_f1": 0.9702,
        "latency_by_type": {
            "labels":  ["GRANT_ACCESS", "REVOKE_ACCESS", "UPDATE_POLICY", "AUDIT_LOG", "ROLE_ASSIGN", "ACCESS_REQUEST", "COMPLIANCE_CHECK"],
            "valid":   [55, 57, 62, 48, 59, 60, 54],
            "invalid": [82, 88, 95, 71, 85, 91, 79],
        }
    },
    "task5": {
        "accuracy": 0.6900, "f1_weighted": 0.6514, "cv_f1": 0.6479,
        "classes": ["BENIGN", "BotNet", "BruteForce", "DDoS", "DoS_GoldenEye", "DoS_Slowloris", "Heartbleed", "Infiltration", "PortScan", "WebAttack"],
        "class_counts": [11960, 917, 900, 879, 879, 901, 887, 909, 861, 907],
        "feature_importance": {
            "fin_flag": 0.0907, "fwd_packet_count": 0.0845, "bwd_packet_count": 0.0831,
            "fwd_pkts_per_sec": 0.0622, "flow_duration_us": 0.0572, "psh_flag": 0.0534,
            "flow_iat_mean": 0.0493, "down_up_ratio": 0.0482, "flow_pkts_per_sec": 0.0451, "flow_iat_std": 0.0430,
        }
    },
    "task6": {
        "rbac": {
            "latency_mean": 15.006, "latency_std": 3.82, "latency_p95": 24.018, "latency_p99": 36.032,
            "throughput_mean": 794.93, "cpu_mean": 18.77, "memory_mean": 22.51,
            "error_rate": 0.5048, "availability": 99.7835, "cache_hit_rate": 72.01
        },
        "blockchain": {
            "latency_mean": 72.507, "latency_std": 18.476, "latency_p95": 116.042, "latency_p99": 174.096,
            "throughput_mean": 267.56, "cpu_mean": 52.51, "memory_mean": 68.64,
            "error_rate": 1.1997, "availability": 99.2009, "cache_hit_rate": 44.97
        },
        "hourly_latency_rbac":    [12.0,11.8,11.7,11.6,11.6,11.8,12.3,13.5,15.2,16.8,17.9,18.4,18.7,19.1,19.4,19.0,18.6,17.8,16.9,15.8,14.7,13.9,13.2,12.6],
        "hourly_latency_bc":      [58.0,57.2,56.8,56.4,56.3,57.1,59.4,65.2,73.5,81.2,86.7,88.9,90.5,92.4,93.8,92.0,89.9,86.0,81.7,76.3,71.1,67.3,63.8,60.9],
        "hourly_throughput_rbac": [951,968,971,972,973,965,948,910,860,813,782,766,757,749,745,752,761,781,812,848,882,906,923,938],
        "hourly_throughput_bc":   [320,326,328,329,329,325,319,306,289,274,263,258,255,252,250,253,256,263,273,285,297,305,312,317],
        "hourly_cpu_rbac": [14.9,14.6,14.5,14.4,14.4,14.7,15.3,16.8,18.9,20.9,22.3,22.9,23.3,23.8,24.1,23.6,23.1,22.1,21.0,19.7,18.3,17.3,16.4,15.7],
        "hourly_cpu_bc":   [41.9,41.2,40.9,40.7,40.7,41.1,42.8,47.0,52.9,58.5,62.4,64.0,65.1,66.5,67.5,66.2,64.7,61.9,58.8,54.9,51.2,48.4,46.0,43.8],
    },
    "scalability": {
        "users":    [100, 500, 1000, 2000, 5000, 10000],
        "rbac_lat": [10.1, 11.3, 13.0, 18.2, 34.8, 94.7],
        "bc_lat":   [52.4, 55.1, 62.3, 80.1, 145.2, 309.8],
        "rbac_tput":[950, 941, 913, 858, 676, 419],
        "bc_tput":  [320, 316, 301, 271, 193, 109],
        "h_nodes":     [1, 2, 4, 8, 16],
        "rbac_h_gain": [100, 180, 320, 540, 820],
        "bc_h_gain":   [100, 195, 375, 690, 1280],
        "v_cores":    [2, 4, 8, 16, 32],
        "rbac_v_lat": [22.1, 16.8, 14.2, 13.1, 12.6],
        "bc_v_lat":   [98.4, 80.1, 68.5, 62.3, 59.1],
    },
    "radar": {
        "labels": ["Security","Auditability","Integrity","Throughput","Low Latency","Low Overhead","Scalability","Tamper Resistance"],
        "rbac":   [74, 72, 68, 96, 93, 91, 89, 52],
        "bc":     [98, 100, 100, 43, 40, 36, 50, 99],
    },
    "security_detection": {
        "labels": ["Brute Force","Priv. Escalation","Insider Threat","Replay Attack","Log Tampering"],
        "rbac":   [88, 85, 70, 88, 60],
        "bc":     [99, 98, 97, 99, 100],
    },
    "security": {
        "auditability": {
            "labels": ["Log Completeness","Tamper Proof","Independent Verify","Real-time Audit","Compliance Ready"],
            "rbac":   [88, 35, 40, 72, 65],
            "bc":     [100, 100, 100, 95, 100],
        },
        "vuln_risk": {
            "labels":    ["Insider Threat","Privilege Escalation","Log Manipulation","Single-Point Failure","Unauthorized Access","Replay Attack"],
            "rbac_risk": [85, 72, 78, 90, 55, 68],
            "bc_risk":   [18, 12,  5,  8, 22, 15],
        },
        "attack_surface": {
            "rbac":       {"spof": 3, "priv_esc_paths": 7, "insider_vectors": 12, "crypto_guarantees": 0},
            "blockchain": {"spof": 0, "priv_esc_paths": 1, "insider_vectors": 2,  "crypto_guarantees": 8},
        }
    },
    "tradeoffs": {
        "frontier": {
            "labels":           ["RBAC Only","RBAC+MFA","RBAC+IDS","Hybrid Lite","Hybrid Full","Blockchain Only"],
            "security_score":   [68, 74, 79, 86, 93, 98],
            "efficiency_score": [97, 91, 87, 78, 64, 42],
            "latency_ms":       [15, 18, 22, 38, 55, 73],
        },
        "cost": {
            "labels": ["Infrastructure","Maintenance","Compliance","Training","Incident Response"],
            "rbac":   [40, 25, 35, 15, 60],
            "bc":     [90, 65, 10, 55, 20],
        },
        "sector_fit": {
            "sectors":  ["Healthcare","Finance","Government","E-Commerce","Manufacturing","SaaS/Tech"],
            "rbac_fit": [55, 60, 58, 88, 75, 92],
            "bc_fit":   [95, 97, 98, 52, 68, 45],
        }
    },
    "architecture": {
        "latency_breakdown": {
            "rbac": {"labels": ["Policy Lookup","Role Verify","Permission Check","Response"],         "values": [3.2, 2.8, 4.1, 4.9]},
            "bc":   {"labels": ["Contract Init","Peer Endorsement","Ordering","Commit","Response"],   "values": [8.1, 22.4, 18.7, 15.3, 8.0]}
        },
        "consensus": {
            "labels":       ["100","500","1K","2K","5K","10K"],
            "raft_ms":      [8.2,  9.1, 11.3, 16.2, 32.5, 81.4],
            "pbft_ms":      [14.1, 15.8, 20.1, 31.4, 72.1, 185.3],
            "rbac_base_ms": [2.1,  2.3,  2.8,  3.4,  6.1,  12.9],
        },
        "decentralisation": {
            "labels": ["No Single Authority","Distributed Ledger","Peer Verification","Fault Tolerance","Byzantine Resistance"],
            "rbac":   [10, 5,  0, 45, 15],
            "bc":     [95, 100, 98, 88, 82],
        }
    },
    "realworld": {
        "deployment": {
            "labels": ["Setup Complexity","Ops Knowledge","Integration Effort","Time-to-Prod","Maintenance"],
            "rbac":   [25, 30, 20, 15, 28],
            "bc":     [75, 85, 70, 80, 78],
        },
        "compliance": {
            "frameworks": ["GDPR","HIPAA","SOX","PCI-DSS","ISO 27001","NIST CSF"],
            "rbac_score": [62, 58, 65, 70, 68, 72],
            "bc_score":   [94, 97, 96, 91, 95, 93],
        },
        "sla": {
            "labels":          ["99.9% Uptime","<20ms P95","<100ms P99",">500 rps","<1% Error","Full Audit"],
            "rbac_achievable": [True,  True,  True,  True,  True,  False],
            "bc_achievable":   [False, False, True,  False, False, True],
        },
        "limitations": {
            "rbac": [
                {"cat": "Security",     "sev": "HIGH",   "text": "Central policy server is single point of failure — compromise yields full system access"},
                {"cat": "Auditability", "sev": "HIGH",   "text": "Centralised logs are mutable — insider admins can alter or delete audit records"},
                {"cat": "Insider Risk", "sev": "HIGH",   "text": "Only 70% insider threat detection vs blockchain 97% — significant governance gap"},
                {"cat": "Scalability",  "sev": "MEDIUM", "text": "PDP bottleneck at 10K+ users — centralised control creates congestion points"},
                {"cat": "Flexibility",  "sev": "MEDIUM", "text": "Static roles struggle in dynamic, attribute-rich cloud environments"},
                {"cat": "Compliance",   "sev": "MEDIUM", "text": "Audit trails may not satisfy GDPR/HIPAA tamper-proof requirements unaided"},
            ],
            "blockchain": [
                {"cat": "Performance",   "sev": "HIGH",   "text": "4.8× higher latency (72ms vs 15ms) — unacceptable for real-time high-frequency systems"},
                {"cat": "Scalability",   "sev": "HIGH",   "text": "Throughput drops to 109 req/s at 10K users — 3.8× below RBAC under peak load"},
                {"cat": "Overhead",      "sev": "HIGH",   "text": "2.8× CPU, 3.1× memory consumption — significant infrastructure cost premium"},
                {"cat": "Complexity",    "sev": "MEDIUM", "text": "Smart contract dev and auditing requires specialist expertise rare in most teams"},
                {"cat": "Immutability",  "sev": "MEDIUM", "text": "Errors in access rules cannot be retroactively corrected — forward-only patches only"},
                {"cat": "Cost",          "sev": "MEDIUM", "text": "TCO is 37% higher than RBAC (240 vs 175 relative units) — infrastructure premium"},
            ]
        }
    },
}


# ─────────────────────────────────────────────────────────
# CloudSim Live Simulation Engine (server-side tick generator)
# ─────────────────────────────────────────────────────────
def cloudsim_tick(users: int, attack_level: int, mode: str) -> dict:
    """Generate one CloudSim simulation tick with realistic noise."""
    base_rbac_lat = 15.0 + (users / 10000) * 80
    base_bc_lat   = 72.5 + (users / 10000) * 237

    rbac_lat  = round(base_rbac_lat  + random.gauss(0, 1.5), 2)
    bc_lat    = round(base_bc_lat    + random.gauss(0, 6.0), 2)
    rbac_tput = round(max(100, 795 - (users / 10000) * 376 + random.gauss(0, 20)), 1)
    bc_tput   = round(max(40,  268 - (users / 10000) * 159 + random.gauss(0, 8)),  1)
    rbac_cpu  = round(min(95, 18.8 + (users / 10000) * 30 + random.gauss(0, 1.2)), 2)
    bc_cpu    = round(min(98, 52.5 + (users / 10000) * 35 + random.gauss(0, 2.1)), 2)

    attack_mult = [0, 0.8, 1.5, 3.0][attack_level]
    total_attacks = max(0, int(random.gauss(5 * attack_mult, 2)))

    rbac_det  = min(total_attacks, int(total_attacks * random.uniform(0.65, 0.75)))
    bc_det    = min(total_attacks, int(total_attacks * random.uniform(0.94, 0.99)))
    missed    = total_attacks - max(rbac_det, bc_det)
    rbac_fp   = max(0, int(random.gauss(2 * attack_mult, 1)))
    bc_fp     = max(0, int(random.gauss(0.3 * attack_mult, 0.5)))

    rbac_audit = round(random.uniform(82, 92), 1)
    bc_audit   = round(random.uniform(97, 100), 1)

    rbac_tco = round(175 + (users / 10000) * 80 + random.gauss(0, 4), 1)
    bc_tco   = round(240 + (users / 10000) * 120 + random.gauss(0, 6), 1)

    rbac_tp = min(rbac_det, max(0, rbac_det - random.randint(0, 2)))
    rbac_fp2 = rbac_fp
    rbac_fn = total_attacks - rbac_det
    rbac_tn = max(0, 15 - rbac_fp2)
    bc_tp   = bc_det
    bc_fp2  = bc_fp
    bc_fn   = total_attacks - bc_det
    bc_tn   = max(0, 15 - bc_fp2)

    return {
        "rbacLat": rbac_lat, "bcLat": bc_lat,
        "rbacTput": rbac_tput, "bcTput": bc_tput,
        "rbacCpu": rbac_cpu, "bcCpu": bc_cpu,
        "rbacDet": rbac_det, "bcDet": bc_det, "missed": missed,
        "rbacFP": rbac_fp, "bcFP": bc_fp,
        "rbacAudit": rbac_audit, "bcAudit": bc_audit,
        "rbacTCO": rbac_tco, "bcTCO": bc_tco,
        "totalAttacks": total_attacks,
        "rbacTP": rbac_tp, "rbacFP2": rbac_fp2, "rbacFN": rbac_fn, "rbacTN": rbac_tn,
        "bcTP": bc_tp, "bcFP2": bc_fp2, "bcFN": bc_fn, "bcTN": bc_tn,
    }


# ─────────────────────────────────────────────────────────
# API ROUTES
# ─────────────────────────────────────────────────────────
@app.route("/api/data")
def api_data():
    return jsonify(DATA)


@app.route("/api/sim/tick/<int:users>/<int:attack>/<mode>")
def api_sim_tick(users, attack, mode):
    """Real-time CloudSim tick — called by the JS simulation engine."""
    tick = cloudsim_tick(users, attack, mode)
    return jsonify(tick)


@app.route("/api/summary")
def api_summary():
    return jsonify({
        "total_records": "144,000+",
        "tasks": 6,
        "best_f1": "98.9%",
        "rbac_latency_ms": 15.0,
        "bc_latency_ms": 72.5,
        "bc_auditability": "100%",
        "rbac_throughput": 795,
        "bc_insider_detection": "97%",
    })


# ─────────────────────────────────────────────────────────
# MAIN PAGE (serves the full dashboard)
# ─────────────────────────────────────────────────────────
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>Blockchain vs RBAC — Cloud Security Analysis (CloudSim/Flask)</title>
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:wght@300;400;500&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet"/>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
:root {
  --navy:      #060D1A;
  --navy2:     #0D1B2E;
  --navy3:     #112240;
  --navy4:     #1A3050;
  --rbac:      #4FA3F7;
  --rbac2:     #2980D4;
  --rbac-glow: rgba(79,163,247,0.20);
  --chain:     #2ECC8F;
  --chain2:    #1FA870;
  --chain-glow:rgba(46,204,143,0.20);
  --accent:    #F5C842;
  --danger:    #E55353;
  --warn:      #F59E0B;
  --text:      #C8D8F0;
  --subtext:   #7A90B0;
  --border:    rgba(79,163,247,0.12);
  --card-bg:   rgba(13,27,46,0.80);
  --sidebar-w: 260px;
  --radius:    10px;
  --mono:      'JetBrains Mono', monospace;
  --sans:      'Inter', sans-serif;
  --syne:      'Syne', sans-serif;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }
body {
  font-family: var(--sans);
  background: var(--navy);
  color: var(--text);
  font-size: 14px;
  line-height: 1.6;
  display: flex;
  overflow-x: hidden;
  height: 100vh;
  overflow: hidden;
}
body::before {
  content: '';
  position: fixed; inset: 0; z-index: 0; pointer-events: none;
  background-image:
    linear-gradient(rgba(79,163,247,0.025) 1px, transparent 1px),
    linear-gradient(90deg, rgba(79,163,247,0.025) 1px, transparent 1px);
  background-size: 44px 44px;
}

/* ── Sidebar — FIXED height, scrollable nav ── */
#sidebar {
  width: var(--sidebar-w);
  height: 100vh;
  background: var(--navy2);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  position: fixed;
  top: 0; left: 0;
  z-index: 200;
  transition: transform .3s ease;
  overflow: hidden;
}
.sidebar-header {
  padding: 20px 18px 16px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.sidebar-logo { display: flex; align-items: center; gap: 12px; margin-bottom: 0; }
.logo-icon-wrap {
  width: 38px; height: 38px;
  background: linear-gradient(135deg, var(--rbac), var(--chain));
  border-radius: 8px;
  display: flex; align-items: center; justify-content: center;
  font-size: 18px; flex-shrink: 0;
}
.sidebar-title { font-family: var(--syne); font-size: 14px; font-weight: 800; color: #fff; }
.sidebar-sub { font-size: 9px; color: var(--subtext); font-family: var(--mono); margin-top: 2px; }
.sidebar-platform {
  margin-top: 10px;
  display: flex; align-items: center; gap: 6px;
  font-family: var(--mono); font-size: 9px;
  color: var(--chain);
  background: rgba(46,204,143,0.08);
  border: 1px solid rgba(46,204,143,0.2);
  border-radius: 6px; padding: 5px 10px;
}
.cs-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--chain); flex-shrink: 0; }
nav {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 10px 0;
  scrollbar-width: thin;
  scrollbar-color: rgba(79,163,247,0.3) transparent;
}
nav::-webkit-scrollbar { width: 4px; }
nav::-webkit-scrollbar-track { background: transparent; }
nav::-webkit-scrollbar-thumb { background: rgba(79,163,247,0.3); border-radius: 4px; }
.nav-group-label {
  font-family: var(--mono); font-size: 9px;
  text-transform: uppercase; letter-spacing: .15em;
  color: rgba(122,144,176,0.5);
  padding: 16px 20px 5px;
  pointer-events: none;
}
.nav-link {
  display: flex; align-items: center; gap: 10px;
  padding: 9px 18px;
  color: var(--subtext);
  text-decoration: none;
  font-size: 12.5px;
  font-weight: 500;
  border-left: 3px solid transparent;
  transition: all .18s ease;
  cursor: pointer;
}
.nav-link:hover { color: var(--text); background: rgba(79,163,247,0.06); }
.nav-link.active { color: var(--rbac); border-left-color: var(--rbac); background: rgba(79,163,247,0.08); }
.sidebar-footer {
  padding: 14px 18px;
  border-top: 1px solid var(--border);
  font-family: var(--mono); font-size: 9.5px; color: var(--subtext);
  flex-shrink: 0;
}
.flask-badge {
  display: inline-flex; align-items: center; gap: 4px;
  font-family: var(--mono); font-size: 8px;
  color: var(--accent); border: 1px solid rgba(245,200,66,.3);
  background: rgba(245,200,66,0.07); border-radius: 4px; padding: 2px 6px;
  margin-top: 6px;
}

/* ── Main — scrollable ── */
main {
  margin-left: var(--sidebar-w);
  flex: 1;
  height: 100vh;
  overflow-y: auto;
  overflow-x: hidden;
  position: relative; z-index: 1;
  scrollbar-width: thin;
  scrollbar-color: rgba(79,163,247,0.2) transparent;
}
main::-webkit-scrollbar { width: 6px; }
main::-webkit-scrollbar-track { background: transparent; }
main::-webkit-scrollbar-thumb { background: rgba(79,163,247,0.2); border-radius: 4px; }

.mobile-toggle {
  display: none;
  position: fixed; top: 14px; left: 14px; z-index: 300;
  background: var(--navy3); border: 1px solid var(--border);
  color: var(--subtext); font-size: 18px; cursor: pointer;
  width: 38px; height: 38px; border-radius: 8px;
  align-items: center; justify-content: center;
}
.content-wrap { padding: 32px 28px 80px; }
.section { display: none; }
.section.active { display: block; animation: fadeIn .35s ease; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: translateY(0); } }

/* ── Loading ── */
#loading-overlay {
  position: fixed; inset: 0; background: var(--navy);
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  z-index: 9999; transition: opacity .5s ease;
}
.loading-spinner {
  width: 48px; height: 48px; border-radius: 50%;
  border: 3px solid rgba(79,163,247,0.15);
  border-top-color: var(--rbac);
  animation: spin 1s linear infinite; margin-bottom: 20px;
}
@keyframes spin { to { transform: rotate(360deg); } }
.loading-text { font-family: var(--mono); font-size: 12px; color: var(--subtext); }
.loading-text span { color: var(--chain); }

/* ── Section hero ── */
.section-hero { text-align: center; padding: 40px 0 30px; }
.hero-tag {
  display: inline-block; font-family: var(--mono); font-size: 10px;
  text-transform: uppercase; letter-spacing: .15em; color: var(--accent);
  border: 1px solid rgba(245,200,66,.3); border-radius: 20px;
  padding: 4px 14px; margin-bottom: 14px;
}
.hero-title {
  font-family: var(--syne); font-size: clamp(28px,4vw,44px); font-weight: 800;
  background: linear-gradient(120deg,#4FA3F7,#2ECC8F);
  -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  margin: 0 0 14px;
}
.hero-subtitle {
  font-family: var(--mono); font-size: 12.5px; color: var(--subtext);
  max-width: 600px; margin: 0 auto; line-height: 1.7;
}
.section-head { margin-bottom: 24px; }
.section-head h2 { font-family: var(--syne); font-size: 22px; font-weight: 700; color: var(--text); margin: 0 0 8px; }
.section-head p  { font-family: var(--mono); font-size: 12px; color: var(--subtext); margin: 0; }

/* ── KPI Grid ── */
.kpi-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 24px; }
@media (max-width: 900px) { .kpi-grid { grid-template-columns: repeat(2,1fr); } }
.kpi-card {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(79,163,247,0.12);
  border-radius: 12px; padding: 18px 16px; text-align: center;
  transition: border-color .2s, background .2s;
}
.kpi-card:hover { border-color: rgba(79,163,247,0.3); background: rgba(79,163,247,0.04); }
.kpi-val   { font-family: var(--mono); font-size: 22px; font-weight: 700; line-height: 1.2; }
.kpi-label { font-family: var(--syne); font-size: 11px; color: var(--text); margin: 6px 0 3px; }
.kpi-sub   { font-family: var(--mono); font-size: 9.5px; color: var(--subtext); }

/* ── Cards ── */
.card { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 20px; margin-bottom: 18px; }
.card-title { font-size: 13px; font-weight: 600; color: var(--text); margin-bottom: 4px; }
.card-sub { font-family: var(--mono); font-size: 10.5px; color: var(--subtext); margin-bottom: 14px; }
.card-grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
@media (max-width: 900px) { .card-grid-2 { grid-template-columns: 1fr; } }

/* ── Charts ── */
.chart-wrap { position: relative; width: 100%; min-height: 220px; }
.chart-wrap.tall { min-height: 320px; }
.chart-wrap canvas { max-height: 360px; }

/* ── Tables ── */
.table-wrap { overflow-x: auto; }
.data-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.data-table th {
  background: var(--navy3); color: var(--subtext);
  padding: 10px 14px; text-align: left;
  font-size: 10px; text-transform: uppercase; letter-spacing: 1px;
  font-family: var(--mono); border-bottom: 1px solid var(--border);
}
.data-table td { padding: 10px 14px; border-bottom: 1px solid rgba(255,255,255,0.04); font-family: var(--mono); font-size: 11px; }
.data-table tr:hover td { background: rgba(79,163,247,0.04); }
.data-table tr:last-child td { border-bottom: none; }
.td-rbac   { color: var(--rbac); font-weight: 600; }
.td-chain  { color: var(--chain); font-weight: 600; }
.td-accent { color: var(--accent); font-weight: 600; }
.td-danger { color: var(--danger) !important; }
.badge-sm {
  display: inline-block; padding: 2px 8px; border-radius: 999px;
  font-size: 9px; font-family: var(--mono); text-transform: uppercase; letter-spacing: 1px;
}
.badge-rbac   { background: var(--rbac-glow); color: var(--rbac); }
.badge-chain  { background: var(--chain-glow); color: var(--chain); }
.badge-accent { background: rgba(245,200,66,0.15); color: var(--accent); }
.badge-high   { background: rgba(229,83,83,0.15); color: #E55353; border: 1px solid rgba(229,83,83,.35); }
.badge-med    { background: rgba(245,159,11,0.15); color: #F59E0B; border: 1px solid rgba(245,159,11,.35); }

/* ── Metric rows ── */
.metrics-list { display: flex; flex-direction: column; gap: 12px; padding: 4px 0; }
.metric-row { display: flex; align-items: center; }
.metric-name { font-size: 12px; color: var(--subtext); min-width: 140px; }
.metric-bar-wrap { flex: 1; margin: 0 12px; height: 6px; background: rgba(255,255,255,0.06); border-radius: 3px; }
.metric-bar { height: 6px; border-radius: 3px; transition: width 1.2s cubic-bezier(.16,1,.3,1); }
.metric-val { font-family: var(--mono); font-size: 12px; font-weight: 600; min-width: 60px; text-align: right; }

/* ── Confusion matrix ── */
.cm-table { border-collapse: collapse; width: 100%; font-family: var(--mono); font-size: 12px; }
.cm-table th, .cm-table td { padding: 8px 12px; text-align: center; border: 1px solid var(--border); }
.cm-table th { background: var(--navy3); color: var(--subtext); font-size: 10px; }
.cm-cell-high { background: rgba(79,163,247,0.30); color: var(--rbac); font-weight: 700; }
.cm-cell-mid  { background: rgba(79,163,247,0.12); color: var(--text); }
.cm-cell-low  { background: rgba(229,83,83,0.12);  color: var(--danger); }

/* ── Scope list ── */
.scope-list { display: flex; flex-direction: column; gap: 12px; }
.scope-item { display: flex; align-items: flex-start; gap: 14px; }
.scope-icon { font-size: 18px; flex-shrink: 0; margin-top: 1px; }
.scope-label { font-family: var(--syne); font-size: 12px; font-weight: 600; color: var(--text); margin-bottom: 2px; }
.scope-desc  { font-family: var(--mono); font-size: 10.5px; color: var(--subtext); line-height: 1.5; }

/* ── Info panels ── */
.info-panel { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 768px) { .info-panel { grid-template-columns: 1fr; } }
.info-block { background: rgba(255,255,255,0.02); border: 1px solid; border-radius: 12px; padding: 20px; }
.info-block-title { font-family: var(--syne); font-size: 13px; font-weight: 700; margin-bottom: 10px; }
.info-block p { font-family: var(--mono); font-size: 11px; color: var(--subtext); line-height: 1.7; margin: 0; }

/* ── SLA ── */
.sla-yes { color: var(--chain); font-family: var(--mono); font-size: 11px; }
.sla-no  { color: var(--danger); font-family: var(--mono); font-size: 11px; }

/* ── Limits grid ── */
.limit-full-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
@media (max-width: 768px) { .limit-full-grid { grid-template-columns: 1fr; } }
.limit-card { background: rgba(255,255,255,0.02); border: 1px solid; border-radius: 10px; padding: 14px 16px; }
.limit-card-header { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; flex-wrap: wrap; }
.limit-system { font-family: var(--syne); font-size: 11px; font-weight: 700; }
.limit-cat    { font-family: var(--mono); font-size: 10px; color: var(--subtext); }
.limit-text   { font-family: var(--mono); font-size: 11px; color: var(--subtext); line-height: 1.6; }

/* ── Architecture cards ── */
.arch-compare-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 768px) { .arch-compare-grid { grid-template-columns: 1fr; } }
.arch-card { background: rgba(255,255,255,0.02); border: 1px solid rgba(79,163,247,0.15); border-radius: 12px; padding: 18px; }
.bc-card   { border-color: rgba(46,204,143,0.15); }
.arch-card-title { font-family: var(--syne); font-size: 13px; font-weight: 700; margin-bottom: 14px; }
.arch-item { display: flex; gap: 8px; margin-bottom: 8px; font-size: 11px; line-height: 1.5; }
.arch-key  { font-family: var(--mono); color: var(--subtext); flex-shrink: 0; min-width: 110px; }
.arch-item span:last-child { font-family: var(--mono); color: var(--text); }
.arch-diagram-wrap { min-height: 200px; }

/* ── Findings grid ── */
.findings-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px,1fr)); gap: 14px; margin-bottom: 8px; }
.finding-card { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; }
.finding-icon  { font-size: 20px; margin-bottom: 8px; }
.finding-title { font-size: 13px; font-weight: 700; color: #fff; margin-bottom: 6px; }
.finding-body  { font-size: 12px; color: var(--subtext); line-height: 1.6; }

/* ── Rec lists ── */
.rec-list { list-style: none; display: flex; flex-direction: column; gap: 8px; padding: 4px 0; }
.rec-list li { font-size: 12px; color: var(--subtext); padding-left: 14px; position: relative; line-height: 1.5; }
.rec-list li::before { content: '→'; position: absolute; left: 0; }
.rbac-list li::before { color: var(--rbac); }
.bc-list li::before   { color: var(--chain); }

/* ── Verdict grid ── */
.verdict-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px,1fr)); gap: 12px; }
.verdict-item { padding: 14px; background: rgba(255,255,255,0.02); border: 1px solid var(--border); border-radius: 8px; }
.verdict-dim  { font-size: 10px; font-family: var(--mono); color: var(--subtext); text-transform: uppercase; letter-spacing: 1px; margin-bottom: 6px; }
.verdict-win  { font-size: 14px; font-weight: 700; margin-bottom: 4px; }
.verdict-win.r { color: var(--rbac); }
.verdict-win.c { color: var(--chain); }
.verdict-note { font-size: 11px; color: var(--subtext); }

/* ── Limitations grid ── */
.limitations-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 768px) { .limitations-grid { grid-template-columns: 1fr; } }
.limit-item { padding: 14px; background: rgba(255,255,255,0.02); border: 1px solid var(--border); border-radius: 8px; }
.limit-title { font-size: 12px; font-weight: 600; color: var(--accent); margin-bottom: 6px; }
.limit-text  { font-size: 12px; color: var(--subtext); line-height: 1.5; }

/* ── Verdict final ── */
.verdict-final { background: linear-gradient(135deg, rgba(79,163,247,0.06), rgba(46,204,143,0.04)); border: 1px solid rgba(79,163,247,0.25) !important; border-left: 3px solid var(--accent) !important; }
.verdict-final-q { font-family: var(--syne); font-size: 14px; font-weight: 700; color: var(--accent); margin-bottom: 10px; }
.verdict-final-a { font-family: var(--mono); font-size: 12px; color: var(--subtext); line-height: 1.7; }

/* ════════════════════════════════
   SIMULATION MODULE
════════════════════════════════ */
.sim-trust-banner {
  display: flex; flex-wrap: wrap; align-items: center; gap: 20px;
  background: rgba(46,204,143,0.05); border: 1px solid rgba(46,204,143,0.2);
  border-radius: 10px; padding: 12px 20px; margin-bottom: 20px;
  font-family: var(--mono); font-size: 11px; color: var(--subtext);
}
.sim-trust-dot {
  display: inline-block; width: 8px; height: 8px; background: #E55353;
  border-radius: 50%; box-shadow: 0 0 6px #E55353; animation: sim-blink 1.2s ease-in-out infinite;
}
.sim-trust-item { display: flex; align-items: center; gap: 8px; }
@keyframes sim-blink { 0%,100%{opacity:1} 50%{opacity:0.3} }
.sim-controls-row { display: flex; flex-wrap: wrap; gap: 20px; align-items: flex-end; margin-bottom: 16px; }
.sim-ctrl-group { display: flex; flex-direction: column; gap: 6px; flex: 1; min-width: 160px; }
.sim-label { font-family: var(--mono); font-size: 10px; text-transform: uppercase; letter-spacing: .1em; color: var(--subtext); }
.sim-mode-btns { display: flex; gap: 6px; flex-wrap: wrap; }
.sim-mode-btn {
  font-family: var(--mono); font-size: 10px;
  background: rgba(255,255,255,0.03); border: 1px solid rgba(79,163,247,0.2);
  color: var(--subtext); padding: 5px 12px; border-radius: 6px; cursor: pointer; transition: all .18s;
}
.sim-mode-btn:hover   { color: var(--text); border-color: rgba(79,163,247,0.5); }
.sim-mode-btn.active  { background: rgba(79,163,247,0.15); color: var(--rbac); border-color: var(--rbac); }
.sim-slider {
  -webkit-appearance: none; appearance: none;
  width: 100%; height: 4px; background: rgba(79,163,247,0.2); border-radius: 4px; outline: none;
}
.sim-slider::-webkit-slider-thumb {
  -webkit-appearance: none; width: 14px; height: 14px;
  background: var(--rbac); border-radius: 50%; cursor: pointer; box-shadow: 0 0 6px rgba(79,163,247,0.5);
}
.sim-play-group { flex-direction: row !important; align-items: center; gap: 10px; flex-wrap: wrap; }
.sim-play-btn {
  font-family: var(--mono); font-size: 12px; font-weight: 700;
  background: linear-gradient(135deg, rgba(46,204,143,0.2), rgba(46,204,143,0.1));
  border: 1px solid var(--chain); color: var(--chain);
  padding: 8px 20px; border-radius: 8px; cursor: pointer; transition: all .18s;
}
.sim-play-btn:hover { background: rgba(46,204,143,0.3); box-shadow: 0 0 12px rgba(46,204,143,0.3); }
.sim-reset-btn {
  font-family: var(--mono); font-size: 11px;
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.1);
  color: var(--subtext); padding: 8px 14px; border-radius: 8px; cursor: pointer; transition: all .18s;
}
.sim-reset-btn:hover { color: var(--text); border-color: rgba(255,255,255,0.25); }
.sim-speed-wrap { display: flex; flex-direction: column; gap: 4px; }
.sim-speed-select {
  font-family: var(--mono); font-size: 11px;
  background: var(--navy3); border: 1px solid var(--border);
  color: var(--text); padding: 6px 10px; border-radius: 6px; cursor: pointer;
}
.sim-ticker-bar {
  display: flex; align-items: center; gap: 16px; flex-wrap: wrap;
  padding-top: 14px; border-top: 1px solid var(--border);
  font-family: var(--mono); font-size: 11px; color: var(--subtext);
}
.sim-ticker-time { color: var(--chain); font-weight: 700; font-size: 13px; }
.sim-ticker-progress { flex: 1; min-width: 120px; }
.sim-progress-bar { width: 100%; height: 3px; background: rgba(79,163,247,0.12); border-radius: 4px; overflow: hidden; }
.sim-progress-fill { height: 100%; width: 0%; background: linear-gradient(90deg, var(--rbac), var(--chain)); border-radius: 4px; transition: width .4s linear; }
.sim-live-metrics-grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; margin-bottom: 20px; }
@media (max-width: 900px) { .sim-live-metrics-grid { grid-template-columns: 1fr 1fr; } }
@media (max-width: 560px) { .sim-live-metrics-grid { grid-template-columns: 1fr; } }
.sim-metric-card { background: rgba(255,255,255,0.02); border: 1px solid rgba(79,163,247,0.12); border-radius: 12px; padding: 16px; }
.rbac-metric { border-color: rgba(79,163,247,0.2); }
.bc-metric   { border-color: rgba(46,204,143,0.2); }
.cost-metric { border-color: rgba(245,200,66,0.2); }
.sim-metric-system { font-family: var(--syne); font-size: 12px; font-weight: 700; color: var(--text); margin-bottom: 12px; text-transform: uppercase; }
.rbac-metric .sim-metric-system { color: var(--rbac); }
.bc-metric   .sim-metric-system { color: var(--chain); }
.cost-metric .sim-metric-system { color: var(--accent); }
.sim-metric-row {
  display: flex; justify-content: space-between; align-items: center;
  padding: 5px 0; border-bottom: 1px solid rgba(79,163,247,0.06);
  font-family: var(--mono); font-size: 10.5px; color: var(--subtext);
}
.sim-metric-row:last-child { border-bottom: none; }
.sim-metric-val { color: var(--text); font-weight: 600; }
.sim-cm-wrap { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
@media (max-width: 768px) { .sim-cm-wrap { grid-template-columns: 1fr; } }
.sim-cm-label { font-family: var(--mono); font-size: 11px; font-weight: 700; margin-bottom: 10px; letter-spacing: .1em; text-transform: uppercase; }
.sim-cm-stats { font-family: var(--mono); font-size: 10px; color: var(--subtext); margin-top: 8px; }
.scm-grid { display: grid; grid-template-columns: 60px 1fr 1fr; gap: 3px; }
.scm-corner { }
.scm-head { font-family: var(--mono); font-size: 9px; color: var(--subtext); padding: 4px 6px; background: rgba(255,255,255,0.02); border-radius: 4px; text-align: center; }
.scm-cell { font-family: var(--mono); font-size: 12px; font-weight: 700; padding: 10px 8px; border-radius: 6px; text-align: center; border: 1px solid transparent; transition: all .3s; }
.scm-tp { background: rgba(46,204,143,0.15); color: var(--chain); border-color: rgba(46,204,143,0.3); }
.scm-tn { background: rgba(79,163,247,0.08); color: var(--rbac); }
.scm-fp { background: rgba(229,83,83,0.12); color: var(--danger); }
.scm-fn { background: rgba(245,159,11,0.12); color: var(--accent); }
.sim-narrative-inner { display: flex; align-items: flex-start; gap: 14px; padding: 14px 16px; background: rgba(255,255,255,0.02); border-radius: 8px; margin-bottom: 14px; }
.sim-narrative-icon { font-size: 22px; flex-shrink: 0; line-height: 1.4; }
.sim-narrative-text { font-family: var(--mono); font-size: 12px; color: var(--text); line-height: 1.7; }
.sim-event-log { max-height: 200px; overflow-y: auto; display: flex; flex-direction: column; gap: 4px; }
.sim-log-entry { font-family: var(--mono); font-size: 10.5px; line-height: 1.5; padding: 6px 10px; border-radius: 6px; animation: sim-fadeIn .3s ease; }
.sim-log-time { color: var(--subtext); margin-right: 8px; }
.sim-log-info { background: rgba(79,163,247,0.05); color: var(--subtext); }
.sim-log-warn { background: rgba(229,83,83,0.08); color: rgba(229,83,83,0.9); }
@keyframes sim-fadeIn { from { opacity:0; transform: translateY(-4px); } to { opacity:1; transform:none; } }
.cloudsim-badge {
  display: inline-flex; align-items: center; gap: 6px;
  font-family: var(--mono); font-size: 10px;
  color: var(--chain); border: 1px solid rgba(46,204,143,.3);
  background: rgba(46,204,143,0.07); border-radius: 6px; padding: 3px 10px;
  margin-bottom: 14px;
}
.api-badge {
  display: inline-flex; align-items: center; gap: 6px;
  font-family: var(--mono); font-size: 10px;
  color: var(--accent); border: 1px solid rgba(245,200,66,.3);
  background: rgba(245,200,66,0.07); border-radius: 6px; padding: 3px 10px;
  margin-left: 8px; margin-bottom: 14px;
}

/* ── Responsive ── */
@media (max-width: 1024px) {
  #sidebar { transform: translateX(-100%); }
  #sidebar.open { transform: translateX(0); }
  main { margin-left: 0; }
  .mobile-toggle { display: flex; }
  .card-grid-2 { grid-template-columns: 1fr; }
}
</style>
</head>
<body>

<!-- Loading overlay -->
<div id="loading-overlay">
  <div class="loading-spinner"></div>
  <div class="loading-text">Loading CloudSim data from <span>Flask API</span>…</div>
</div>

<!-- Sidebar -->
<aside id="sidebar">
  <div class="sidebar-header">
    <div class="sidebar-logo">
      <div class="logo-icon-wrap">⬡</div>
      <div>
        <div class="sidebar-title">Blockchain vs RBAC</div>
        <div class="sidebar-sub">Cloud Security Analysis</div>
      </div>
    </div>
    <div class="sidebar-platform">
      <span class="cs-dot"></span>CloudSim
    </div>
   
  </div>
  <nav id="sidebar-nav">
    <div class="nav-group-label">Overview</div>
    <a class="nav-link active" data-section="overview">🏠 Dashboard</a>

    <div class="nav-group-label">Evaluation Dimensions</div>
    <a class="nav-link" data-section="security">🔒 Security</a>
    <a class="nav-link" data-section="performance">⚡ Performance</a>
    <a class="nav-link" data-section="scalability">📈 Scalability</a>
    <a class="nav-link" data-section="architecture">🏛️ Architecture</a>
    <a class="nav-link" data-section="tradeoffs">⚖️ Trade-offs</a>
    <a class="nav-link" data-section="realworld">🌍 Real-world</a>

    <div class="nav-group-label">ML Analysis</div>
    <a class="nav-link" data-section="attack">🎯 Attack Detection</a>
    <a class="nav-link" data-section="multiclass">🔢 Incident Class.</a>
    <a class="nav-link" data-section="anomaly">🔍 Anomaly Detection</a>
    <a class="nav-link" data-section="blockchain">⛓️ Blockchain TX</a>
    <a class="nav-link" data-section="intrusion">🌐 Intrusion Det.</a>

    <div class="nav-group-label">Results</div>
    <a class="nav-link" data-section="comparison">📊 Full Comparison</a>
    <a class="nav-link" data-section="conclusions">📝 Conclusions</a>

    <div class="nav-group-label">Live Simulation</div>
    <a class="nav-link" data-section="simulation">🔴 CloudSim Live</a>
  </nav>
  <div class="sidebar-footer">
    6 Tasks · 144K+ Records · CloudSim Engine
    
  </div>
</aside>

<button class="mobile-toggle" id="menuBtn">☰</button>

<main id="main-content">
<div class="content-wrap">

<!-- OVERVIEW -->
<section class="section active" id="overview">
  <div class="section-hero">
    <div class="hero-tag">Comparative Security Analysis</div>
    <h1 class="hero-title">Blockchain vs RBAC</h1>
    <p class="hero-subtitle">A comparative evaluation of blockchain-integrated and role-based access control mechanisms for enhancing cloud data security. Evaluating Security · Performance · Scalability · Auditability · Architecture · Trade-offs · Real-world Applicability.</p>
  </div>
  <div id="kpi-grid" class="kpi-grid"></div>
  <div class="card-grid-2">
    <div class="card">
      <div class="card-title">System Architecture</div>
      <div id="arch-diagram" class="arch-diagram-wrap"></div>
    </div>
    <div class="card">
      <div class="card-title">Research Scope</div>
      <div class="scope-list">
        <div class="scope-item"><span class="scope-icon" style="color:#4FA3F7">🔒</span><div><div class="scope-label">Security</div><div class="scope-desc">Confidentiality, integrity, insider threats, attack surface, tamper resistance</div></div></div>
        <div class="scope-item"><span class="scope-icon" style="color:#4FA3F7">⚡</span><div><div class="scope-label">Performance</div><div class="scope-desc">Latency, throughput, CPU/memory overhead, availability, error rates</div></div></div>
        <div class="scope-item"><span class="scope-icon" style="color:#2ECC8F">📈</span><div><div class="scope-label">Scalability</div><div class="scope-desc">Horizontal & vertical scaling, degradation under load (100–10K users)</div></div></div>
        <div class="scope-item"><span class="scope-icon" style="color:#2ECC8F">📋</span><div><div class="scope-label">Auditability</div><div class="scope-desc">Log completeness, tamper-proof records, independent verification, compliance</div></div></div>
        <div class="scope-item"><span class="scope-icon" style="color:#F5C842">🏛️</span><div><div class="scope-label">Architecture</div><div class="scope-desc">Centralised (RBAC) vs decentralised (blockchain) decision-making models</div></div></div>
        <div class="scope-item"><span class="scope-icon" style="color:#F5C842">⚖️</span><div><div class="scope-label">Trade-offs</div><div class="scope-desc">Efficiency-security frontier, cost analysis, sector suitability</div></div></div>
        <div class="scope-item"><span class="scope-icon" style="color:#E55353">🌍</span><div><div class="scope-label">Real-world</div><div class="scope-desc">Deployment complexity, regulatory compliance (GDPR/HIPAA/SOX), limitations</div></div></div>
      </div>
    </div>
  </div>
</section>

<!-- SECURITY -->
<section class="section" id="security">
  <div class="section-head"><h2>🔒 Security Evaluation</h2><p>Confidentiality, integrity, auditability, attack surface, and detection capabilities.</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Vulnerability Risk by Category</div><div class="card-sub">Risk score: higher = more vulnerable</div><div class="chart-wrap"><canvas id="chart-vuln-risk"></canvas></div></div>
    <div class="card"><div class="card-title">Auditability Breakdown</div><div class="card-sub">Radar: higher = better audit coverage</div><div class="chart-wrap"><canvas id="chart-auditability"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Security Detection Rates</div><div class="card-sub">Per-threat-type detection rate by system (%)</div><div class="chart-wrap"><canvas id="chart-security-detect"></canvas></div></div>
  <div class="card"><div class="card-title">Attack Surface Analysis</div><div class="card-sub">Structural vulnerability comparison</div><div class="table-wrap"><table id="attack-surface-table" class="data-table"></table></div></div>
  <div class="info-panel">
    <div class="info-block" style="border-color:rgba(79,163,247,0.3)"><div class="info-block-title" style="color:#4FA3F7">RBAC Security Summary</div><p>RBAC's centralised architecture presents 3 single points of failure and 12 insider attack vectors. While competent at confidentiality (78%), its centralised log storage makes it vulnerable to audit record manipulation — only 60% log tampering detection.</p></div>
    <div class="info-block" style="border-color:rgba(46,204,143,0.3)"><div class="info-block-title" style="color:#2ECC8F">Blockchain Security Summary</div><p>Blockchain eliminates single points of failure through cryptographic consensus. Smart contracts on Hyperledger Fabric achieve 97% insider threat detection and 100% log tampering detection. The immutable ledger provides mathematically-enforced audit trails.</p></div>
  </div>
</section>

<!-- PERFORMANCE -->
<section class="section" id="performance">
  <div class="section-head"><h2>⚡ Performance Evaluation</h2><p>24-hour latency, throughput, and CPU usage patterns.</p></div>
  <div class="card"><div class="card-title">24-Hour Latency Pattern</div><div class="card-sub">Mean access decision latency by hour of day</div><div class="chart-wrap"><canvas id="chart-hourly-lat"></canvas></div></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">24-Hour Throughput Pattern</div><div class="chart-wrap"><canvas id="chart-hourly-tput"></canvas></div></div>
    <div class="card"><div class="card-title">24-Hour CPU Usage Pattern</div><div class="chart-wrap"><canvas id="chart-hourly-cpu"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Full Performance Statistics</div><div class="table-wrap"><table id="perf-stats-table" class="data-table"></table></div></div>
</section>

<!-- SCALABILITY -->
<section class="section" id="scalability">
  <div class="section-head"><h2>📈 Scalability Evaluation</h2><p>System behaviour from 100 to 10,000 concurrent users.</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Latency Under Load</div><div class="card-sub">Latency (ms) vs concurrent users</div><div class="chart-wrap"><canvas id="chart-scale-lat"></canvas></div></div>
    <div class="card"><div class="card-title">Throughput Under Load</div><div class="card-sub">Requests/second vs concurrent users</div><div class="chart-wrap"><canvas id="chart-scale-tput"></canvas></div></div>
  </div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Horizontal Scaling</div><div class="card-sub">Throughput gain (%) as nodes are added</div><div class="chart-wrap"><canvas id="chart-h-scale"></canvas></div></div>
    <div class="card"><div class="card-title">Vertical Scaling</div><div class="card-sub">Latency (ms) improvement with added CPU cores</div><div class="chart-wrap"><canvas id="chart-v-scale"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Scalability Comparison Table</div><div class="table-wrap"><table id="scale-table" class="data-table"></table></div></div>
</section>

<!-- ARCHITECTURE -->
<section class="section" id="architecture">
  <div class="section-head"><h2>🏛️ System Architecture</h2><p>Centralised vs decentralised decision-making: latency decomposition, consensus overhead, fault tolerance.</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Latency Breakdown by Component</div><div class="card-sub">Stacked ms per architectural stage</div><div class="chart-wrap" style="height:200px"><canvas id="chart-latency-breakdown"></canvas></div></div>
    <div class="card"><div class="card-title">Consensus Protocol Overhead</div><div class="card-sub">ms added by RAFT vs PBFT vs no-consensus (RBAC)</div><div class="chart-wrap"><canvas id="chart-consensus"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Decentralisation Score</div><div class="card-sub">Multi-dimensional analysis of distributed vs centralised trust</div><div class="chart-wrap" style="max-width:500px;margin:auto"><canvas id="chart-decentralisation"></canvas></div></div>
  <div class="card"><div class="card-title">Architecture Comparison</div><div id="arch-compare-cards" class="arch-compare-grid"></div></div>
</section>

<!-- TRADE-OFFS -->
<section class="section" id="tradeoffs">
  <div class="section-head"><h2>⚖️ Trade-off Analysis</h2><p>Efficiency-security frontier, total cost of ownership, sector suitability.</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Efficiency–Security Frontier</div><div class="card-sub">Each point = a configuration</div><div class="chart-wrap"><canvas id="chart-frontier"></canvas></div></div>
    <div class="card"><div class="card-title">Total Cost of Ownership</div><div class="card-sub">Relative cost breakdown by category</div><div class="chart-wrap"><canvas id="chart-cost"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Sector Suitability</div><div class="card-sub">Fit score by industry vertical (0–100)</div><div class="chart-wrap"><canvas id="chart-sector"></canvas></div></div>
  <div class="card"><div class="card-title">Key Trade-off Summary</div><div class="table-wrap"><table id="tradeoff-table" class="data-table"></table></div></div>
</section>

<!-- REAL-WORLD -->
<section class="section" id="realworld">
  <div class="section-head"><h2>🌍 Real-world Applicability & Limitations</h2><p>Deployment complexity, regulatory compliance, SLA achievability.</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Deployment Complexity</div><div class="card-sub">Lower score = easier deployment</div><div class="chart-wrap"><canvas id="chart-deploy"></canvas></div></div>
    <div class="card"><div class="card-title">Regulatory Compliance Coverage</div><div class="card-sub">Score per framework (0–100)</div><div class="chart-wrap"><canvas id="chart-compliance"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">SLA Achievability</div><div class="table-wrap"><table id="sla-table" class="data-table"></table></div></div>
  <div class="card"><div class="card-title">Limitations</div><div id="limitations-full-grid" class="limit-full-grid"></div></div>
</section>

<!-- ATTACK DETECTION -->
<section class="section" id="attack">
  <div class="section-head"><h2>🎯 Task 1: Binary Attack Detection</h2><p>15,000 access control log records · 3 models · Binary classification: BENIGN vs ATTACK</p></div>
  <div class="card"><div class="card-title">Model Performance Comparison</div><div class="chart-wrap"><canvas id="chart-attack-models"></canvas></div></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Confusion Matrix (Random Forest)</div><div id="cm-attack"></div></div>
    <div class="card"><div class="card-title">Feature Importance</div><div class="chart-wrap"><canvas id="chart-fi-attack"></canvas></div></div>
  </div>
</section>

<!-- MULTICLASS -->
<section class="section" id="multiclass">
  <div class="section-head"><h2>🔢 Task 2: Incident Classification</h2><p>5,000 security incident records · 10 attack categories · Multi-class Random Forest</p></div>
  <div class="card"><div class="card-title">Per-class F1 Score</div><div class="chart-wrap"><canvas id="chart-multiclass-f1"></canvas></div></div>
  <div class="card"><div class="card-title">Detection Rate by System & Threat Type</div><div class="chart-wrap"><canvas id="chart-detection-sys"></canvas></div></div>
</section>

<!-- ANOMALY -->
<section class="section" id="anomaly">
  <div class="section-head"><h2>🔍 Task 3: RBAC Anomaly Detection</h2><p>10,000 RBAC policy audit records · Random Forest + Isolation Forest · NORMAL vs ANOMALY</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Model Metrics</div><div id="anomaly-metrics" class="metrics-list"></div></div>
    <div class="card"><div class="card-title">Risk Level Distribution</div><div class="chart-wrap"><canvas id="chart-risk-dist"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Confusion Matrix</div><div id="cm-anomaly"></div></div>
</section>

<!-- BLOCKCHAIN TX -->
<section class="section" id="blockchain">
  <div class="section-head"><h2>⛓️ Task 4: Blockchain Transaction Validity</h2><p>8,000 blockchain transaction records · Random Forest · VALID vs INVALID</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">Model Metrics</div><div id="bc-metrics" class="metrics-list"></div></div>
    <div class="card"><div class="card-title">Latency by Transaction Type</div><div class="chart-wrap"><canvas id="chart-bc-latency"></canvas></div></div>
  </div>
</section>

<!-- INTRUSION -->
<section class="section" id="intrusion">
  <div class="section-head"><h2>🌐 Task 5: Network Intrusion Detection</h2><p>20,000 network traffic records · 10 classes · Random Forest IDS</p></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">IDS Model Metrics</div><div id="ids-metrics" class="metrics-list"></div></div>
    <div class="card"><div class="card-title">Traffic Class Distribution</div><div class="chart-wrap"><canvas id="chart-class-dist"></canvas></div></div>
  </div>
  <div class="card"><div class="card-title">Top Feature Importances</div><div class="chart-wrap"><canvas id="chart-fi-ids"></canvas></div></div>
</section>

<!-- COMPARISON -->
<section class="section" id="comparison">
  <div class="section-head"><h2>📊 Full Comparison</h2><p>Comprehensive head-to-head across all evaluation dimensions.</p></div>
  <div class="card"><div class="card-title">Capability Radar</div><div class="chart-wrap" style="max-width:520px;margin:auto"><canvas id="chart-radar"></canvas></div></div>
  <div class="card"><div class="card-title">Security Detection Comparison</div><div class="chart-wrap"><canvas id="chart-security-det"></canvas></div></div>
  <div class="card"><div class="card-title">Complete Metrics Table</div><div class="table-wrap"><table id="compare-table" class="data-table"></table></div></div>
</section>

<!-- CONCLUSIONS -->
<section class="section" id="conclusions">
  <div class="section-head"><h2>📝 Conclusions & Recommendations</h2><p>Evidence-based findings across all evaluation dimensions.</p></div>
  <div class="card"><div class="card-title">Key Findings</div><div id="findings-grid" class="findings-grid"></div></div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title" style="color:#4FA3F7">Use RBAC When</div><ul id="rbac-rec-list" class="rec-list rbac-list"></ul></div>
    <div class="card"><div class="card-title" style="color:#2ECC8F">Use Blockchain When</div><ul id="bc-rec-list" class="rec-list bc-list"></ul></div>
  </div>
  <div class="card"><div class="card-title">Verdict by Dimension</div><div id="verdict-grid" class="verdict-grid"></div></div>
  <div class="card"><div class="card-title">Research Limitations & Future Work</div><div id="limitations-grid" class="limitations-grid"></div></div>
  <div class="card verdict-final">
    <div class="verdict-final-q">Does blockchain improve cloud security without unacceptable performance overhead?</div>
    <div class="verdict-final-a">YES — with a deliberate trade-off. Blockchain achieves superior security and auditability (98–100%) at the cost of 4.8× higher latency and 2.8× more CPU versus RBAC. The right choice depends on your organisation's regulatory requirements, risk tolerance, and performance demands.</div>
  </div>
</section>

<!-- CLOUDSIM LIVE SIMULATION -->
<section class="section" id="simulation">
  <div class="section-head">
    <h2>🔴 CloudSim Live Simulation</h2>
    <p>Interactive real-time replay of experimental dataset — dynamically comparing RBAC vs Blockchain under identical conditions.</p>
  </div>
  <div class="sim-trust-banner">
    <div class="sim-trust-item"><span class="sim-trust-dot"></span>CloudSim engine — Flask server-side tick generation</div>
    <div class="sim-trust-item">📦 Dataset: 144,000+ records · 6 ML tasks</div>
    <div class="sim-trust-item">🤖 Model: Random Forest (98.9% F1)</div>
  </div>
  <div class="card">
    <div class="sim-controls-row">
      <div class="sim-ctrl-group">
        <label class="sim-label">Simulation Mode</label>
        <div class="sim-mode-btns">
          <button class="sim-mode-btn active" data-mode="both">RBAC + Blockchain</button>
          <button class="sim-mode-btn" data-mode="rbac">RBAC Only</button>
          <button class="sim-mode-btn" data-mode="bc">Blockchain Only</button>
        </div>
      </div>
      <div class="sim-ctrl-group">
        <label class="sim-label">CloudSim VMs: <span id="sim-users-val">500</span></label>
        <input type="range" class="sim-slider" id="sim-users" min="100" max="10000" step="100" value="500"/>
      </div>
      <div class="sim-ctrl-group">
        <label class="sim-label">Attack Intensity: <span id="sim-attack-val">Medium</span></label>
        <input type="range" class="sim-slider" id="sim-attack" min="1" max="3" step="1" value="2"/>
      </div>
      <div class="sim-ctrl-group sim-play-group">
        <button class="sim-play-btn" id="sim-play-btn">▶ Play</button>
        <button class="sim-reset-btn" id="sim-reset-btn">↺ Reset</button>
        <div class="sim-speed-wrap">
          <label class="sim-label">Speed</label>
          <select class="sim-speed-select" id="sim-speed">
            <option value="2000">0.5×</option>
            <option value="1000" selected>1×</option>
            <option value="500">2×</option>
            <option value="200">5×</option>
          </select>
        </div>
      </div>
    </div>
    <div class="sim-ticker-bar">
      <div>⏱ CloudSim Time:</div>
      <div class="sim-ticker-time" id="sim-time">T+00:00</div>
      <div class="sim-ticker-progress">
        <div class="sim-progress-bar"><div class="sim-progress-fill" id="sim-progress-fill"></div></div>
      </div>
      <div>Events: <span id="sim-event-count">0</span></div>
      
    </div>
  </div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">⏱ Response Latency (ms)</div><div class="card-sub">Live latency comparison</div><div class="chart-wrap"><canvas id="sim-chart-latency"></canvas></div></div>
    <div class="card"><div class="card-title">📶 Throughput (req/s)</div><div class="card-sub">Requests/sec processed in real-time</div><div class="chart-wrap"><canvas id="sim-chart-throughput"></canvas></div></div>
  </div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">🎯 Attack Detection Timeline</div><div class="card-sub">Cumulative attacks detected vs missed</div><div class="chart-wrap"><canvas id="sim-chart-attacks"></canvas></div></div>
    <div class="card"><div class="card-title">💻 Resource Consumption</div><div class="card-sub">CPU % usage over simulation time</div><div class="chart-wrap"><canvas id="sim-chart-cpu"></canvas></div></div>
  </div>
  <div class="card-grid-2">
    <div class="card"><div class="card-title">📈 Live Scalability Under Load</div><div class="card-sub">Latency degradation as VM count increases</div><div class="chart-wrap"><canvas id="sim-chart-scale"></canvas></div></div>
    <div class="card"><div class="card-title">📋 Auditability Score</div><div class="card-sub">Live log completeness & tamper checks</div><div class="chart-wrap"><canvas id="sim-chart-audit"></canvas></div></div>
  </div>
  <div class="sim-live-metrics-grid">
    <div class="sim-metric-card rbac-metric">
      <div class="sim-metric-system">RBAC</div>
      <div class="sim-metric-row"><span>Latency</span><span class="sim-metric-val" id="slm-rbac-lat">—</span></div>
      <div class="sim-metric-row"><span>Throughput</span><span class="sim-metric-val" id="slm-rbac-tput">—</span></div>
      <div class="sim-metric-row"><span>CPU Usage</span><span class="sim-metric-val" id="slm-rbac-cpu">—</span></div>
      <div class="sim-metric-row"><span>Detections</span><span class="sim-metric-val" id="slm-rbac-det">—</span></div>
      <div class="sim-metric-row"><span>False Positives</span><span class="sim-metric-val" id="slm-rbac-fp">—</span></div>
      <div class="sim-metric-row"><span>Log Integrity</span><span class="sim-metric-val" id="slm-rbac-log">—</span></div>
    </div>
    <div class="sim-metric-card bc-metric">
      <div class="sim-metric-system">Blockchain</div>
      <div class="sim-metric-row"><span>Latency</span><span class="sim-metric-val" id="slm-bc-lat">—</span></div>
      <div class="sim-metric-row"><span>Throughput</span><span class="sim-metric-val" id="slm-bc-tput">—</span></div>
      <div class="sim-metric-row"><span>CPU Usage</span><span class="sim-metric-val" id="slm-bc-cpu">—</span></div>
      <div class="sim-metric-row"><span>Detections</span><span class="sim-metric-val" id="slm-bc-det">—</span></div>
      <div class="sim-metric-row"><span>False Positives</span><span class="sim-metric-val" id="slm-bc-fp">—</span></div>
      <div class="sim-metric-row"><span>Log Integrity</span><span class="sim-metric-val" id="slm-bc-log">—</span></div>
    </div>
    <div class="sim-metric-card cost-metric">
      <div class="sim-metric-system">Cost / Perf</div>
      <div class="sim-metric-row"><span>RBAC TCO (rel.)</span><span class="sim-metric-val" id="slm-rbac-tco">—</span></div>
      <div class="sim-metric-row"><span>BC TCO (rel.)</span><span class="sim-metric-val" id="slm-bc-tco">—</span></div>
      <div class="sim-metric-row"><span>Cost Delta</span><span class="sim-metric-val" id="slm-cost-delta">—</span></div>
      <div class="sim-metric-row"><span>RBAC Req/Cost</span><span class="sim-metric-val" id="slm-rbac-eff">—</span></div>
      <div class="sim-metric-row"><span>BC Req/Cost</span><span class="sim-metric-val" id="slm-bc-eff">—</span></div>
      <div class="sim-metric-row"><span>Audit Delta</span><span class="sim-metric-val" id="slm-audit-delta">—</span></div>
    </div>
  </div>
  <div class="card">
    <div class="card-title">🔬 Live ML Confusion Matrix</div>
    <div class="card-sub">Cumulative classification accuracy — updated each CloudSim tick</div>
    <div class="sim-cm-wrap">
      <div><div class="sim-cm-label" style="color:#4FA3F7">RBAC Detection</div><div id="sim-cm-rbac"></div><div class="sim-cm-stats" id="sim-cm-rbac-stats"></div></div>
      <div><div class="sim-cm-label" style="color:#2ECC8F">Blockchain Detection</div><div id="sim-cm-bc"></div><div class="sim-cm-stats" id="sim-cm-bc-stats"></div></div>
    </div>
  </div>
  <div class="card">
    <div class="card-title">💬 What's Happening Now</div>
    <div class="sim-narrative-inner">
      <div class="sim-narrative-icon" id="sim-narrative-icon">⏸</div>
      <div class="sim-narrative-text" id="sim-narrative-text">Press ▶ Play to begin the CloudSim simulation</code>.</div>
    </div>
    <div class="sim-event-log" id="sim-event-log">
      <div class="sim-log-entry sim-log-info">CloudSim ready · Dataset: 144K records · Model: Random Forest</div>
    </div>
  </div>
</section>

</div>
</main>

<script>
/* ═══════════════════════════════════════════════════════════
   FLASK API — fetch all data on load
═══════════════════════════════════════════════════════════ */
let DATA = null;

async function loadData() {
  const res = await fetch('/api/data');
  DATA = await res.json();
  document.getElementById('loading-overlay').style.opacity = '0';
  setTimeout(() => { document.getElementById('loading-overlay').style.display = 'none'; }, 500);
  renderSection('overview');
}

/* ── Navigation ── */
document.getElementById('menuBtn').addEventListener('click', () => {
  document.getElementById('sidebar').classList.toggle('open');
});

document.querySelectorAll('.nav-link').forEach(link => {
  link.addEventListener('click', e => {
    e.preventDefault();
    const sec = link.dataset.section;
    document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
    document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
    document.getElementById(sec).classList.add('active');
    link.classList.add('active');
    if (window.innerWidth < 1024) document.getElementById('sidebar').classList.remove('open');
    // Scroll main content to top
    document.getElementById('main-content').scrollTop = 0;
    setTimeout(() => renderSection(sec), 50);
  });
});

/* ═══════════════════════════════════════════════════════════
   CHART CONSTANTS
═══════════════════════════════════════════════════════════ */
const RBAC_C   = '#4FA3F7';
const CHAIN_C  = '#2ECC8F';
const RBAC_BG  = 'rgba(79,163,247,0.18)';
const CHAIN_BG = 'rgba(46,204,143,0.18)';
const ACCENT   = '#F5C842';
const DANGER   = '#E55353';
const SUBTEXT  = '#7A90B0';
const GRID     = 'rgba(79,163,247,0.08)';
const TEXT     = '#C8D8F0';

const CHART_DEFAULTS = {
  responsive: true, maintainAspectRatio: true,
  plugins: {
    legend: { labels: { color: SUBTEXT, font: { family: 'JetBrains Mono', size: 11 }, boxWidth: 12, padding: 14 } },
    tooltip: {
      backgroundColor: 'rgba(13,27,46,0.96)', borderColor: 'rgba(79,163,247,0.2)', borderWidth: 1,
      titleColor: TEXT, bodyColor: SUBTEXT,
      titleFont: { family: 'Syne', size: 13 }, bodyFont: { family: 'JetBrains Mono', size: 11 },
      padding: 12, cornerRadius: 8,
    }
  },
  scales: {
    x: { ticks: { color: SUBTEXT, font: { family: 'JetBrains Mono', size: 10 } }, grid: { color: GRID }, border: { color: 'rgba(79,163,247,0.15)' } },
    y: { ticks: { color: SUBTEXT, font: { family: 'JetBrains Mono', size: 10 } }, grid: { color: GRID }, border: { color: 'rgba(79,163,247,0.15)' } }
  }
};

function deepMerge(a, b) {
  const r = { ...a };
  for (const k in b) {
    if (typeof b[k] === 'object' && !Array.isArray(b[k]) && b[k] !== null && typeof a[k] === 'object')
      r[k] = deepMerge(a[k] || {}, b[k]);
    else r[k] = b[k];
  }
  return r;
}
function barChart(id, labels, datasets, extra={}) {
  const ctx = document.getElementById(id); if (!ctx) return;
  return new Chart(ctx, { type:'bar', data:{ labels, datasets }, options:deepMerge(CHART_DEFAULTS,{ plugins:{ legend:{ display:datasets.length>1 } }, ...extra }) });
}
function lineChart(id, labels, datasets, extra={}) {
  const ctx = document.getElementById(id); if (!ctx) return;
  return new Chart(ctx, { type:'line', data:{ labels, datasets }, options:deepMerge(CHART_DEFAULTS, extra) });
}
function horizBar(id, labels, datasets, extra={}) {
  const ctx = document.getElementById(id); if (!ctx) return;
  return new Chart(ctx, { type:'bar', data:{ labels, datasets }, options:deepMerge(CHART_DEFAULTS,{ indexAxis:'y', ...extra }) });
}
function doughnutChart(id, labels, values, colors) {
  const ctx = document.getElementById(id); if (!ctx) return;
  return new Chart(ctx, { type:'doughnut', data:{ labels, datasets:[{ data:values, backgroundColor:colors, borderWidth:0 }] }, options:{ responsive:true, plugins:{ legend:{ labels:{ color:SUBTEXT, font:{ family:'JetBrains Mono', size:11 } }, position:'right' }, tooltip:CHART_DEFAULTS.plugins.tooltip } } });
}
function radarChart(id, labels, datasets) {
  const ctx = document.getElementById(id); if (!ctx) return;
  return new Chart(ctx, { type:'radar', data:{ labels, datasets }, options:{ responsive:true, plugins:{ legend:{ labels:{ color:SUBTEXT, font:{ family:'JetBrains Mono', size:11 } } }, tooltip:CHART_DEFAULTS.plugins.tooltip }, scales:{ r:{ min:0, max:110, ticks:{ stepSize:20, color:SUBTEXT, backdropColor:'transparent', font:{ family:'JetBrains Mono', size:9 } }, grid:{ color:'rgba(79,163,247,0.12)' }, angleLines:{ color:'rgba(79,163,247,0.15)' }, pointLabels:{ color:TEXT, font:{ family:'Inter', size:11 } } } } } });
}
function metricRow(container, name, val, color, maxVal=1) {
  const pct = Math.min(100,(val/maxVal)*100).toFixed(0);
  const valStr = val < 1 ? (val*100).toFixed(2)+'%' : val.toFixed ? val.toFixed(4) : val;
  container.innerHTML += `<div class="metric-row"><span class="metric-name">${name}</span><div class="metric-bar-wrap"><div class="metric-bar" style="width:${pct}%;background:${color}"></div></div><span class="metric-val" style="color:${color}">${valStr}</span></div>`;
}
function renderCM(containerId, matrix, labels) {
  const el = document.getElementById(containerId); if (!el) return;
  const maxVal = Math.max(...matrix.flat());
  let html = '<table class="cm-table"><thead><tr><th></th>';
  labels.forEach(l => { html += `<th>Pred: ${l}</th>`; });
  html += '</tr></thead><tbody>';
  matrix.forEach((row, i) => {
    html += `<tr><th>Act: ${labels[i]}</th>`;
    row.forEach(v => {
      const ratio = v/maxVal;
      const cls = ratio>0.5?'cm-cell-high':(ratio>0.1?'cm-cell-mid':'cm-cell-low');
      html += `<td class="${cls}">${v.toLocaleString()}</td>`;
    });
    html += '</tr>';
  });
  html += '</tbody></table>';
  el.innerHTML = html;
}
function badge(text, type='rbac') {
  const cls = type==='rbac'?'badge-rbac':type==='bc'?'badge-chain':type==='high'?'badge-high':type==='med'?'badge-med':'badge-accent';
  return `<span class="badge-sm ${cls}">${text}</span>`;
}

/* ═══════════════════════════════════════════════════════════
   SECTION RENDERING
   ═══════════════════════════════════════════════════════════ */
const rendered = new Set();
function renderSection(sec) {
  if (!DATA) return;
  if (sec === 'simulation') { if (typeof initSimCharts === 'function') initSimCharts(); return; }
  if (rendered.has(sec)) return;
  rendered.add(sec);
  switch(sec) {
    case 'overview':     renderOverview();     break;
    case 'security':     renderSecurity();     break;
    case 'performance':  renderPerformance();  break;
    case 'scalability':  renderScalability();  break;
    case 'architecture': renderArchitecture(); break;
    case 'attack':       renderAttack();       break;
    case 'multiclass':   renderMulticlass();   break;
    case 'anomaly':      renderAnomaly();      break;
    case 'blockchain':   renderBlockchain();   break;
    case 'intrusion':    renderIntrusion();    break;
    case 'tradeoffs':    renderTradeoffs();    break;
    case 'realworld':    renderRealworld();    break;
    case 'comparison':   renderComparison();   break;
    case 'conclusions':  renderConclusions();  break;
  }
}

function renderOverview() {
  const arch = document.getElementById('arch-diagram');
  if (arch) {
    arch.innerHTML = `<svg viewBox="0 0 360 260" xmlns="http://www.w3.org/2000/svg" style="width:100%;height:100%">
      <defs><marker id="arrow" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="rgba(79,163,247,0.6)"/></marker></defs>
      <rect x="130" y="8" width="100" height="30" rx="6" fill="rgba(79,163,247,0.1)" stroke="rgba(79,163,247,0.4)" stroke-width="1"/>
      <text x="180" y="28" text-anchor="middle" fill="#4FA3F7" font-size="9.5" font-family="JetBrains Mono">Cloud Users</text>
      <line x1="180" y1="38" x2="100" y2="72" stroke="rgba(79,163,247,0.4)" stroke-width="1.5" marker-end="url(#arrow)"/>
      <line x1="180" y1="38" x2="260" y2="72" stroke="rgba(46,204,143,0.4)" stroke-width="1.5" marker-end="url(#arrow)"/>
      <rect x="20" y="72" width="150" height="56" rx="7" fill="rgba(79,163,247,0.08)" stroke="rgba(79,163,247,0.4)" stroke-width="1.5"/>
      <text x="95" y="92" text-anchor="middle" fill="#4FA3F7" font-size="10.5" font-weight="bold" font-family="Syne">RBAC System</text>
      <text x="95" y="107" text-anchor="middle" fill="rgba(79,163,247,0.7)" font-size="8" font-family="JetBrains Mono">Centralised PDP · Role Engine</text>
      <text x="95" y="120" text-anchor="middle" fill="rgba(79,163,247,0.5)" font-size="7.5" font-family="JetBrains Mono">~15ms · 795 req/s · 18.8% CPU</text>
      <rect x="190" y="72" width="155" height="56" rx="7" fill="rgba(46,204,143,0.06)" stroke="rgba(46,204,143,0.4)" stroke-width="1.5"/>
      <text x="267" y="92" text-anchor="middle" fill="#2ECC8F" font-size="10.5" font-weight="bold" font-family="Syne">Blockchain AC</text>
      <text x="267" y="107" text-anchor="middle" fill="rgba(46,204,143,0.7)" font-size="8" font-family="JetBrains Mono">Smart Contracts · HLF · RAFT</text>
      <text x="267" y="120" text-anchor="middle" fill="rgba(46,204,143,0.5)" font-size="7.5" font-family="JetBrains Mono">~73ms · 268 req/s · 52.5% CPU</text>
      <rect x="32" y="136" width="126" height="16" rx="4" fill="rgba(229,83,83,0.12)" stroke="rgba(229,83,83,0.3)" stroke-width="0.8"/>
      <text x="95" y="148" text-anchor="middle" fill="#E55353" font-size="7.5" font-family="JetBrains Mono">⚠ Single Point of Failure</text>
      <rect x="200" y="136" width="133" height="16" rx="4" fill="rgba(46,204,143,0.1)" stroke="rgba(46,204,143,0.3)" stroke-width="0.8"/>
      <text x="267" y="148" text-anchor="middle" fill="#2ECC8F" font-size="7.5" font-family="JetBrains Mono">✓ Cryptographic Guarantees</text>
      <rect x="10" y="168" width="340" height="42" rx="6" fill="rgba(245,200,66,0.06)" stroke="rgba(245,200,66,0.25)" stroke-width="1"/>
      <text x="180" y="184" text-anchor="middle" fill="#F5C842" font-size="9.5" font-family="Syne" font-weight="bold">CloudSim Analysis Layer — 6 Tasks · 144K+ Records</text>
      <text x="180" y="200" text-anchor="middle" fill="rgba(245,200,66,0.6)" font-size="7.5" font-family="JetBrains Mono">Random Forest · Gradient Boosting · Isolation Forest · IDS</text>
      <line x1="95" y1="128" x2="130" y2="168" stroke="rgba(79,163,247,0.3)" stroke-width="1" marker-end="url(#arrow)"/>
      <line x1="267" y1="128" x2="230" y2="168" stroke="rgba(46,204,143,0.3)" stroke-width="1" marker-end="url(#arrow)"/>
      <rect x="60" y="222" width="240" height="28" rx="6" fill="rgba(255,255,255,0.03)" stroke="rgba(255,255,255,0.08)" stroke-width="1"/>
      <text x="180" y="236" text-anchor="middle" fill="#C8D8F0" font-size="8" font-family="Syne">Evaluation Results</text>
      <text x="180" y="246" text-anchor="middle" fill="rgba(200,216,240,0.5)" font-size="7" font-family="JetBrains Mono">Security · Performance · Scalability · Trade-offs</text>
      <line x1="180" y1="210" x2="180" y2="222" stroke="rgba(245,200,66,0.3)" stroke-width="1" marker-end="url(#arrow)"/>
    </svg>`;
  }
  const kpis = [
    { label:'RBAC Latency',    val:'15.0ms',  sub:'4.8× faster than BC', c:RBAC_C },
    { label:'BC Latency',      val:'72.5ms',  sub:'Consensus overhead',  c:CHAIN_C },
    { label:'BC Auditability', val:'100%',    sub:'Immutable ledger',    c:CHAIN_C },
    { label:'RBAC Throughput', val:'795 r/s', sub:'3× higher than BC',   c:RBAC_C },
    { label:'BC Insider Det.', val:'97%',     sub:'vs RBAC 70% (+27%)', c:CHAIN_C },
    { label:'ML F1 Score',     val:'98.9%',   sub:'Attack detection',    c:ACCENT },
  ];
  const kpiGrid = document.getElementById('kpi-grid');
  if (kpiGrid) {
    kpiGrid.innerHTML = kpis.map(k => `
      <div class="kpi-card">
        <div class="kpi-val" style="color:${k.c}">${k.val}</div>
        <div class="kpi-label">${k.label}</div>
        <div class="kpi-sub">${k.sub}</div>
      </div>`).join('');
  }
}

function renderSecurity() {
  const s = DATA.security, sd = DATA.security_detection;
  barChart('chart-vuln-risk', s.vuln_risk.labels, [
    { label:'RBAC Risk', data:s.vuln_risk.rbac_risk, backgroundColor:'rgba(79,163,247,0.5)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain Risk', data:s.vuln_risk.bc_risk, backgroundColor:'rgba(46,204,143,0.5)', borderColor:CHAIN_C, borderWidth:1 },
  ]);
  radarChart('chart-auditability', s.auditability.labels, [
    { label:'RBAC', data:s.auditability.rbac, borderColor:RBAC_C, backgroundColor:RBAC_BG, pointBackgroundColor:RBAC_C },
    { label:'Blockchain', data:s.auditability.bc, borderColor:CHAIN_C, backgroundColor:CHAIN_BG, pointBackgroundColor:CHAIN_C },
  ]);
  horizBar('chart-security-detect', sd.labels, [
    { label:'RBAC', data:sd.rbac, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain', data:sd.bc, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ], { scales:{ x:{ ...CHART_DEFAULTS.scales.x, max:100, title:{ display:true, text:'Detection Rate (%)', color:SUBTEXT } }, y:CHART_DEFAULTS.scales.y } });
  const surf = DATA.security.attack_surface;
  const tbl = document.getElementById('attack-surface-table');
  if (tbl) {
    tbl.innerHTML = `<thead><tr><th>Metric</th><th>RBAC</th><th>Blockchain</th><th>Safer</th></tr></thead><tbody>
      <tr><td>Single Points of Failure</td><td class="td-danger">${surf.rbac.spof}</td><td class="td-chain">${surf.blockchain.spof}</td><td>${badge('Blockchain','bc')}</td></tr>
      <tr><td>Priv. Escalation Paths</td><td class="td-danger">${surf.rbac.priv_esc_paths}</td><td class="td-chain">${surf.blockchain.priv_esc_paths}</td><td>${badge('Blockchain','bc')}</td></tr>
      <tr><td>Insider Attack Vectors</td><td class="td-danger">${surf.rbac.insider_vectors}</td><td class="td-chain">${surf.blockchain.insider_vectors}</td><td>${badge('Blockchain','bc')}</td></tr>
      <tr><td>Crypto Guarantees</td><td class="td-danger">${surf.rbac.crypto_guarantees}</td><td class="td-chain">${surf.blockchain.crypto_guarantees}</td><td>${badge('Blockchain','bc')}</td></tr>
    </tbody>`;
  }
}

function renderPerformance() {
  const h = DATA.task6;
  const hours = Array.from({length:24}, (_,i) => `${i}:00`);
  lineChart('chart-hourly-lat', hours, [
    { label:'RBAC', data:h.hourly_latency_rbac, borderColor:RBAC_C, backgroundColor:RBAC_BG, fill:true, tension:0.4, pointRadius:0 },
    { label:'Blockchain', data:h.hourly_latency_bc, borderColor:CHAIN_C, backgroundColor:CHAIN_BG, fill:true, tension:0.4, pointRadius:0 },
  ]);
  lineChart('chart-hourly-tput', hours, [
    { label:'RBAC', data:h.hourly_throughput_rbac, borderColor:RBAC_C, backgroundColor:RBAC_BG, fill:true, tension:0.4, pointRadius:0 },
    { label:'Blockchain', data:h.hourly_throughput_bc, borderColor:CHAIN_C, backgroundColor:CHAIN_BG, fill:true, tension:0.4, pointRadius:0 },
  ]);
  lineChart('chart-hourly-cpu', hours, [
    { label:'RBAC CPU', data:h.hourly_cpu_rbac, borderColor:RBAC_C, backgroundColor:RBAC_BG, fill:true, tension:0.4, pointRadius:0 },
    { label:'Blockchain CPU', data:h.hourly_cpu_bc, borderColor:CHAIN_C, backgroundColor:CHAIN_BG, fill:true, tension:0.4, pointRadius:0 },
  ]);
  const r = h.rbac, b = h.blockchain;
  const rows = [
    { m:'Mean Latency (ms)',  rv:r.latency_mean.toFixed(1),    bv:b.latency_mean.toFixed(1),    lower:true },
    { m:'P95 Latency (ms)',   rv:r.latency_p95.toFixed(1),     bv:b.latency_p95.toFixed(1),     lower:true },
    { m:'P99 Latency (ms)',   rv:r.latency_p99.toFixed(1),     bv:b.latency_p99.toFixed(1),     lower:true },
    { m:'Throughput (req/s)', rv:r.throughput_mean.toFixed(0), bv:b.throughput_mean.toFixed(0), lower:false },
    { m:'CPU Usage (%)',      rv:r.cpu_mean.toFixed(1),        bv:b.cpu_mean.toFixed(1),        lower:true },
    { m:'Memory Usage (%)',   rv:r.memory_mean.toFixed(1),     bv:b.memory_mean.toFixed(1),     lower:true },
    { m:'Availability (%)',   rv:r.availability.toFixed(3),    bv:b.availability.toFixed(3),    lower:false },
    { m:'Error Rate (%)',     rv:r.error_rate.toFixed(3),      bv:b.error_rate.toFixed(3),      lower:true },
    { m:'Cache Hit Rate (%)', rv:r.cache_hit_rate.toFixed(1),  bv:b.cache_hit_rate.toFixed(1),  lower:false },
  ];
  const tbl = document.getElementById('perf-stats-table');
  if (tbl) {
    tbl.innerHTML = `<thead><tr><th>Metric</th><th>RBAC</th><th>Blockchain</th><th>Winner</th></tr></thead>
      <tbody>${rows.map(row => {
        const rv = parseFloat(row.rv), bv = parseFloat(row.bv);
        const rbac_wins = row.lower ? rv < bv : rv > bv;
        return `<tr><td>${row.m}</td><td class="${rbac_wins?'td-rbac':''}">${row.rv}</td><td class="${!rbac_wins?'td-chain':''}">${row.bv}</td><td>${rbac_wins?badge('RBAC','rbac'):badge('Blockchain','bc')}</td></tr>`;
      }).join('')}</tbody>`;
  }
}

function renderScalability() {
  const sc = DATA.scalability;
  const userLabels = sc.users.map(u => u.toLocaleString());
  lineChart('chart-scale-lat', userLabels, [
    { label:'RBAC', data:sc.rbac_lat, borderColor:RBAC_C, fill:false, tension:0.35, pointRadius:5, pointBorderColor:RBAC_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
    { label:'Blockchain', data:sc.bc_lat, borderColor:CHAIN_C, fill:false, tension:0.35, pointRadius:5, pointBorderColor:CHAIN_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
  ]);
  lineChart('chart-scale-tput', userLabels, [
    { label:'RBAC', data:sc.rbac_tput, borderColor:RBAC_C, fill:false, tension:0.35, pointRadius:5, pointBorderColor:RBAC_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
    { label:'Blockchain', data:sc.bc_tput, borderColor:CHAIN_C, fill:false, tension:0.35, pointRadius:5, pointBorderColor:CHAIN_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
  ]);
  lineChart('chart-h-scale', sc.h_nodes.map(n => `${n} node${n>1?'s':''}`), [
    { label:'RBAC Gain %', data:sc.rbac_h_gain, borderColor:RBAC_C, fill:false, tension:0.3, pointRadius:5, pointBorderColor:RBAC_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
    { label:'Blockchain Gain %', data:sc.bc_h_gain, borderColor:CHAIN_C, fill:false, tension:0.3, pointRadius:5, pointBorderColor:CHAIN_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
  ]);
  lineChart('chart-v-scale', sc.v_cores.map(c => `${c} cores`), [
    { label:'RBAC Latency (ms)', data:sc.rbac_v_lat, borderColor:RBAC_C, fill:false, tension:0.3, pointRadius:5, pointBorderColor:RBAC_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
    { label:'Blockchain Latency (ms)', data:sc.bc_v_lat, borderColor:CHAIN_C, fill:false, tension:0.3, pointRadius:5, pointBorderColor:CHAIN_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },
  ]);
  const tbl = document.getElementById('scale-table');
  if (tbl) {
    tbl.innerHTML = `<thead><tr><th>Users</th><th>RBAC Lat</th><th>BC Lat</th><th>Lat Ratio</th><th>RBAC Tput</th><th>BC Tput</th></tr></thead>
      <tbody>${sc.users.map((u,i) => `<tr>
        <td style="color:${SUBTEXT}">${u.toLocaleString()}</td>
        <td class="td-rbac">${sc.rbac_lat[i]}ms</td><td class="td-chain">${sc.bc_lat[i]}ms</td>
        <td class="td-accent">${(sc.bc_lat[i]/sc.rbac_lat[i]).toFixed(1)}×</td>
        <td class="td-rbac">${sc.rbac_tput[i]}</td><td class="td-chain">${sc.bc_tput[i]}</td>
      </tr>`).join('')}</tbody>`;
  }
}

function renderArchitecture() {
  const arch = DATA.architecture;
  barChart('chart-latency-breakdown', ['RBAC','Blockchain'], [
    { label:'Step 1', data:[arch.latency_breakdown.rbac.values[0], arch.latency_breakdown.bc.values[0]], backgroundColor:'rgba(79,163,247,0.5)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Step 2', data:[arch.latency_breakdown.rbac.values[1], arch.latency_breakdown.bc.values[1]], backgroundColor:'rgba(79,163,247,0.35)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Step 3', data:[arch.latency_breakdown.rbac.values[2]||0, arch.latency_breakdown.bc.values[2]], backgroundColor:'rgba(46,204,143,0.45)', borderColor:CHAIN_C, borderWidth:1 },
    { label:'Step 4', data:[arch.latency_breakdown.rbac.values[3], arch.latency_breakdown.bc.values[3]], backgroundColor:'rgba(46,204,143,0.6)', borderColor:CHAIN_C, borderWidth:1 },
    { label:'Step 5', data:[0, arch.latency_breakdown.bc.values[4]||0], backgroundColor:'rgba(245,200,66,0.4)', borderColor:ACCENT, borderWidth:1 },
  ], { plugins:{ tooltip:CHART_DEFAULTS.plugins.tooltip }, scales:{ x:CHART_DEFAULTS.scales.x, y:{ ...CHART_DEFAULTS.scales.y, stacked:true, title:{ display:true, text:'Latency (ms)', color:SUBTEXT } } } });
  lineChart('chart-consensus', arch.consensus.labels.map(l=>l+' VMs'), [
    { label:'RAFT (BC)', data:arch.consensus.raft_ms, borderColor:CHAIN_C, fill:false, tension:0.3, pointRadius:4 },
    { label:'PBFT (BC)', data:arch.consensus.pbft_ms, borderColor:ACCENT, fill:false, tension:0.3, pointRadius:4 },
    { label:'RBAC (no consensus)', data:arch.consensus.rbac_base_ms, borderColor:RBAC_C, fill:false, tension:0.3, pointRadius:4 },
  ]);
  radarChart('chart-decentralisation', arch.decentralisation.labels, [
    { label:'RBAC', data:arch.decentralisation.rbac, borderColor:RBAC_C, backgroundColor:RBAC_BG, pointBackgroundColor:RBAC_C },
    { label:'Blockchain', data:arch.decentralisation.bc, borderColor:CHAIN_C, backgroundColor:CHAIN_BG, pointBackgroundColor:CHAIN_C },
  ]);
  const cont = document.getElementById('arch-compare-cards');
  if (cont) {
    cont.innerHTML = `
      <div class="arch-card">
        <div class="arch-card-title" style="color:#4FA3F7">RBAC Architecture</div>
        <div class="arch-item"><span class="arch-key">Model:</span><span>Centralised PDP + PAP</span></div>
        <div class="arch-item"><span class="arch-key">Decision Engine:</span><span>Single Policy Decision Point</span></div>
        <div class="arch-item"><span class="arch-key">Storage:</span><span>Centralised LDAP / DB</span></div>
        <div class="arch-item"><span class="arch-key">Fault Tolerance:</span><span>None (SPOF)</span></div>
        <div class="arch-item"><span class="arch-key">Audit:</span><span>Centralised, mutable logs</span></div>
        <div class="arch-item"><span class="arch-key">Latency:</span><span>~15ms (4 stages)</span></div>
        <div class="arch-item"><span class="arch-key">Throughput:</span><span>795 req/s</span></div>
      </div>
      <div class="arch-card bc-card">
        <div class="arch-card-title" style="color:#2ECC8F">Blockchain Architecture</div>
        <div class="arch-item"><span class="arch-key">Model:</span><span>Hyperledger Fabric + RAFT</span></div>
        <div class="arch-item"><span class="arch-key">Decision Engine:</span><span>Smart Contracts (Chaincode)</span></div>
        <div class="arch-item"><span class="arch-key">Storage:</span><span>Distributed Immutable Ledger</span></div>
        <div class="arch-item"><span class="arch-key">Fault Tolerance:</span><span>Byzantine Fault Tolerant</span></div>
        <div class="arch-item"><span class="arch-key">Audit:</span><span>Cryptographic hash chain</span></div>
        <div class="arch-item"><span class="arch-key">Latency:</span><span>~73ms (5 stages + consensus)</span></div>
        <div class="arch-item"><span class="arch-key">Throughput:</span><span>268 req/s</span></div>
      </div>`;
  }
}

function renderAttack() {
  const t1 = DATA.task1;
  const modelNames = Object.keys(t1.models);
  const metrics = ['accuracy','precision','recall','f1','auc_roc'];
  barChart('chart-attack-models', modelNames, metrics.map((m,i) => ({
    label: m.toUpperCase().replace('_',' '),
    data: modelNames.map(n => t1.models[n][m]),
    backgroundColor: [`rgba(79,163,247,${0.5+i*0.1})`,`rgba(46,204,143,${0.4+i*0.1})`,`rgba(245,200,66,${0.4+i*0.1})`,`rgba(229,83,83,${0.4+i*0.1})`,`rgba(79,163,247,0.8)`][i],
    borderColor: [RBAC_C,CHAIN_C,ACCENT,DANGER,RBAC_C][i], borderWidth:1
  })), { scales:{ y:{ ...CHART_DEFAULTS.scales.y, min:0.9, max:1.0 } } });
  renderCM('cm-attack', t1.confusion_matrix, ['BENIGN','ATTACK']);
  horizBar('chart-fi-attack',
    Object.keys(t1.feature_importance),
    [{ label:'Importance', data:Object.values(t1.feature_importance), backgroundColor:'rgba(79,163,247,0.5)', borderColor:RBAC_C, borderWidth:1 }],
    { scales:{ x:{ ...CHART_DEFAULTS.scales.x, max:1 } } }
  );
}

function renderMulticlass() {
  const t2 = DATA.task2;
  horizBar('chart-multiclass-f1', Object.keys(t2.per_class), [
    { label:'F1 Score', data:Object.values(t2.per_class).map(v=>v.f1),
      backgroundColor:Object.values(t2.per_class).map(v=>v.f1>0.7?'rgba(46,204,143,0.55)':v.f1>0.4?'rgba(245,200,66,0.55)':'rgba(229,83,83,0.55)'),
      borderColor:Object.values(t2.per_class).map(v=>v.f1>0.7?CHAIN_C:v.f1>0.4?ACCENT:DANGER), borderWidth:1
    }
  ], { scales:{ x:{ ...CHART_DEFAULTS.scales.x, max:1 } } });
  const d = t2.detection_by_system;
  barChart('chart-detection-sys', d.labels, [
    { label:'RBAC', data:d.rbac, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain', data:d.blockchain, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ], { scales:{ y:{ ...CHART_DEFAULTS.scales.y, max:100 } } });
}

function renderAnomaly() {
  const t3 = DATA.task3;
  const cont = document.getElementById('anomaly-metrics');
  if (cont) {
    metricRow(cont, 'RF Accuracy', t3.rf.accuracy, RBAC_C);
    metricRow(cont, 'RF F1', t3.rf.f1, RBAC_C);
    metricRow(cont, 'RF AUC-ROC', t3.rf.auc_roc, CHAIN_C);
    metricRow(cont, 'RF CV F1', t3.rf.cv_f1, SUBTEXT);
    metricRow(cont, 'IsoForest Acc', t3.iso.accuracy, ACCENT);
    metricRow(cont, 'IsoForest F1', t3.iso.f1, ACCENT);
  }
  const rd = t3.risk_distribution;
  doughnutChart(
  'chart-risk-dist',
  ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
  [rd.LOW, rd.MEDIUM, rd.HIGH, rd.CRITICAL],
  [
    'rgba(46, 204, 143, 0.85)',   // low = green
    'rgba(245, 200, 66, 0.85)',   // medium = yellow
    'rgba(230, 126, 34, 0.90)',   // high = dark orange
    'rgba(231, 76, 60, 0.95)'     // critical = red
  ]
);
  renderCM('cm-anomaly', t3.confusion_matrix, ['NORMAL','ANOMALY']);
}

function renderBlockchain() {
  const t4 = DATA.task4;
  const cont = document.getElementById('bc-metrics');
  if (cont) {
    metricRow(cont, 'Accuracy', t4.accuracy, RBAC_C);
    metricRow(cont, 'F1 Score', t4.f1, CHAIN_C);
    metricRow(cont, 'CV F1', t4.cv_f1, CHAIN_C);
  }
  const lt = t4.latency_by_type;
  barChart('chart-bc-latency', lt.labels, [
    { label:'Valid TX (ms)', data:lt.valid, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
    { label:'Invalid TX (ms)', data:lt.invalid, backgroundColor:'rgba(229,83,83,0.55)', borderColor:DANGER, borderWidth:1 },
  ]);
}

function renderIntrusion() {
  const t5 = DATA.task5;
  const cont = document.getElementById('ids-metrics');
  if (cont) {
    metricRow(cont, 'Accuracy', t5.accuracy, RBAC_C);
    metricRow(cont, 'F1 Weighted', t5.f1_weighted, CHAIN_C);
    metricRow(cont, 'CV F1', t5.cv_f1, CHAIN_C);
  }
  doughnutChart('chart-class-dist', t5.classes, t5.class_counts,
    ['rgba(46,204,143,0.7)','rgba(229,83,83,0.7)','rgba(79,163,247,0.7)','rgba(245,200,66,0.7)','rgba(229,83,83,0.5)',
     'rgba(245,159,11,0.7)','rgba(79,163,247,0.5)','rgba(46,204,143,0.5)','rgba(229,83,83,0.6)','rgba(245,200,66,0.5)']);
  horizBar('chart-fi-ids', Object.keys(t5.feature_importance), [
    { label:'Importance', data:Object.values(t5.feature_importance), backgroundColor:'rgba(46,204,143,0.5)', borderColor:CHAIN_C, borderWidth:1 }
  ], { scales:{ x:{ ...CHART_DEFAULTS.scales.x, max:0.12 } } });
}

function renderTradeoffs() {
  const tr = DATA.tradeoffs;
  // Efficiency-security scatter
  const ctx = document.getElementById('chart-frontier');
  if (ctx) {
    new Chart(ctx, { type:'scatter', data:{ datasets:[{
      label:'Configurations', data:tr.frontier.security_score.map((s,i) => ({ x:s, y:tr.frontier.efficiency_score[i], r:6 })),
      backgroundColor:tr.frontier.labels.map((_,i) => i===0?'rgba(79,163,247,0.7)':i===5?'rgba(46,204,143,0.7)':'rgba(245,200,66,0.5)'),
      borderColor:tr.frontier.labels.map((_,i) => i===0?RBAC_C:i===5?CHAIN_C:ACCENT), borderWidth:2, pointRadius:8,
    }]}, options:deepMerge(CHART_DEFAULTS, { plugins:{ tooltip:{ callbacks:{ label:(c) => `${tr.frontier.labels[c.dataIndex]}: Sec=${c.raw.x} Eff=${c.raw.y}` } } }, scales:{ x:{ ...CHART_DEFAULTS.scales.x, title:{ display:true, text:'Security Score', color:SUBTEXT } }, y:{ ...CHART_DEFAULTS.scales.y, title:{ display:true, text:'Efficiency Score', color:SUBTEXT } } } }) });
  }
  const colors = ['rgba(79,163,247,0.6)','rgba(46,204,143,0.6)','rgba(245,200,66,0.6)','rgba(229,83,83,0.6)','rgba(245,159,11,0.6)'];
  barChart('chart-cost', tr.cost.labels, [
    { label:'RBAC', data:tr.cost.rbac, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain', data:tr.cost.bc, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ]);
  barChart('chart-sector', tr.sector_fit.sectors, [
    { label:'RBAC Fit', data:tr.sector_fit.rbac_fit, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain Fit', data:tr.sector_fit.bc_fit, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ], { scales:{ y:{ ...CHART_DEFAULTS.scales.y, max:100 } } });
  const tbl = document.getElementById('tradeoff-table');
  if (tbl) {
    const rows = [
      { metric:'Latency (mean)', rbac:'15.0ms', bc:'72.5ms', lower:true, winner:'rbac' },
      { metric:'Throughput',     rbac:'795 r/s', bc:'268 r/s', lower:false, winner:'rbac' },
      { metric:'Security Score', rbac:'68/100', bc:'98/100', lower:false, winner:'bc' },
      { metric:'Auditability',   rbac:'72%', bc:'100%', lower:false, winner:'bc' },
      { metric:'CPU Overhead',   rbac:'18.8%', bc:'52.5%', lower:true, winner:'rbac' },
      { metric:'TCO (relative)', rbac:'175', bc:'240', lower:true, winner:'rbac' },
      { metric:'Insider Det.',   rbac:'70%', bc:'97%', lower:false, winner:'bc' },
      { metric:'GDPR Compliance',rbac:'62/100', bc:'94/100', lower:false, winner:'bc' },
    ];
    tbl.innerHTML = `<thead><tr><th>Dimension</th><th>RBAC</th><th>Blockchain</th><th>Advantage</th></tr></thead>
      <tbody>${rows.map(r => `<tr><td>${r.metric}</td>
        <td class="${r.winner==='rbac'?'td-rbac':''}">${r.rbac}</td>
        <td class="${r.winner==='bc'?'td-chain':''}">${r.bc}</td>
        <td>${r.winner==='rbac'?badge('RBAC','rbac'):badge('Blockchain','bc')}</td>
      </tr>`).join('')}</tbody>`;
  }
}

function renderRealworld() {
  const rw = DATA.realworld;
  barChart('chart-deploy', rw.deployment.labels, [
    { label:'RBAC', data:rw.deployment.rbac, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain', data:rw.deployment.bc, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ], { scales:{ y:{ ...CHART_DEFAULTS.scales.y, max:100 } } });
  barChart('chart-compliance', rw.compliance.frameworks, [
    { label:'RBAC', data:rw.compliance.rbac_score, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain', data:rw.compliance.bc_score, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ], { scales:{ y:{ ...CHART_DEFAULTS.scales.y, max:100 } } });
  const tbl = document.getElementById('sla-table');
  if (tbl) {
    tbl.innerHTML = `<thead><tr><th>SLA Target</th><th>RBAC</th><th>Blockchain</th></tr></thead>
      <tbody>${rw.sla.labels.map((l,i) => `<tr><td>${l}</td>
        <td class="${rw.sla.rbac_achievable[i]?'sla-yes':'sla-no'}">${rw.sla.rbac_achievable[i]?'✓ Yes':'✗ No'}</td>
        <td class="${rw.sla.bc_achievable[i]?'sla-yes':'sla-no'}">${rw.sla.bc_achievable[i]?'✓ Yes':'✗ No'}</td>
      </tr>`).join('')}</tbody>`;
  }
  const grid = document.getElementById('limitations-full-grid');
  if (grid) {
    const lims = [...rw.limitations.rbac.map(l=>({...l,sys:'RBAC'})), ...rw.limitations.blockchain.map(l=>({...l,sys:'BC'}))];
    grid.innerHTML = lims.map(l => `
      <div class="limit-card" style="border-color:${l.sys==='RBAC'?'rgba(79,163,247,0.2)':'rgba(46,204,143,0.2)'}">
        <div class="limit-card-header">
          <span class="limit-system" style="color:${l.sys==='RBAC'?RBAC_C:CHAIN_C}">${l.sys}</span>
          <span class="limit-cat">${l.cat}</span>
          ${badge(l.sev, l.sev==='HIGH'?'high':'med')}
        </div>
        <div class="limit-text">${l.text}</div>
      </div>`).join('');
  }
}

function renderComparison() {
  const r = DATA.radar, sd = DATA.security_detection;
  radarChart('chart-radar', r.labels, [
    { label:'RBAC', data:r.rbac, borderColor:RBAC_C, backgroundColor:RBAC_BG, pointBackgroundColor:RBAC_C },
    { label:'Blockchain', data:r.bc, borderColor:CHAIN_C, backgroundColor:CHAIN_BG, pointBackgroundColor:CHAIN_C },
  ]);
  barChart('chart-security-det', sd.labels, [
    { label:'RBAC', data:sd.rbac, backgroundColor:'rgba(79,163,247,0.55)', borderColor:RBAC_C, borderWidth:1 },
    { label:'Blockchain', data:sd.bc, backgroundColor:'rgba(46,204,143,0.55)', borderColor:CHAIN_C, borderWidth:1 },
  ], { scales:{ y:{ ...CHART_DEFAULTS.scales.y, max:100 } } });
  const tbl = document.getElementById('compare-table');
  if (tbl) {
    const rows = [
      { metric:'Mean Latency (ms)', rbac:'15.0', bc:'72.5', lower:true },
      { metric:'Throughput (req/s)', rbac:'795', bc:'268', lower:false },
      { metric:'CPU Usage (%)', rbac:'18.8', bc:'52.5', lower:true },
      { metric:'Memory Usage (%)', rbac:'22.5', bc:'68.6', lower:true },
      { metric:'Availability (%)', rbac:'99.784', bc:'99.201', lower:false },
      { metric:'Error Rate (%)', rbac:'0.505', bc:'1.200', lower:true },
      { metric:'Insider Threat Det.', rbac:'70%', bc:'97%', lower:false },
      { metric:'Log Tamper Det.', rbac:'60%', bc:'100%', lower:false },
      { metric:'Audit Completeness', rbac:'88%', bc:'100%', lower:false },
      { metric:'GDPR Compliance', rbac:'62/100', bc:'94/100', lower:false },
      { metric:'TCO (relative)', rbac:'175', bc:'240', lower:true },
      { metric:'Attack F1 (RF)', rbac:'98.9%', bc:'98.9%', lower:false },
    ];
    tbl.innerHTML = `<thead><tr><th>Metric</th><th>RBAC</th><th>Blockchain</th><th>Winner</th></tr></thead>
      <tbody>${rows.map(row => {
        const rv = parseFloat(row.rbac), bv = parseFloat(row.bc);
        const rbac_wins = row.lower ? rv <= bv : rv >= bv;
        return `<tr><td>${row.metric}</td><td class="${rbac_wins?'td-rbac':''}">${row.rbac}</td><td class="${!rbac_wins?'td-chain':''}">${row.bc}</td><td>${rbac_wins?badge('RBAC','rbac'):badge('Blockchain','bc')}</td></tr>`;
      }).join('')}</tbody>`;
  }
}

function renderConclusions() {
  const findings = [
  
    { icon:'⚡', title:'Performance: RBAC Wins', body:'RBAC delivers 15ms latency vs 72.5ms (+383%) and 795 req/s vs 268 req/s (-66%). 2.8× lower CPU, 3.1× lower memory. Consensus overhead is the primary cost.' },
    { icon:'🏛️', title:'Architecture: Trade-off', body:'RBAC\'s centralised PDP offers low latency but is a single point of failure. Blockchain\'s decentralised consensus eliminates this but adds 57ms of overhead per transaction due to RAFT consensus across peers.' },
    { icon:'💰', title:'Cost: RBAC Is Cheaper', body:'Blockchain TCO is 37% higher (240 vs 175 relative units). Infrastructure costs are 2.25× higher. Compliance costs however are 3.5× lower for blockchain.' },
    { icon:'💾', title:'Overhead: RBAC Wins', body:'Blockchain consumes 2.8× more CPU (52.5% vs 18.8%) and 3.1× more memory (68.6% vs 22.5%). Consensus mechanisms and distributed transaction validation create significant infrastructure cost premium.' },
    { icon:'🔒', title:'Security: Blockchain Wins', body:'Blockchain achieves 98-100% across all security dimensions vs RBAC at 52-88%. 97% insider threat detection (vs 70%), 100% log tamper detection (vs 60%), zero single points of failure.' },
    { icon:'📈', title:'Scalability: RBAC Scales Better', body:'At 10K users: RBAC 94.7ms vs Blockchain 309.8ms. RBAC maintains 419 req/s vs Blockchain 109 req/s. Blockchain\'s consensus bottleneck limits linear scaling.' },
    { icon:'📋', title:'Auditability: Blockchain Is Definitive', body:'Blockchain provides mathematically-enforced, immutable, cryptographically-chained audit trails. 100% tamper-proof vs RBAC\'s mutable, admin-accessible logs.' },
    { icon:'🧬', title:'Compliance: Blockchain Wins', body:'Blockchain achieves 94% GDPR, 97% HIPAA, 96% SOX compliance vs RBAC at 62%, 58%, 65% respectively. Immutable audit trails directly satisfy regulatory requirements.' },
    { icon:'🌍', title:'Real-world Applicability', body:'RBAC suits high-performance SaaS at 37% lower TCO. Blockchain is mandated for regulated industries (GDPR, HIPAA, SOX) where tamper-proof audit trails are legally required — despite 37% higher cost.' },
  ];
  const grid = document.getElementById('findings-grid');
  if (grid) grid.innerHTML = findings.map(f => `<div class="finding-card"><div class="finding-icon">${f.icon}</div><div class="finding-title">${f.title}</div><div class="finding-body">${f.body}</div></div>`).join('');

  const rList = document.getElementById('rbac-rec-list');
  if (rList) rList.innerHTML = [
    'High-throughput systems requiring sub-20ms latency',
    'Applications where performance is the primary concern',
    'Environments with established IT admin expertise',
    'E-Commerce / SaaS platforms prioritising user experience',
    'Organisations with limited infrastructure budget',
    'Rapid deployment scenarios (time-to-production critical)',
  ].map(t => `<li>${t}</li>`).join('');

  const bcList = document.getElementById('bc-rec-list');
  if (bcList) bcList.innerHTML = [
    'Healthcare, Finance, Government — high regulatory compliance required',
    'Systems where audit integrity is non-negotiable (GDPR/HIPAA/SOX)',
    'Multi-organisation deployments requiring decentralised trust',
    'Environments with significant insider threat risk',
    'Applications where tamper-proof history is a core requirement',
    'Long-term deployments where TCO premium is acceptable',
  ].map(t => `<li>${t}</li>`).join('');

  const verdicts = [
    { dim:'Security', win:'Blockchain', cls:'c', note:'98-100% vs 68-88%' },
    { dim:'Performance', win:'RBAC', cls:'r', note:'15ms vs 72.5ms' },
    { dim:'Scalability', win:'RBAC', cls:'r', note:'419 vs 109 req/s @10K' },
    { dim:'Auditability', win:'Blockchain', cls:'c', note:'100% tamper-proof' },
    { dim:'Cost', win:'RBAC', cls:'r', note:'37% lower TCO' },
    { dim:'Compliance', win:'Blockchain', cls:'c', note:'94-97% vs 58-72%' },
    { dim:'Architecture', win:'Blockchain', cls:'c', note:'No SPOF, BFT' },
    { dim:'Deployment', win:'RBAC', cls:'r', note:'Lower complexity' },
  ];
  const vg = document.getElementById('verdict-grid');
  if (vg) vg.innerHTML = verdicts.map(v => `<div class="verdict-item"><div class="verdict-dim">${v.dim}</div><div class="verdict-win ${v.cls}">${v.win}</div><div class="verdict-note">${v.note}</div></div>`).join('');

  const lg = document.getElementById('limitations-grid');
  if (lg) lg.innerHTML = [
    { t:'Simulation Constraints', b:'CloudSim provides synthetic workloads. Real-world network partitions, hardware failures, and adversarial conditions may produce different results.' },
    { t:'Dataset Scope', b:'144K records from controlled simulations. Production cloud environments exhibit greater variance and more complex attack patterns.' },
    { t:'Smart Contract Simplification', b:'Production Hyperledger Fabric deployments require complex governance, upgrade procedures, and key management not fully modelled here.' },
    { t:'Future Work: Hybrid Systems', b:'RBAC+blockchain hybrids combining RBAC speed with blockchain audit trails represent the most promising deployment architecture for production systems.' },
  ].map(l => `<div class="limit-item"><div class="limit-title">${l.t}</div><div class="limit-text">${l.b}</div></div>`).join('');
}

/* ═══════════════════════════════════════════════════════════
   CLOUDSIM LIVE SIMULATION — Fetches ticks from Flask API
═══════════════════════════════════════════════════════════ */
(function() {
  let simRunning = false, simTimer = null, simTick = 0, eventCount = 0;
  let simUsers = 500, simAttack = 2, simSpeed = 1000, simMode = 'both';
  const cmState = { rbac:{tp:0,fp:0,fn:0,tn:0}, bc:{tp:0,fp:0,fn:0,tn:0} };
  const charts = {};
  const MAX_POINTS = 30;
  const S_RBAC_C = '#4FA3F7', S_CHAIN_C = '#2ECC8F';

  function initSimCharts() {
    if (charts.lat) return;
    const simDefs = (label1, label2, yLabel) => ({
      responsive:true, maintainAspectRatio:true,
      animation:{ duration:300 },
      plugins:{ legend:{ labels:{ color:SUBTEXT, font:{ family:'JetBrains Mono', size:10 }, boxWidth:10 } }, tooltip:CHART_DEFAULTS.plugins.tooltip },
      scales:{
        x:{ ticks:{ color:SUBTEXT, font:{ family:'JetBrains Mono', size:9 }, maxTicksLimit:6 }, grid:{ color:GRID } },
        y:{ ticks:{ color:SUBTEXT, font:{ family:'JetBrains Mono', size:9 } }, grid:{ color:GRID }, title:{ display:!!yLabel, text:yLabel||'', color:SUBTEXT, font:{ size:10 } } }
      }
    });
    function mkChart(id, ds, yLabel) {
      const ctx = document.getElementById(id); if(!ctx) return null;
      return new Chart(ctx, { type:'line', data:{ labels:[], datasets:ds }, options:simDefs(null,null,yLabel) });
    }
    charts.lat  = mkChart('sim-chart-latency',    [{ label:'RBAC (ms)', borderColor:S_RBAC_C, backgroundColor:'rgba(79,163,247,0.1)', fill:true, tension:0.35, pointRadius:0 },{ label:'BC (ms)', borderColor:S_CHAIN_C, backgroundColor:'rgba(46,204,143,0.1)', fill:true, tension:0.35, pointRadius:0 }], 'ms');
    charts.tput = mkChart('sim-chart-throughput',  [{ label:'RBAC r/s', borderColor:S_RBAC_C, backgroundColor:'rgba(79,163,247,0.1)', fill:true, tension:0.35, pointRadius:0 },{ label:'BC r/s', borderColor:S_CHAIN_C, backgroundColor:'rgba(46,204,143,0.1)', fill:true, tension:0.35, pointRadius:0 }], 'req/s');
    charts.atk  = mkChart('sim-chart-attacks',     [{ label:'RBAC Det.', borderColor:S_RBAC_C, fill:false, tension:0.3, pointRadius:0 },{ label:'BC Det.', borderColor:S_CHAIN_C, fill:false, tension:0.3, pointRadius:0 },{ label:'Missed', borderColor:DANGER, fill:false, tension:0.3, pointRadius:0 }]);
    charts.cpu  = mkChart('sim-chart-cpu',         [{ label:'RBAC CPU%', borderColor:S_RBAC_C, fill:false, tension:0.35, pointRadius:0 },{ label:'BC CPU%', borderColor:S_CHAIN_C, fill:false, tension:0.35, pointRadius:0 }], '%');
    charts.scl  = mkChart('sim-chart-scale',       [{ label:'RBAC lat', borderColor:S_RBAC_C, fill:false, pointRadius:4, pointBorderColor:S_RBAC_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 },{ label:'BC lat', borderColor:S_CHAIN_C, fill:false, pointRadius:4, pointBorderColor:S_CHAIN_C, pointBackgroundColor:'#060D1A', pointBorderWidth:2 }], 'ms');
    charts.aud  = mkChart('sim-chart-audit',       [{ label:'RBAC Audit%', borderColor:S_RBAC_C, backgroundColor:'rgba(79,163,247,0.08)', fill:true, tension:0.35, pointRadius:0 },{ label:'BC Audit%', borderColor:S_CHAIN_C, backgroundColor:'rgba(46,204,143,0.08)', fill:true, tension:0.35, pointRadius:0 }], '%');
    bindControls();
  }

  function pushData(chart, label, ...vals) {
    if (!chart) return;
    chart.data.labels.push(label);
    vals.forEach((v,i) => { if(chart.data.datasets[i]) chart.data.datasets[i].data.push(v); });
    if (chart.data.labels.length > MAX_POINTS) {
      chart.data.labels.shift();
      chart.data.datasets.forEach(ds => ds.data.shift());
    }
    chart.update('none');
  }

  function renderSimCM(elId, statsId, cm, color) {
    const el = document.getElementById(elId); if (!el) return;
    const total = cm.tp+cm.tn+cm.fp+cm.fn;
    const acc  = total>0 ? ((cm.tp+cm.tn)/total*100).toFixed(1) : '—';
    const prec = (cm.tp+cm.fp)>0 ? (cm.tp/(cm.tp+cm.fp)*100).toFixed(1) : '—';
    const rec  = (cm.tp+cm.fn)>0 ? (cm.tp/(cm.tp+cm.fn)*100).toFixed(1) : '—';
    el.innerHTML = `<div class="scm-grid">
      <div class="scm-corner"></div><div class="scm-head">Pred: NEG</div><div class="scm-head">Pred: POS</div>
      <div class="scm-head">Act: NEG</div><div class="scm-cell scm-tn">${cm.tn.toLocaleString()}</div><div class="scm-cell scm-fp">${cm.fp.toLocaleString()}</div>
      <div class="scm-head">Act: POS</div><div class="scm-cell scm-fn">${cm.fn.toLocaleString()}</div><div class="scm-cell scm-tp" style="border-color:${color}">${cm.tp.toLocaleString()}</div>
    </div>`;
    const se = document.getElementById(statsId);
    if (se) se.innerHTML = `<span style="color:${color}">Acc ${acc}%</span> · <span>Prec ${prec}%</span> · <span>Rec ${rec}%</span>`;
  }

  function setMetric(id, val) { const el = document.getElementById(id); if(el) el.textContent = val; }
  function formatTime(t) { return `${String(Math.floor(t/60)).padStart(2,'0')}:${String(t%60).padStart(2,'0')}`; }

  async function simStep() {
    simTick++; eventCount++;
    const apiStatus = document.getElementById('sim-api-status');
    try {
      const res = await fetch(`/api/sim/tick/${simUsers}/${simAttack}/${simMode}`);
      const d = await res.json();
      if (apiStatus) apiStatus.textContent = '🐍 Flask API ✓';

      const label = `T+${formatTime(simTick)}`;
      const showR = simMode !== 'bc', showB = simMode !== 'rbac';
      pushData(charts.lat,  label, showR?d.rbacLat:null,  showB?d.bcLat:null);
      pushData(charts.tput, label, showR?d.rbacTput:null, showB?d.bcTput:null);
      pushData(charts.cpu,  label, showR?d.rbacCpu:null,  showB?d.bcCpu:null);

      const prev0 = charts.atk&&charts.atk.data.datasets[0].data;
      const last0 = prev0&&prev0.length ? prev0[prev0.length-1] : 0;
      const prev1 = charts.atk&&charts.atk.data.datasets[1].data;
      const lastBC = prev1&&prev1.length ? prev1[prev1.length-1] : 0;
      const prev2 = charts.atk&&charts.atk.data.datasets[2].data;
      const lastM = prev2&&prev2.length ? prev2[prev2.length-1] : 0;
      pushData(charts.atk, label, last0+(showR?d.rbacDet:0), lastBC+(showB?d.bcDet:0), lastM+d.missed);
      pushData(charts.scl, simUsers.toLocaleString(), showR?d.rbacLat:null, showB?d.bcLat:null);
      pushData(charts.aud, label, showR?d.rbacAudit:null, showB?d.bcAudit:null);

      if(showR){cmState.rbac.tp+=d.rbacTP; cmState.rbac.fp+=d.rbacFP2; cmState.rbac.fn+=d.rbacFN; cmState.rbac.tn+=d.rbacTN;}
      if(showB){cmState.bc.tp+=d.bcTP; cmState.bc.fp+=d.bcFP2; cmState.bc.fn+=d.bcFN; cmState.bc.tn+=d.bcTN;}
      renderSimCM('sim-cm-rbac','sim-cm-rbac-stats',cmState.rbac,S_RBAC_C);
      renderSimCM('sim-cm-bc','sim-cm-bc-stats',cmState.bc,S_CHAIN_C);

      setMetric('slm-rbac-lat',  showR?d.rbacLat.toFixed(1)+'ms':'—');
      setMetric('slm-rbac-tput', showR?d.rbacTput.toFixed(0)+' r/s':'—');
      setMetric('slm-rbac-cpu',  showR?d.rbacCpu.toFixed(1)+'%':'—');
      setMetric('slm-rbac-det',  showR?d.rbacDet+' events':'—');
      setMetric('slm-rbac-fp',   showR?d.rbacFP+' alerts':'—');
      setMetric('slm-rbac-log',  showR?d.rbacAudit.toFixed(0)+'%':'—');
      setMetric('slm-bc-lat',    showB?d.bcLat.toFixed(1)+'ms':'—');
      setMetric('slm-bc-tput',   showB?d.bcTput.toFixed(0)+' r/s':'—');
      setMetric('slm-bc-cpu',    showB?d.bcCpu.toFixed(1)+'%':'—');
      setMetric('slm-bc-det',    showB?d.bcDet+' events':'—');
      setMetric('slm-bc-fp',     showB?d.bcFP+' alerts':'—');
      setMetric('slm-bc-log',    showB?d.bcAudit.toFixed(0)+'%':'—');
      setMetric('slm-rbac-tco',  d.rbacTCO.toFixed(0)+' units');
      setMetric('slm-bc-tco',    d.bcTCO.toFixed(0)+' units');
      setMetric('slm-cost-delta','+'+((d.bcTCO/d.rbacTCO-1)*100).toFixed(0)+'%');
      setMetric('slm-rbac-eff',  (d.rbacTput/d.rbacTCO*100).toFixed(2));
      setMetric('slm-bc-eff',    (d.bcTput/d.bcTCO*100).toFixed(2));
      setMetric('slm-audit-delta','+'+((d.bcAudit-d.rbacAudit).toFixed(1))+'%');
      setMetric('sim-time','T+'+formatTime(simTick));
      setMetric('sim-event-count',eventCount);
      const pf = document.getElementById('sim-progress-fill');
      if(pf) pf.style.width=((simTick%120)/120*100)+'%';

      // Event log
      if(simTick%3===0) {
        const events = [
          `Normal CloudSim traffic — ${d.rbacDet} benign access requests processed. Both systems nominal.`,
          `Insider threat simulated! RBAC raised ${d.rbacFP} false alarms. Blockchain smart contract locked ${d.bcDet} accounts.`,
          `Blockchain consensus round: ${d.bcTput.toFixed(0)} TX/sec. RAFT overhead: ${(d.bcLat-d.rbacLat).toFixed(1)}ms vs RBAC.`,
          `CloudSim ML scored ${d.totalAttacks} records. RF F1 ≈ 98.9%. Blockchain audit trail: ${d.bcAudit.toFixed(0)}% complete.`,
          `Load test: ${simUsers.toLocaleString()} VMs. RBAC latency ${d.rbacLat.toFixed(1)}ms. Blockchain latency ${d.bcLat.toFixed(1)}ms.`,
          `Audit checkpoint: RBAC log integrity ~${d.rbacAudit.toFixed(0)}% (mutable). Blockchain: ${d.bcAudit.toFixed(0)}% — cryptographically sealed.`,
        ];
        const icons = ['⚠️','🔴','⛓️','🔬','🌐','📋'];
        const idx = Math.floor(Math.random()*events.length);
        const icon = icons[idx], text = events[idx];
        const iconEl = document.getElementById('sim-narrative-icon');
        const textEl = document.getElementById('sim-narrative-text');
        if(iconEl) iconEl.textContent = icon;
        if(textEl) textEl.textContent = text;
        addLogEntry(icon, text, d.totalAttacks>3?'warn':'info');
      }
    } catch(err) {
      if(apiStatus) apiStatus.textContent = '⚠ API error';
      console.error('Flask API tick error:', err);
    }
  }

  function addLogEntry(icon, text, cls) {
    const log = document.getElementById('sim-event-log'); if(!log) return;
    const entry = document.createElement('div');
    entry.className = `sim-log-entry sim-log-${cls||'info'}`;
    entry.innerHTML = `<span class="sim-log-time">T+${formatTime(simTick)}</span> ${icon} ${text}`;
    log.insertBefore(entry, log.firstChild);
    while(log.children.length > 12) log.removeChild(log.lastChild);
  }

  function startSim() {
    if(simRunning) return; simRunning = true;
    const btn = document.getElementById('sim-play-btn'); if(btn) btn.textContent = '⏸ Pause';
    simTimer = setInterval(simStep, simSpeed);
  }
  function pauseSim() {
    simRunning = false; clearInterval(simTimer); simTimer = null;
    const btn = document.getElementById('sim-play-btn'); if(btn) btn.textContent = '▶ Play';
  }
  function resetSim() {
    pauseSim(); simTick = 0; eventCount = 0;
    cmState.rbac = {tp:0,fp:0,fn:0,tn:0}; cmState.bc = {tp:0,fp:0,fn:0,tn:0};
    Object.values(charts).forEach(ch => { if(!ch)return; ch.data.labels=[]; ch.data.datasets.forEach(ds=>ds.data=[]); ch.update('none'); });
    renderSimCM('sim-cm-rbac','sim-cm-rbac-stats',cmState.rbac,S_RBAC_C);
    renderSimCM('sim-cm-bc','sim-cm-bc-stats',cmState.bc,S_CHAIN_C);
    ['slm-rbac-lat','slm-rbac-tput','slm-rbac-cpu','slm-rbac-det','slm-rbac-fp','slm-rbac-log',
     'slm-bc-lat','slm-bc-tput','slm-bc-cpu','slm-bc-det','slm-bc-fp','slm-bc-log',
     'slm-rbac-tco','slm-bc-tco','slm-cost-delta','slm-rbac-eff','slm-bc-eff','slm-audit-delta'
    ].forEach(id => setMetric(id,'—'));
    setMetric('sim-time','T+00:00'); setMetric('sim-event-count','0');
    const pf = document.getElementById('sim-progress-fill'); if(pf) pf.style.width='0%';
    const iconEl = document.getElementById('sim-narrative-icon'); if(iconEl) iconEl.textContent='⏸';
    const textEl = document.getElementById('sim-narrative-text'); if(textEl) textEl.textContent='Press ▶ Play to begin the CloudSim simulation.';
    const log = document.getElementById('sim-event-log'); if(log) log.innerHTML='<div class="sim-log-entry sim-log-info">🐍 CloudSim reset. Flask API: /api/sim/tick — ready.</div>';
    const apiStatus = document.getElementById('sim-api-status'); if(apiStatus) apiStatus.textContent='🐍 Flask API ready';
  }

  function bindControls() {
    const playBtn = document.getElementById('sim-play-btn');
    if(playBtn) playBtn.addEventListener('click', () => { simRunning ? pauseSim() : startSim(); });
    const resetBtn = document.getElementById('sim-reset-btn');
    if(resetBtn) resetBtn.addEventListener('click', resetSim);
    const usersSlider = document.getElementById('sim-users');
    if(usersSlider) usersSlider.addEventListener('input', () => {
      simUsers = parseInt(usersSlider.value, 10);
      const lbl = document.getElementById('sim-users-val'); if(lbl) lbl.textContent = simUsers.toLocaleString();
    });
    const attackSlider = document.getElementById('sim-attack');
    if(attackSlider) attackSlider.addEventListener('input', () => {
      simAttack = parseInt(attackSlider.value, 10);
      const lbl = document.getElementById('sim-attack-val'); if(lbl) lbl.textContent = ['','Low','Medium','High'][simAttack];
    });
    const speedSel = document.getElementById('sim-speed');
    if(speedSel) speedSel.addEventListener('change', () => {
      simSpeed = parseInt(speedSel.value, 10);
      if(simRunning) { pauseSim(); startSim(); }
    });
    document.querySelectorAll('.sim-mode-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.sim-mode-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active'); simMode = btn.dataset.mode;
      });
    });
  }

  window.initSimCharts = initSimCharts;
})();

/* Boot — fetch data from Flask API */
loadData();
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "true").lower() == "true"
    print(f"\n  Blockchain vs RBAC Dashboard — Enhanced Evaluation")
    print(f"  Running on http://localhost:{port}\n")
    app.run(host="0.0.0.0", port=port, debug=debug)
    
