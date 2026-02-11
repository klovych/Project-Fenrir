"""
Project Fenrir - Network Threat Dashboard
A web interface to monitor network threats in real-time.
"""

import streamlit as st
import pydeck as pdk
import pandas as pd
from datetime import datetime
from typing import Dict, Any, List
import time
import threading
import queue

# Import the main components
from core.database import ThreatDatabase
from core.geoip import GeoIPResolver
from core.sniffer import NetworkEye
from core.ml_logic import ThreatDetector
from core.honeypot import GhostPort

# Page configuration
st.set_page_config(
    page_title="Project Fenrir - Threat Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Dark theme styling
st.markdown("""
    <style>
    .main {
        background: linear-gradient(135deg, #0a0e27 0%, #1a1f3a 100%);
    }
    .stApp {
        background: linear-gradient(135deg, #0a0e27 0%, #1a1f3a 100%);
    }
    h1, h2, h3 {
        color: #00d4ff !important;
        text-shadow: 0 0 10px rgba(0, 212, 255, 0.5);
    }
    .stMetric {
        background: rgba(0, 212, 255, 0.1);
        border: 1px solid rgba(0, 212, 255, 0.3);
        border-radius: 10px;
        padding: 10px;
    }
    .stMetric label {
        color: #00d4ff !important;
    }
    .stMetric [data-testid="stMetricValue"] {
        color: #00ffff !important;
    }
    .sidebar .sidebar-content {
        background: rgba(10, 14, 39, 0.95);
    }
    .stDataFrame {
        background: rgba(0, 212, 255, 0.05);
    }
    </style>
""", unsafe_allow_html=True)

# Initialize session state
if 'system_running' not in st.session_state:
    st.session_state.system_running = False
if 'threat_score' not in st.session_state:
    st.session_state.threat_score = 0.0
if 'threat_count' not in st.session_state:
    st.session_state.threat_count = 0
if 'monitoring_thread' not in st.session_state:
    st.session_state.monitoring_thread = None
if 'monitoring_event' not in st.session_state:
    st.session_state.monitoring_event = threading.Event()
if 'packet_queue' not in st.session_state:
    st.session_state.packet_queue = queue.Queue(maxsize=10000)
if 'sniffer' not in st.session_state:
    st.session_state.sniffer = None
if 'detector' not in st.session_state:
    st.session_state.detector = None
if 'honeypot' not in st.session_state:
    st.session_state.honeypot = None

# Initialize components with error handling
try:
    db = ThreatDatabase()
    geoip = GeoIPResolver()  # Can be initialized with GeoLite2 database path
    if st.session_state.detector is None:
        st.session_state.detector = ThreatDetector()
except Exception as e:
    st.error(f"Error initializing components: {e}")
    st.stop()

def honeypot_callback(ip: str, port: int) -> None:
    """Callback for honeypot connections."""
    threat_data = {
        'timestamp': datetime.now().timestamp(),
        'src_ip': ip,
        'dst_ip': None,
        'src_port': None,
        'dst_port': port,
        'threat_score': 100.0,
        'classification': 'Critical: Honeypot Access',
        'is_critical': True,
        'source': 'Honeypot'
    }
    db.add_threat(threat_data)

def ml_processor(monitoring_event, packet_queue, detector, database):
    """Background thread for ML processing."""
    from loguru import logger
    logger.info("ML processor thread started")
    
    while monitoring_event.is_set():
        try:
            try:
                packet_data = packet_queue.get(timeout=1.0)
            except queue.Empty:
                continue
            
            # Analyze packet
            analysis = detector.analyze_packet(packet_data)
            
            # If threat detected, add to database
            if analysis.get('is_threat', False) or analysis.get('threat_score', 0) > 50:
                threat_data = {
                    'timestamp': packet_data.get('timestamp', datetime.now().timestamp()),
                    'src_ip': packet_data.get('src_ip', ''),
                    'dst_ip': packet_data.get('dst_ip'),
                    'src_port': packet_data.get('src_port'),
                    'dst_port': packet_data.get('dst_port'),
                    'threat_score': analysis.get('threat_score', 0.0),
                    'classification': analysis.get('classification', 'Unknown'),
                    'is_critical': analysis.get('threat_score', 0) > 80,
                    'source': 'ML'
                }
                database.add_threat(threat_data)
        except Exception as e:
            import traceback
            traceback.print_exc()
            time.sleep(0.1)
    
    logger.info("ML processor thread stopped")

def get_threat_data_for_map() -> List[Dict[str, Any]]:
    """Get threat data formatted for map visualization."""
    threats = db.get_recent_threats(limit=50)
    
    map_data = []
    for threat in threats:
        src_ip = threat.get('src_ip', '')
        dst_ip = threat.get('dst_ip', '')
        
        if src_ip:
            src_lat, src_lon = geoip.resolve(src_ip)
            dst_lat, dst_lon = geoip.resolve(dst_ip) if dst_ip else (src_lat, src_lon)
            
            threat_score = threat.get('threat_score', 0.0)
            is_critical = threat.get('is_critical', False)
            
            map_data.append({
                'src_lat': src_lat,
                'src_lon': src_lon,
                'dst_lat': dst_lat,
                'dst_lon': dst_lon,
                'threat_score': threat_score,
                'is_critical': is_critical,
                'src_ip': src_ip,
                'classification': threat.get('classification', 'Unknown')
            })
    
    return map_data

# Sidebar
with st.sidebar:
    st.title("🛡️ Project Fenrir")
    st.markdown("---")
    
    st.subheader("System Control")
    
    if st.button("🚀 Start Monitoring", type="primary", use_container_width=True):
        if not st.session_state.system_running:
            try:
                # Initialize sniffer
                if st.session_state.sniffer is None:
                    st.session_state.sniffer = NetworkEye(st.session_state.packet_queue)
                
                # Start sniffer
                if st.session_state.sniffer.start():
                    st.session_state.system_running = True
                    st.session_state.monitoring_event.set()  # Set event to start monitoring
                    
                    # Start honeypot
                    if st.session_state.honeypot is None:
                        st.session_state.honeypot = GhostPort(honeypot_callback)
                    st.session_state.honeypot.start()
                    
                    # Start ML processor thread
                    if st.session_state.monitoring_thread is None or not st.session_state.monitoring_thread.is_alive():
                        st.session_state.monitoring_thread = threading.Thread(
                            target=ml_processor,
                            args=(
                                st.session_state.monitoring_event,
                                st.session_state.packet_queue,
                                st.session_state.detector,
                                db
                            ),
                            daemon=True
                        )
                        st.session_state.monitoring_thread.start()
                    
                    st.success("✅ Monitoring started!")
                else:
                    st.error("❌ Failed to start sniffer. Check admin rights and Npcap installation.")
            except Exception as e:
                st.error(f"❌ Error starting monitoring: {e}")
        else:
            st.info("Monitoring is already running")
        st.rerun()
    
    if st.button("⏹️ Stop Monitoring", use_container_width=True):
        if st.session_state.system_running:
            try:
                # Stop monitoring event
                st.session_state.monitoring_event.clear()
                
                # Stop sniffer
                if st.session_state.sniffer:
                    st.session_state.sniffer.stop()
                
                # Stop honeypot
                if st.session_state.honeypot:
                    st.session_state.honeypot.stop()
                
                # Wait for thread to finish
                if st.session_state.monitoring_thread and st.session_state.monitoring_thread.is_alive():
                    st.session_state.monitoring_thread.join(timeout=2.0)
                
                st.session_state.system_running = False
                st.success("✅ Monitoring stopped!")
            except Exception as e:
                st.error(f"❌ Error stopping monitoring: {e}")
        else:
            st.info("Monitoring is not running")
        st.rerun()
    
    st.markdown("---")
    
    # Status indicator
    status_color = "🟢" if st.session_state.system_running else "🔴"
    status_text = "Running" if st.session_state.system_running else "Stopped"
    st.markdown(f"**Status:** {status_color} {status_text}")
    
    # Show additional info if running
    if st.session_state.system_running:
        if st.session_state.sniffer and st.session_state.sniffer.get_status():
            st.success("📡 Sniffer: Active")
        if st.session_state.honeypot and st.session_state.honeypot.get_status():
            st.success("🍯 Honeypot: Active")
        if st.session_state.monitoring_thread and st.session_state.monitoring_thread.is_alive():
            st.success("🤖 ML Processor: Active")
        
        # Queue size
        queue_size = st.session_state.packet_queue.qsize()
        st.info(f"📦 Queue: {queue_size} packets")
        
        # Model training status
        if st.session_state.detector:
            if st.session_state.detector.is_trained:
                st.success("✅ ML Model: Trained & Active")
            else:
                baseline_size = st.session_state.detector.baseline_size
                collected = len(st.session_state.detector.baseline_data)
                progress = min(100, (collected / baseline_size) * 100)
                st.warning(f"🔄 ML Model: Training... ({collected}/{baseline_size} packets, {progress:.1f}%)")
                st.progress(progress / 100)
    
    st.markdown("---")
    st.markdown("### System Info")
    st.info("""
    **Project Fenrir** - Advanced IDS/IPS System
    
    - Network Traffic Analysis
    - ML-based Threat Detection
    - Honeypot Monitoring
    - Real-time Visualization
    """)

# Main content
st.title("🛡️ Project Fenrir - Network Threat Monitor")
st.markdown("### Real-time Threat Detection & Visualization")

# Metrics row
col1, col2, col3, col4 = st.columns(4)

with col1:
    # Update threat score from database
    recent_threats = db.get_recent_threats(limit=100)
    if recent_threats:
        avg_score = sum(t.get('threat_score', 0) for t in recent_threats) / len(recent_threats)
        st.session_state.threat_score = avg_score
    
    st.metric(
        label="Threat Score",
        value=f"{st.session_state.threat_score:.1f}",
        delta=None
    )

with col2:
    threat_count = db.get_threat_count()
    st.session_state.threat_count = threat_count
    st.metric(
        label="Total Threats",
        value=threat_count
    )

with col3:
    critical_count = sum(1 for t in recent_threats if t.get('is_critical', False))
    st.metric(
        label="Critical Threats",
        value=critical_count
    )

with col4:
    st.metric(
        label="System Status",
        value="🟢 Active" if st.session_state.system_running else "🔴 Inactive"
    )

st.markdown("---")

# Map visualization
st.subheader("🌍 Global Threat Map")

map_data = get_threat_data_for_map()

if map_data:
    # Prepare data for pydeck
    arcs_data = []
    for item in map_data:
        arcs_data.append({
            'source': [item['src_lon'], item['src_lat']],
            'target': [item['dst_lon'], item['dst_lat']],
            'threat_score': item['threat_score'],
            'is_critical': item['is_critical']
        })
    
    # Create arc layer
    arc_layer = pdk.Layer(
        "ArcLayer",
        data=arcs_data,
        get_source_position="source",
        get_target_position="target",
        get_source_color=[255, 0, 0, 180] if any(item['is_critical'] for item in map_data) else [0, 212, 255, 120],
        get_target_color=[255, 100, 0, 180] if any(item['is_critical'] for item in map_data) else [0, 212, 255, 120],
        get_width=3,
        pickable=True,
        auto_highlight=True
    )
    
    # Create point layer for source IPs
    point_data = [{
        'coordinates': [item['src_lon'], item['src_lat']],
        'threat_score': item['threat_score'],
        'src_ip': item['src_ip']
    } for item in map_data]
    
    point_layer = pdk.Layer(
        "ScatterplotLayer",
        data=point_data,
        get_position="coordinates",
        get_color=[255, 0, 0, 200],
        get_radius=10000,
        radius_min_pixels=3,
        radius_max_pixels=10,
        pickable=True
    )
    
    # Create deck
    view_state = pdk.ViewState(
        latitude=20,
        longitude=0,
        zoom=2,
        pitch=45,
        bearing=0
    )
    
    deck = pdk.Deck(
        map_style="dark",
        initial_view_state=view_state,
        layers=[arc_layer, point_layer],
        tooltip={
            "html": "<b>Threat Score:</b> {threat_score}<br/><b>IP:</b> {src_ip}",
            "style": {
                "color": "white",
                "background": "rgba(0, 0, 0, 0.8)"
            }
        }
    )
    
    st.pydeck_chart(deck, width='stretch')
else:
    st.info("No threat data available. Start monitoring to see threats on the map.")

st.markdown("---")

# Recent incidents table
st.subheader("📊 Recent Threat Incidents")

recent_threats = db.get_recent_threats(limit=10)

if recent_threats:
    # Format data for display
    display_data = []
    for threat in recent_threats:
        timestamp = datetime.fromtimestamp(threat['timestamp']).strftime("%Y-%m-%d %H:%M:%S")
        display_data.append({
            'Time': timestamp,
            'Source IP': threat['src_ip'],
            'Destination IP': threat.get('dst_ip', 'N/A'),
            'Port': f"{threat.get('src_port', 'N/A')} → {threat.get('dst_port', 'N/A')}",
            'Threat Score': f"{threat['threat_score']:.1f}",
            'Classification': threat['classification'],
            'Critical': '🔴 Yes' if threat.get('is_critical', False) else '⚪ No',
            'Source': threat.get('source', 'ML')
        })
    
    df = pd.DataFrame(display_data)
    st.dataframe(df, width='stretch', hide_index=True)
else:
    st.info("No threats detected yet. The system is collecting baseline data or monitoring network traffic.")

# Auto-refresh when monitoring is active
if st.session_state.system_running:
    time.sleep(3)  # Refresh every 3 seconds
    st.rerun()

