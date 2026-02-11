"""
Project Fenrir - Main Entry Point
Orchestrates network monitoring, threat detection, and honeypot systems.
"""

import queue
import threading
import time
from datetime import datetime
from typing import Dict, Any
from loguru import logger
import sys
import os

# Import core modules
from core.sniffer import NetworkEye
from core.ml_logic import ThreatDetector
from core.honeypot import GhostPort
from core.database import ThreatDatabase
from core.geoip import GeoIPResolver

# Configure logging
logger.add(
    "logs/system.log",
    rotation="10 MB",
    retention="7 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}"
)

# Create logs directory
os.makedirs("logs", exist_ok=True)

class FenrirSystem:
    """
    Main system orchestrator for Project Fenrir.
    Manages sniffer, ML detector, honeypot, and database.
    """
    
    def __init__(self):
        """Initialize Fenrir system components."""
        self.packet_queue = queue.Queue(maxsize=10000)
        self.threat_queue = queue.Queue(maxsize=1000)
        
        # Initialize components
        self.sniffer = NetworkEye(self.packet_queue)
        self.detector = ThreatDetector()
        self.database = ThreatDatabase()
        self.geoip = GeoIPResolver()
        
        # System state
        self.is_running = False
        self.threads: list[threading.Thread] = []
        
        # Statistics
        self.packets_processed = 0
        self.threats_detected = 0
        
        logger.info("Project Fenrir system initialized")
    
    def _honeypot_threat_callback(self, ip: str, port: int) -> None:
        """
        Callback for honeypot connection detection.
        
        Args:
            ip: Source IP address
            port: Port number
        """
        logger.critical(f"HONEYPOT ALERT: Connection from {ip} on port {port}")
        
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
        
        self.database.add_threat(threat_data)
        self.threats_detected += 1
    
    def _ml_processor(self) -> None:
        """Thread function for ML-based threat detection."""
        logger.info("ML processor thread started")
        
        while self.is_running:
            try:
                # Get packet from queue (with timeout)
                try:
                    packet_data = self.packet_queue.get(timeout=1.0)
                except queue.Empty:
                    continue
                
                # Analyze packet
                analysis = self.detector.analyze_packet(packet_data)
                
                self.packets_processed += 1
                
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
                    
                    self.database.add_threat(threat_data)
                    self.threats_detected += 1
                    
                    logger.warning(
                        f"Threat detected: {packet_data.get('src_ip')} -> "
                        f"{packet_data.get('dst_ip')} "
                        f"(Score: {analysis.get('threat_score', 0):.1f})"
                    )
                
                # Log progress periodically
                if self.packets_processed % 100 == 0:
                    logger.info(
                        f"Processed {self.packets_processed} packets, "
                        f"detected {self.threats_detected} threats"
                    )
                
            except Exception as e:
                logger.error(f"Error in ML processor: {e}")
                time.sleep(0.1)
        
        logger.info("ML processor thread stopped")
    
    def start(self) -> bool:
        """
        Start all system components.
        
        Returns:
            True if started successfully, False otherwise
        """
        if self.is_running:
            logger.warning("System is already running")
            return False
        
        logger.info("Starting Project Fenrir system...")
        self.is_running = True
        
        # Start sniffer
        if not self.sniffer.start():
            logger.error("Failed to start sniffer")
            self.is_running = False
            return False
        
        # Start honeypot
        self.honeypot = GhostPort(self._honeypot_threat_callback)
        if not self.honeypot.start():
            logger.warning("Honeypot failed to start (may need admin privileges)")
            # Continue anyway, honeypot is optional
        
        # Start ML processor thread
        ml_thread = threading.Thread(target=self._ml_processor, daemon=True)
        ml_thread.start()
        self.threads.append(ml_thread)
        
        logger.info("Project Fenrir system started successfully")
        return True
    
    def stop(self) -> bool:
        """
        Stop all system components.
        
        Returns:
            True if stopped successfully, False otherwise
        """
        if not self.is_running:
            logger.warning("System is not running")
            return False
        
        logger.info("Stopping Project Fenrir system...")
        self.is_running = False
        
        # Stop sniffer
        self.sniffer.stop()
        
        # Stop honeypot
        if hasattr(self, 'honeypot'):
            self.honeypot.stop()
        
        # Wait for threads
        for thread in self.threads:
            thread.join(timeout=5.0)
        
        self.threads = []
        
        # Close GeoIP
        self.geoip.close()
        
        logger.info(
            f"System stopped. Processed {self.packets_processed} packets, "
            f"detected {self.threats_detected} threats"
        )
        return True
    
    def get_status(self) -> Dict[str, Any]:
        """
        Get system status information.
        
        Returns:
            Dictionary with status information
        """
        return {
            'is_running': self.is_running,
            'sniffer_running': self.sniffer.get_status(),
            'honeypot_running': self.honeypot.get_status() if hasattr(self, 'honeypot') else False,
            'packets_processed': self.packets_processed,
            'threats_detected': self.threats_detected,
            'model_trained': self.detector.is_trained
        }


def main():
    """Main entry point."""
    print("=" * 60)
    print("  Project Fenrir - Network Threat Monitoring System")
    print("=" * 60)
    print()
    
    # Check for admin privileges (Windows)
    if sys.platform == "win32":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
            if not is_admin:
                print("⚠️  WARNING: Not running as administrator!")
                print("   Some features (honeypot, packet capture) may not work.")
                print("   Please run as administrator for full functionality.")
                print()
        except:
            pass
    
    # Initialize system
    system = FenrirSystem()
    
    try:
        # Start system
        if not system.start():
            logger.error("Failed to start system")
            return 1
        
        print("✅ System started successfully!")
        print("📊 Open Streamlit dashboard: streamlit run app.py")
        print("⏹️  Press Ctrl+C to stop")
        print()
        
        # Keep running
        while True:
            time.sleep(1)
            status = system.get_status()
            
            # Print status every 30 seconds
            if int(time.time()) % 30 == 0:
                logger.info(
                    f"Status: Packets={status['packets_processed']}, "
                    f"Threats={status['threats_detected']}, "
                    f"Model={'Trained' if status['model_trained'] else 'Training...'}"
                )
    
    except KeyboardInterrupt:
        print("\n🛑 Shutting down...")
        system.stop()
        print("✅ System stopped")
        return 0
    
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        system.stop()
        return 1


if __name__ == "__main__":
    sys.exit(main())



