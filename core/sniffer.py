"""
NetworkEye - Network Traffic Sniffer Module
Captures network packets and extracts features for threat analysis.
"""

import queue
import threading
from typing import Optional, Dict, Any
from scapy.all import AsyncSniffer, IP, TCP, UDP, Raw
from loguru import logger


class NetworkEye:
    """
    Advanced network packet sniffer using Scapy's AsyncSniffer.
    Extracts features: SRC/DST IP, ports, packet size, TCP flags, entropy.
    """
    
    def __init__(self, packet_queue: queue.Queue, interface: Optional[str] = None):
        """
        Initialize NetworkEye sniffer.
        
        Args:
            packet_queue: Thread-safe queue for packet data
            interface: Network interface to sniff (None = all interfaces)
        """
        self.packet_queue = packet_queue
        self.interface = interface
        self.sniffer: Optional[AsyncSniffer] = None
        self.is_running = False
        self._lock = threading.Lock()
        
    def _calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.
        
        Args:
            data: Bytes to analyze
            
        Returns:
            Entropy value (0.0 to 8.0)
        """
        if not data or len(data) == 0:
            return 0.0
        
        import math
        entropy = 0.0
        data_len = len(data)
        
        # Count byte frequencies
        byte_counts = {}
        for byte in data:
            byte_counts[byte] = byte_counts.get(byte, 0) + 1
        
        # Calculate entropy
        for count in byte_counts.values():
            probability = count / data_len
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _extract_tcp_flags(self, packet) -> Dict[str, bool]:
        """
        Extract TCP flags from packet.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            Dictionary with flag states
        """
        flags = {
            'FIN': False,
            'SYN': False,
            'RST': False,
            'PSH': False,
            'ACK': False,
            'URG': False
        }
        
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            flags['FIN'] = bool(tcp.flags & 0x01)
            flags['SYN'] = bool(tcp.flags & 0x02)
            flags['RST'] = bool(tcp.flags & 0x04)
            flags['PSH'] = bool(tcp.flags & 0x08)
            flags['ACK'] = bool(tcp.flags & 0x10)
            flags['URG'] = bool(tcp.flags & 0x20)
        
        return flags
    
    def _packet_handler(self, packet) -> None:
        """
        Process captured packet and extract features.
        
        Args:
            packet: Scapy packet object
        """
        try:
            if not packet.haslayer(IP):
                return
            
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            packet_size = len(packet)
            
            # Extract ports
            src_port = None
            dst_port = None
            protocol = ip_layer.proto
            
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                tcp_flags = self._extract_tcp_flags(packet)
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                tcp_flags = {}
            else:
                tcp_flags = {}
            
            # Calculate entropy from payload
            payload = b""
            if packet.haslayer(Raw):
                payload = bytes(packet[Raw].load)
            
            entropy = self._calculate_entropy(payload)
            
            # Prepare packet data
            packet_data = {
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'packet_size': packet_size,
                'protocol': protocol,
                'entropy': entropy,
                'tcp_flags': tcp_flags,
                'timestamp': packet.time
            }
            
            # Add to queue (non-blocking)
            try:
                self.packet_queue.put_nowait(packet_data)
            except queue.Full:
                logger.warning("Packet queue is full, dropping packet")
                
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
    
    def start(self) -> bool:
        """
        Start packet capture.
        
        Returns:
            True if started successfully, False otherwise
        """
        with self._lock:
            if self.is_running:
                logger.warning("Sniffer is already running")
                return False
            
            try:
                self.sniffer = AsyncSniffer(
                    iface=self.interface,
                    prn=self._packet_handler,
                    store=False
                )
                self.sniffer.start()
                self.is_running = True
                logger.info(f"NetworkEye started on interface: {self.interface or 'ALL'}")
                return True
            except Exception as e:
                logger.error(f"Failed to start sniffer: {e}")
                return False
    
    def stop(self) -> bool:
        """
        Stop packet capture.
        
        Returns:
            True if stopped successfully, False otherwise
        """
        with self._lock:
            if not self.is_running:
                logger.warning("Sniffer is not running")
                return False
            
            try:
                if self.sniffer:
                    self.sniffer.stop()
                    self.sniffer = None
                self.is_running = False
                logger.info("NetworkEye stopped")
                return True
            except Exception as e:
                logger.error(f"Failed to stop sniffer: {e}")
                return False
    
    def get_status(self) -> bool:
        """
        Get current running status.
        
        Returns:
            True if running, False otherwise
        """
        return self.is_running



