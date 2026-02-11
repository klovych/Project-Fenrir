"""
GhostPort - Honeypot Module
Monitors ports 22 (SSH) and 80 (HTTP) for unauthorized access attempts.
"""

import socket
import threading
import time
from typing import Callable, Optional, List
from loguru import logger


class GhostPort:
    """
    Honeypot that listens on specified ports and reports connections as critical threats.
    """
    
    def __init__(self, threat_callback: Callable[[str, int], None], ports: list = [22, 80]):
        """
        Initialize GhostPort honeypot.
        
        Args:
            threat_callback: Function to call when connection detected (ip, port)
            ports: List of ports to monitor
        """
        self.threat_callback = threat_callback
        self.ports = ports
        self.sockets: List[socket.socket] = []
        self.is_running = False
        self.threads: List[threading.Thread] = []
        self._lock = threading.Lock()
    
    def _handle_connection(self, sock: socket.socket, port: int) -> None:
        """
        Handle incoming connection on honeypot port.
        
        Args:
            sock: Socket object
            port: Port number
        """
        try:
            while self.is_running:
                try:
                    conn, addr = sock.accept()
                    client_ip = addr[0]
                    
                    logger.warning(f"CRITICAL: Honeypot connection from {client_ip} on port {port}")
                    
                    # Report as critical threat
                    self.threat_callback(client_ip, port)
                    
                    # Close connection immediately
                    conn.close()
                    
                except socket.error:
                    if self.is_running:
                        time.sleep(0.1)
                    break
        except Exception as e:
            logger.error(f"Error in honeypot handler for port {port}: {e}")
    
    def _create_listener(self, port: int) -> Optional[socket.socket]:
        """
        Create and bind socket for port listening.
        
        Args:
            port: Port number to bind
            
        Returns:
            Socket object or None if failed
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(1.0)
            sock.bind(('0.0.0.0', port))
            sock.listen(5)
            logger.info(f"GhostPort listening on port {port}")
            return sock
        except PermissionError:
            logger.error(f"Permission denied: Cannot bind to port {port}. Run as administrator!")
            return None
        except OSError as e:
            logger.error(f"Failed to bind to port {port}: {e}")
            return None
    
    def start(self) -> bool:
        """
        Start honeypot listeners.
        
        Returns:
            True if started successfully, False otherwise
        """
        with self._lock:
            if self.is_running:
                logger.warning("Honeypot is already running")
                return False
            
            self.is_running = True
            self.sockets = []
            self.threads = []
            
            for port in self.ports:
                sock = self._create_listener(port)
                if sock:
                    self.sockets.append(sock)
                    thread = threading.Thread(
                        target=self._handle_connection,
                        args=(sock, port),
                        daemon=True
                    )
                    thread.start()
                    self.threads.append(thread)
                    logger.info(f"GhostPort thread started for port {port}")
            
            if len(self.sockets) > 0:
                logger.info(f"GhostPort started on {len(self.sockets)} port(s)")
                return True
            else:
                self.is_running = False
                logger.error("Failed to start any honeypot listeners")
                return False
    
    def stop(self) -> bool:
        """
        Stop honeypot listeners.
        
        Returns:
            True if stopped successfully, False otherwise
        """
        with self._lock:
            if not self.is_running:
                logger.warning("Honeypot is not running")
                return False
            
            self.is_running = False
            
            # Close all sockets
            for sock in self.sockets:
                try:
                    sock.close()
                except Exception as e:
                    logger.error(f"Error closing socket: {e}")
            
            self.sockets = []
            
            # Wait for threads to finish
            for thread in self.threads:
                thread.join(timeout=2.0)
            
            self.threads = []
            logger.info("GhostPort stopped")
            return True
    
    def get_status(self) -> bool:
        """
        Get current running status.
        
        Returns:
            True if running, False otherwise
        """
        return self.is_running

