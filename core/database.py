"""
Database Module - SQLite Storage for Threat Incidents
"""

import sqlite3
import threading
from typing import List, Dict, Any, Optional
from datetime import datetime
from loguru import logger


class ThreatDatabase:
    """
    Thread-safe SQLite database for storing threat incidents.
    """
    
    def __init__(self, db_path: str = "data/threats.db"):
        """
        Initialize threat database.
        
        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self._lock = threading.Lock()
        
        # Create data directory
        import os
        data_dir = os.path.dirname(db_path)
        if data_dir:
            os.makedirs(data_dir, exist_ok=True)
        
        # Initialize database
        self._init_db()
    
    def _init_db(self) -> None:
        """Initialize database schema."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    threat_score REAL,
                    classification TEXT,
                    is_critical BOOLEAN DEFAULT 0,
                    source TEXT
                )
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_timestamp ON threats(timestamp DESC)
            ''')
            
            conn.commit()
            conn.close()
            logger.info(f"Database initialized: {self.db_path}")
        except Exception as e:
            logger.error(f"Database initialization error: {e}")
    
    def add_threat(self, threat_data: Dict[str, Any]) -> bool:
        """
        Add threat incident to database.
        
        Args:
            threat_data: Dictionary with threat information
            
        Returns:
            True if successful, False otherwise
        """
        with self._lock:
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute('''
                    INSERT INTO threats 
                    (timestamp, src_ip, dst_ip, src_port, dst_port, threat_score, classification, is_critical, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    threat_data.get('timestamp', datetime.now().timestamp()),
                    threat_data.get('src_ip', ''),
                    threat_data.get('dst_ip'),
                    threat_data.get('src_port'),
                    threat_data.get('dst_port'),
                    threat_data.get('threat_score', 0.0),
                    threat_data.get('classification', 'Unknown'),
                    threat_data.get('is_critical', False),
                    threat_data.get('source', 'ML')
                ))
                
                conn.commit()
                conn.close()
                return True
            except Exception as e:
                logger.error(f"Error adding threat to database: {e}")
                return False
    
    def get_recent_threats(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get recent threat incidents.
        
        Args:
            limit: Maximum number of incidents to return
            
        Returns:
            List of threat dictionaries
        """
        with self._lock:
            try:
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute('''
                    SELECT * FROM threats 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (limit,))
                
                rows = cursor.fetchall()
                conn.close()
                
                threats = []
                for row in rows:
                    threats.append({
                        'id': row['id'],
                        'timestamp': row['timestamp'],
                        'src_ip': row['src_ip'],
                        'dst_ip': row['dst_ip'],
                        'src_port': row['src_port'],
                        'dst_port': row['dst_port'],
                        'threat_score': row['threat_score'],
                        'classification': row['classification'],
                        'is_critical': bool(row['is_critical']),
                        'source': row['source']
                    })
                
                return threats
            except Exception as e:
                logger.error(f"Error retrieving threats: {e}")
                return []
    
    def get_threat_count(self) -> int:
        """
        Get total number of threats in database.
        
        Returns:
            Number of threats
        """
        with self._lock:
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute('SELECT COUNT(*) FROM threats')
                count = cursor.fetchone()[0]
                
                conn.close()
                return count
            except Exception as e:
                logger.error(f"Error getting threat count: {e}")
                return 0

