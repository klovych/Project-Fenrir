"""
Test Database Module
Tests for database.py functionality
"""

import unittest
import tempfile
import os
import sqlite3
from core.database import ThreatDatabase


class TestThreatDatabase(unittest.TestCase):
    """Test cases for ThreatDatabase class."""
    
    def setUp(self):
        """Set up test environment."""
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_threats.db')
        self.db = ThreatDatabase(self.db_path)
        
    def tearDown(self):
        """Clean up test environment."""
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        os.rmdir(self.temp_dir)
        
    def test_database_initialization(self):
        """Test database initialization and schema creation."""
        # Check that database file exists
        self.assertTrue(os.path.exists(self.db_path))
        
        # Check that tables exist
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]
        
        self.assertIn('threats', tables)
        conn.close()
        
    def test_add_threat(self):
        """Test adding threat to database."""
        threat_data = {
            'timestamp': 1234567890.0,
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'src_port': 12345,
            'dst_port': 80,
            'threat_score': 85.5,
            'classification': 'Suspicious Activity',
            'is_critical': True,
            'source': 'Test'
        }
        
        self.db.add_threat(threat_data)
        
        # Verify threat was added
        threats = self.db.get_recent_threats(limit=1)
        self.assertEqual(len(threats), 1)
        
        threat = threats[0]
        self.assertEqual(threat['src_ip'], '192.168.1.100')
        self.assertEqual(threat['threat_score'], 85.5)
        self.assertTrue(threat['is_critical'])
        
    def test_get_threat_count(self):
        """Test getting threat count."""
        # Initially should be 0
        self.assertEqual(self.db.get_threat_count(), 0)
        
        # Add some threats
        for i in range(5):
            threat_data = {
                'timestamp': 1234567890.0 + i,
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'src_port': 12345 + i,
                'dst_port': 80,
                'threat_score': 50.0 + i,
                'classification': 'Test Threat',
                'is_critical': i > 3,
                'source': 'Test'
            }
            self.db.add_threat(threat_data)
        
        # Should have 5 threats
        self.assertEqual(self.db.get_threat_count(), 5)
        
    def test_get_recent_threats(self):
        """Test getting recent threats with limit."""
        # Add 10 threats
        for i in range(10):
            threat_data = {
                'timestamp': 1234567890.0 + i,
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'src_port': 12345 + i,
                'dst_port': 80,
                'threat_score': 50.0 + i,
                'classification': 'Test Threat',
                'is_critical': i > 7,
                'source': 'Test'
            }
            self.db.add_threat(threat_data)
        
        # Get last 5 threats
        recent_threats = self.db.get_recent_threats(limit=5)
        self.assertEqual(len(recent_threats), 5)
        
        # Should be ordered by timestamp (newest first)
        for i in range(len(recent_threats) - 1):
            self.assertGreaterEqual(recent_threats[i]['timestamp'], 
                                  recent_threats[i + 1]['timestamp'])
    
    def test_critical_threats_filtering(self):
        """Test filtering critical threats."""
        # Add mix of critical and non-critical threats
        for i in range(6):
            threat_data = {
                'timestamp': 1234567890.0 + i,
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'src_port': 12345 + i,
                'dst_port': 80,
                'threat_score': 50.0 + i * 10,
                'classification': 'Test Threat',
                'is_critical': i % 2 == 0,  # Even indices are critical
                'source': 'Test'
            }
            self.db.add_threat(threat_data)
        
        # Get critical threats only
        critical_threats = self.db.get_recent_threats(limit=10, critical_only=True)
        
        # Should have 3 critical threats
        self.assertEqual(len(critical_threats), 3)
        
        # All should be critical
        for threat in critical_threats:
            self.assertTrue(threat['is_critical'])


if __name__ == '__main__':
    unittest.main()
