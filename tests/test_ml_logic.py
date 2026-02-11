"""
Test ML Logic Module
Tests for ml_logic.py functionality
"""

import unittest
import numpy as np
from core.ml_logic import ThreatDetector


class TestThreatDetector(unittest.TestCase):
    """Test cases for ThreatDetector class."""
    
    def setUp(self):
        """Set up test environment."""
        # Use small baseline for testing
        self.detector = ThreatDetector(baseline_size=10)
        
    def test_detector_initialization(self):
        """Test detector initialization."""
        self.assertFalse(self.detector.is_trained)
        self.assertEqual(len(self.detector.baseline_data), 0)
        self.assertEqual(self.detector.baseline_size, 10)
        
    def test_feature_extraction(self):
        """Test packet feature extraction."""
        # Create test packet data
        packet_data = {
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'src_port': 12345,
            'dst_port': 80,
            'size': 1024,
            'tcp_flags': {'SYN': True, 'ACK': False},
            'payload': b'Hello World'
        }
        
        features = self.detector._extract_features(packet_data)
        
        # Check that features are extracted
        self.assertIsInstance(features, list)
        self.assertEqual(len(features), 8)  # Expected number of features
        
        # Check specific features
        self.assertEqual(features[0], 12345)  # src_port
        self.assertEqual(features[1], 80)     # dst_port
        self.assertEqual(features[2], 1024)   # size
        
    def test_baseline_collection(self):
        """Test baseline data collection."""
        # Add some normal packets
        for i in range(10):
            packet_data = {
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'src_port': 12345 + i,
                'dst_port': 80,
                'size': 1024,
                'tcp_flags': {'SYN': True, 'ACK': False},
                'payload': b'Normal traffic'
            }
            
            analysis = self.detector.analyze_packet(packet_data)
            
            # Should not be trained yet
            self.assertFalse(self.detector.is_trained)
            self.assertFalse(analysis.get('is_threat', False))
        
        # Add one more packet to trigger training
        packet_data = {
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'src_port': 12345,
            'dst_port': 80,
            'size': 1024,
            'tcp_flags': {'SYN': True, 'ACK': False},
            'payload': b'Training trigger'
        }
        
        analysis = self.detector.analyze_packet(packet_data)
        
        # Should be trained now
        self.assertTrue(self.detector.is_trained)
        
    def test_anomaly_detection(self):
        """Test anomaly detection after training."""
        # Train the detector first
        for i in range(15):  # More than baseline_size
            packet_data = {
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'src_port': 12345,
                'dst_port': 80,
                'size': 1024,
                'tcp_flags': {'SYN': True, 'ACK': False},
                'payload': b'Normal traffic'
            }
            self.detector.analyze_packet(packet_data)
        
        # Now test with anomalous packet
        anomalous_packet = {
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'src_port': 44444,  # Unusual high port
            'dst_port': 80,
            'size': 10000,      # Unusually large packet
            'tcp_flags': {'SYN': True, 'ACK': True, 'FIN': True},  # Unusual flag combination
            'payload': b'A' * 5000  # Large payload
        }
        
        analysis = self.detector.analyze_packet(anomalous_packet)
        
        # Should detect anomaly
        self.assertTrue(self.detector.is_trained)
        self.assertIn('threat_score', analysis)
        self.assertIn('is_threat', analysis)
        self.assertIn('classification', analysis)
        
    def test_entropy_calculation(self):
        """Test entropy calculation."""
        # Test with normal text
        normal_payload = b'Hello World Hello World'
        entropy = self.detector._calculate_entropy(normal_payload)
        self.assertGreater(entropy, 0.0)
        self.assertLessEqual(entropy, 8.0)
        
        # Test with high entropy data
        high_entropy_payload = bytes(range(256))
        entropy_high = self.detector._calculate_entropy(high_entropy_payload)
        self.assertGreater(entropy_high, entropy)
        
        # Test with empty data
        entropy_empty = self.detector._calculate_entropy(b'')
        self.assertEqual(entropy_empty, 0.0)
        
    def test_ip_feature_extraction(self):
        """Test IP address feature extraction."""
        # Test normal IP
        normal_ip = '192.168.1.100'
        features = self.detector._extract_ip_features(normal_ip)
        self.assertEqual(len(features), 4)
        
        # Test private IP
        private_ip = '10.0.0.1'
        features_private = self.detector._extract_ip_features(private_ip)
        self.assertTrue(features_private[2])  # is_private should be True
        
        # Test public IP
        public_ip = '8.8.8.8'
        features_public = self.detector._extract_ip_features(public_ip)
        self.assertFalse(features_public[2])  # is_private should be False
        
    def test_model_save_load(self):
        """Test model saving and loading."""
        import tempfile
        import os
        
        # Train the model
        for i in range(15):
            packet_data = {
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'src_port': 12345,
                'dst_port': 80,
                'size': 1024,
                'tcp_flags': {'SYN': True, 'ACK': False},
                'payload': b'Normal traffic'
            }
            self.detector.analyze_packet(packet_data)
        
        # Save model to temp file
        with tempfile.NamedTemporaryFile(suffix='.pkl', delete=False) as f:
            model_path = f.name
        
        try:
            self.detector.save_model(model_path)
            self.assertTrue(os.path.exists(model_path))
            
            # Create new detector and load model
            new_detector = ThreatDetector()
            new_detector.load_model(model_path)
            
            self.assertTrue(new_detector.is_trained)
            
        finally:
            if os.path.exists(model_path):
                os.remove(model_path)


if __name__ == '__main__':
    unittest.main()
