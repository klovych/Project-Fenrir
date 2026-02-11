"""
Test Configuration Module
Tests for config.py functionality
"""

import unittest
import tempfile
import os
import yaml
from core.config import Config


class TestConfig(unittest.TestCase):
    """Test cases for Config class."""
    
    def setUp(self):
        """Set up test environment."""
        self.temp_dir = tempfile.mkdtemp()
        self.config_path = os.path.join(self.temp_dir, 'test_config.yaml')
        
    def tearDown(self):
        """Clean up test environment."""
        if os.path.exists(self.config_path):
            os.remove(self.config_path)
        os.rmdir(self.temp_dir)
    
    def test_default_config_creation(self):
        """Test creation of default configuration."""
        config = Config(self.config_path)
        
        # Check that default values exist
        self.assertIsNotNone(config.get('database.path'))
        self.assertEqual(config.get('ml.baseline_size'), 1000)
        self.assertTrue(config.get('honeypot.enabled'))
        
    def test_config_loading(self):
        """Test loading configuration from file."""
        # Create test config file
        test_config = {
            'database': {'path': 'test.db'},
            'ml': {'baseline_size': 500}
        }
        
        with open(self.config_path, 'w') as f:
            yaml.dump(test_config, f)
        
        config = Config(self.config_path)
        self.assertEqual(config.get('database.path'), 'test.db')
        self.assertEqual(config.get('ml.baseline_size'), 500)
        
    def test_config_setting(self):
        """Test setting configuration values."""
        config = Config(self.config_path)
        
        config.set('database.path', 'new_test.db')
        self.assertEqual(config.get('database.path'), 'new_test.db')
        
    def test_config_validation(self):
        """Test configuration validation."""
        config = Config(self.config_path)
        
        # Valid config should pass
        errors = config.validate()
        self.assertEqual(len(errors), 0)
        
        # Invalid config should fail
        config.set('database.path', '')
        config.set('ml.baseline_size', 50)
        
        errors = config.validate()
        self.assertGreater(len(errors), 0)
        
    def test_default_values(self):
        """Test default value fallback."""
        config = Config(self.config_path)
        
        # Non-existent key should return default
        self.assertEqual(config.get('non.existent.key', 'default'), 'default')
        self.assertIsNone(config.get('non.existent.key'))


if __name__ == '__main__':
    unittest.main()
