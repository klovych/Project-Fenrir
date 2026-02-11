"""
Configuration module for Project Fenrir
Loads settings from config.yaml file.
"""

import os
import yaml
from typing import Dict, Any, List, Optional
from loguru import logger


class Config:
    """
    Configuration manager for the project.
    Loads and manages settings from config.yaml.
    """
    
    def __init__(self, config_path: str = "config.yaml"):
        """
        Set up the configuration manager.
        
        Args:
            config_path: Path to the config file
        """
        self.config_path = config_path
        self._config: Dict[str, Any] = {}
        self._load_config()
    
    def _load_config(self) -> None:
        """Load configuration from YAML file."""
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r', encoding='utf-8') as file:
                    self._config = yaml.safe_load(file) or {}
                logger.info(f"Configuration loaded from {self.config_path}")
            else:
                logger.warning(f"Config file {self.config_path} not found, using defaults")
                self._config = self._get_default_config()
                self._save_config()
        except Exception as e:
            logger.error(f"Error loading config: {e}")
            self._config = self._get_default_config()
    
    def _save_config(self) -> None:
        """Save current configuration to YAML file."""
        try:
            with open(self.config_path, 'w', encoding='utf-8') as file:
                yaml.dump(self._config, file, default_flow_style=False, indent=2)
            logger.info(f"Configuration saved to {self.config_path}")
        except Exception as e:
            logger.error(f"Error saving config: {e}")
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration values."""
        return {
            'database': {
                'path': 'data/threats.db',
                'backup_enabled': True,
                'backup_interval_hours': 24
            },
            'sniffer': {
                'interface': None,
                'promiscuous': True,
                'timeout': 1.0,
                'max_packet_size': 65535
            },
            'honeypot': {
                'enabled': True,
                'ports': [22, 80, 443, 3389],
                'bind_address': '0.0.0.0',
                'timeout': 5.0,
                'max_connections': 100
            },
            'ml': {
                'baseline_size': 1000,
                'contamination': 0.1,
                'random_state': 42,
                'model_save_path': 'models/threat_detector.pkl',
                'retrain_interval_hours': 24,
                'feature_scaling': True
            },
            'geoip': {
                'database_path': 'GeoLite2-City.mmdb',
                'fallback_location': [0.0, 0.0],
                'cache_size': 10000
            },
            'logging': {
                'level': 'INFO',
                'file_path': 'logs/system.log',
                'max_size_mb': 10,
                'backup_count': 7,
                'rotation': 'time',
                'format': '{time:YYYY-MM-DD HH:mm:ss} | {level} | {name}:{function}:{line} - {message}'
            },
            'dashboard': {
                'title': '🛡️ Project Fenrir - Network Threat Monitor',
                'page_icon': '🛡️',
                'layout': 'wide',
                'initial_sidebar_state': 'expanded',
                'auto_refresh_seconds': 3,
                'max_threats_display': 50,
                'recent_incidents_limit': 10
            },
            'performance': {
                'packet_queue_size': 10000,
                'processing_threads': 2,
                'batch_size': 100,
                'gc_interval_seconds': 300
            },
            'security': {
                'require_admin': True,
                'allowed_ips': [],
                'rate_limit_enabled': True,
                'max_requests_per_minute': 60
            },
            'alerts': {
                'enabled': True,
                'critical_threshold': 80.0,
                'webhook_url': '',
                'email_enabled': False,
                'email_smtp_server': '',
                'email_port': 587,
                'email_username': '',
                'email_password': '',
                'email_recipients': []
            },
            'development': {
                'debug_mode': False,
                'mock_network': False,
                'save_packets': False,
                'packet_dump_path': 'data/packet_dump.pcap'
            }
        }
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value using dot notation.
        
        Args:
            key: Configuration key (e.g., 'database.path')
            default: Default value if key not found
            
        Returns:
            Configuration value
        """
        keys = key.split('.')
        value = self._config
        
        try:
            for k in keys:
                value = value[k]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key: str, value: Any) -> None:
        """
        Set configuration value using dot notation.
        
        Args:
            key: Configuration key (e.g., 'database.path')
            value: Value to set
        """
        keys = key.split('.')
        config = self._config
        
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        config[keys[-1]] = value
        logger.debug(f"Configuration updated: {key} = {value}")
    
    def validate(self) -> List[str]:
        """
        Validate configuration values.
        
        Returns:
            List of validation errors
        """
        errors = []
        
        # Validate database path
        db_path = self.get('database.path')
        if not db_path:
            errors.append("Database path cannot be empty")
        
        # Validate honeypot ports
        ports = self.get('honeypot.ports')
        if not isinstance(ports, list) or not ports:
            errors.append("Honeypot ports must be a non-empty list")
        
        # Validate ML baseline size
        baseline_size = self.get('ml.baseline_size')
        if not isinstance(baseline_size, int) or baseline_size < 100:
            errors.append("ML baseline size must be at least 100")
        
        # Validate logging level
        log_level = self.get('logging.level')
        valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        if log_level not in valid_levels:
            errors.append(f"Logging level must be one of: {valid_levels}")
        
        return errors
    
    def reload(self) -> None:
        """Reload configuration from file."""
        self._load_config()
        logger.info("Configuration reloaded")
    
    def to_dict(self) -> Dict[str, Any]:
        """Get full configuration as dictionary."""
        return self._config.copy()


# Global configuration instance
config = Config()
