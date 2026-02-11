"""
Enhanced Logging Module
Centralized logging configuration with rotation and structured logging
"""

import sys
import os
from typing import Optional
from loguru import logger
from core.config import config


class FenrirLogger:
    """
    Enhanced logger for Project Fenrir with structured logging and rotation.
    """
    
    def __init__(self):
        """Initialize logger with configuration."""
        self._setup_logging()
    
    def _setup_logging(self):
        """Setup logging configuration from config file."""
        # Remove default handler
        logger.remove()
        
        # Get configuration
        log_level = config.get('logging.level', 'INFO')
        log_file = config.get('logging.file_path', 'logs/system.log')
        log_format = config.get('logging.format', 
                               '{time:YYYY-MM-DD HH:mm:ss} | {level} | {name}:{function}:{line} - {message}')
        max_size = config.get('logging.max_size_mb', 10)
        backup_count = config.get('logging.backup_count', 7)
        
        # Ensure logs directory exists
        log_dir = os.path.dirname(log_file)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)
        
        # Console handler with colors
        logger.add(
            sys.stdout,
            format=log_format,
            level=log_level,
            colorize=True,
            backtrace=True,
            diagnose=True
        )
        
        # File handler with rotation
        logger.add(
            log_file,
            format=log_format,
            level=log_level,
            rotation=f"{max_size} MB",
            retention=backup_count,
            compression="zip",
            backtrace=True,
            diagnose=True,
            encoding="utf-8"
        )
        
        # Error file handler for critical errors
        error_log_file = log_file.replace('.log', '_errors.log')
        logger.add(
            error_log_file,
            format=log_format,
            level="ERROR",
            rotation=f"{max_size} MB",
            retention=backup_count,
            compression="zip",
            backtrace=True,
            diagnose=True,
            encoding="utf-8"
        )
        
        logger.info("Logger initialized successfully")
    
    def get_logger(self, name: Optional[str] = None):
        """
        Get logger instance with optional name.
        
        Args:
            name: Logger name (module name)
            
        Returns:
            Logger instance
        """
        if name:
            return logger.bind(name=name)
        return logger
    
    def log_system_info(self):
        """Log system information at startup."""
        import platform
        import sys
        
        logger.info("=" * 50)
        logger.info("🛡️ Project Fenrir - System Startup")
        logger.info("=" * 50)
        logger.info(f"Python Version: {sys.version}")
        logger.info(f"Platform: {platform.platform()}")
        logger.info(f"Architecture: {platform.architecture()[0]}")
        logger.info(f"Processor: {platform.processor()}")
        
        # Log configuration
        logger.info("Configuration loaded:")
        logger.info(f"  Database: {config.get('database.path')}")
        logger.info(f"  Honeypot Ports: {config.get('honeypot.ports')}")
        logger.info(f"  ML Baseline Size: {config.get('ml.baseline_size')}")
        logger.info(f"  Log Level: {config.get('logging.level')}")
        
        logger.info("=" * 50)
    
    def log_security_event(self, event_type: str, details: dict, severity: str = "INFO"):
        """
        Log security events with structured data.
        
        Args:
            event_type: Type of security event
            details: Event details dictionary
            severity: Event severity level
        """
        security_logger = logger.bind(security=True)
        
        log_message = f"SECURITY_EVENT: {event_type}"
        
        if severity.upper() == "CRITICAL":
            security_logger.critical(log_message, extra=details)
        elif severity.upper() == "ERROR":
            security_logger.error(log_message, extra=details)
        elif severity.upper() == "WARNING":
            security_logger.warning(log_message, extra=details)
        else:
            security_logger.info(log_message, extra=details)
    
    def log_performance(self, operation: str, duration: float, details: dict = None):
        """
        Log performance metrics.
        
        Args:
            operation: Operation name
            duration: Duration in seconds
            details: Additional details
        """
        perf_logger = logger.bind(performance=True)
        
        message = f"PERFORMANCE: {operation} completed in {duration:.3f}s"
        
        if details:
            perf_logger.info(message, extra=details)
        else:
            perf_logger.info(message)
    
    def log_network_activity(self, activity_type: str, details: dict):
        """
        Log network activity events.
        
        Args:
            activity_type: Type of network activity
            details: Activity details
        """
        net_logger = logger.bind(network=True)
        
        message = f"NETWORK: {activity_type}"
        net_logger.debug(message, extra=details)
    
    def log_ml_event(self, event_type: str, details: dict):
        """
        Log machine learning events.
        
        Args:
            event_type: Type of ML event
            details: Event details
        """
        ml_logger = logger.bind(ml=True)
        
        message = f"ML: {event_type}"
        ml_logger.info(message, extra=details)
    
    def create_error_report(self, error: Exception, context: dict = None) -> dict:
        """
        Create structured error report.
        
        Args:
            error: Exception object
            context: Additional context information
            
        Returns:
            Error report dictionary
        """
        import traceback
        
        error_report = {
            'error_type': type(error).__name__,
            'error_message': str(error),
            'traceback': traceback.format_exc(),
            'context': context or {}
        }
        
        logger.error("Error occurred", extra=error_report)
        
        return error_report
    
    def shutdown(self):
        """Graceful logger shutdown."""
        logger.info("🛡️ Project Fenrir - System Shutdown")
        logger.info("Logger shutting down...")


# Global logger instance
fenrir_logger = FenrirLogger()

# Convenience functions
def get_logger(name: Optional[str] = None):
    """Get logger instance."""
    return fenrir_logger.get_logger(name)

def log_security_event(event_type: str, details: dict, severity: str = "INFO"):
    """Log security event."""
    fenrir_logger.log_security_event(event_type, details, severity)

def log_performance(operation: str, duration: float, details: dict = None):
    """Log performance metrics."""
    fenrir_logger.log_performance(operation, duration, details)

def log_network_activity(activity_type: str, details: dict):
    """Log network activity."""
    fenrir_logger.log_network_activity(activity_type, details)

def log_ml_event(event_type: str, details: dict):
    """Log ML event."""
    fenrir_logger.log_ml_event(event_type, details)
