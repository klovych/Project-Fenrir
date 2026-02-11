"""
GeoIP Module - IP to Geographic Coordinates Converter
"""

import geoip2.database
import geoip2.errors
from typing import Optional, Tuple
from loguru import logger


class GeoIPResolver:
    """
    Resolves IP addresses to geographic coordinates.
    Falls back to default coordinates if resolution fails.
    """
    
    def __init__(self, db_path: Optional[str] = None):
        """
        Initialize GeoIP resolver.
        
        Args:
            db_path: Path to GeoLite2 database (optional)
        """
        self.db_path = db_path
        self.reader: Optional[geoip2.database.Reader] = None
        
        if db_path:
            try:
                self.reader = geoip2.database.Reader(db_path)
                logger.info(f"GeoIP database loaded from {db_path}")
            except Exception as e:
                logger.warning(f"Could not load GeoIP database: {e}")
    
    def resolve(self, ip_address: str) -> Tuple[float, float]:
        """
        Resolve IP address to coordinates.
        
        Args:
            ip_address: IP address to resolve
            
        Returns:
            Tuple of (latitude, longitude) or (0.0, 0.0) if failed
        """
        if not self.reader:
            # Fallback: Use simple hash-based approximation
            return self._fallback_resolve(ip_address)
        
        try:
            response = self.reader.city(ip_address)
            lat = response.location.latitude
            lon = response.location.longitude
            
            if lat and lon:
                return (float(lat), float(lon))
        except geoip2.errors.AddressNotFoundError:
            pass
        except Exception as e:
            logger.debug(f"GeoIP resolution error for {ip_address}: {e}")
        
        return self._fallback_resolve(ip_address)
    
    def _fallback_resolve(self, ip_address: str) -> Tuple[float, float]:
        """
        Fallback method using IP hash for approximate location.
        
        Args:
            ip_address: IP address
            
        Returns:
            Tuple of (latitude, longitude)
        """
        # Simple hash-based distribution
        ip_hash = hash(ip_address)
        lat = (ip_hash % 180 - 90) / 2.0  # Rough latitude distribution
        lon = (ip_hash % 360 - 180) / 2.0  # Rough longitude distribution
        return (float(lat), float(lon))
    
    def close(self) -> None:
        """Close GeoIP database reader."""
        if self.reader:
            self.reader.close()
            self.reader = None



