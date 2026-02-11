"""
ThreatDetector - Machine Learning Threat Detection Module
Uses Isolation Forest for anomaly detection in network traffic.
"""

import pickle
import os
from typing import Dict, Any, Optional, List
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from loguru import logger


class ThreatDetector:
    """
    ML-based threat detector using Isolation Forest.
    Trains on first 1000 packets if no model exists (baseline).
    """
    
    def __init__(self, model_path: str = "models/threat_model.pkl", baseline_size: int = 1000):
        """
        Initialize ThreatDetector.
        
        Args:
            model_path: Path to save/load model
            baseline_size: Number of packets for baseline training
        """
        self.model_path = model_path
        self.baseline_size = baseline_size
        self.model: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.baseline_data: List[Dict[str, Any]] = []
        self.is_trained = False
        
        # Create models directory if it doesn't exist
        model_dir = os.path.dirname(model_path)
        if model_dir:
            os.makedirs(model_dir, exist_ok=True)
        
        # Try to load existing model
        self._load_model()
    
    def _load_model(self) -> None:
        """Load pre-trained model and scaler if they exist."""
        try:
            if os.path.exists(self.model_path):
                with open(self.model_path, 'rb') as f:
                    data = pickle.load(f)
                    self.model = data['model']
                    self.scaler = data['scaler']
                    self.is_trained = True
                logger.info(f"Loaded model from {self.model_path}")
        except Exception as e:
            logger.warning(f"Could not load model: {e}")
    
    def _save_model(self) -> None:
        """Save trained model and scaler."""
        try:
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            with open(self.model_path, 'wb') as f:
                pickle.dump({
                    'model': self.model,
                    'scaler': self.scaler
                }, f)
            logger.info(f"Model saved to {self.model_path}")
        except Exception as e:
            logger.error(f"Failed to save model: {e}")
    
    def _extract_features(self, packet_data: Dict[str, Any]) -> np.ndarray:
        """
        Extract numerical features from packet data.
        
        Args:
            packet_data: Packet information dictionary
            
        Returns:
            Feature vector as numpy array
        """
        features = []
        
        # Basic features
        features.append(packet_data.get('packet_size', 0))
        features.append(packet_data.get('src_port', 0) or 0)
        features.append(packet_data.get('dst_port', 0) or 0)
        features.append(packet_data.get('protocol', 0))
        features.append(packet_data.get('entropy', 0.0))
        
        # TCP flags (binary features)
        tcp_flags = packet_data.get('tcp_flags', {})
        features.append(1.0 if tcp_flags.get('SYN', False) else 0.0)
        features.append(1.0 if tcp_flags.get('ACK', False) else 0.0)
        features.append(1.0 if tcp_flags.get('FIN', False) else 0.0)
        features.append(1.0 if tcp_flags.get('RST', False) else 0.0)
        features.append(1.0 if tcp_flags.get('PSH', False) else 0.0)
        features.append(1.0 if tcp_flags.get('URG', False) else 0.0)
        
        # Port-based features (common attack ports)
        dst_port = packet_data.get('dst_port', 0) or 0
        features.append(1.0 if dst_port in [22, 23, 80, 443, 3389, 5432] else 0.0)
        
        # Size-based anomaly indicators
        packet_size = packet_data.get('packet_size', 0)
        features.append(1.0 if packet_size > 1500 else 0.0)  # Jumbo frames
        features.append(1.0 if packet_size < 60 else 0.0)   # Tiny packets
        
        return np.array(features, dtype=np.float64)
    
    def _prepare_training_data(self) -> Optional[np.ndarray]:
        """
        Prepare training data from baseline packets.
        
        Returns:
            Feature matrix or None if insufficient data
        """
        if len(self.baseline_data) < self.baseline_size:
            return None
        
        feature_vectors = []
        for packet in self.baseline_data[:self.baseline_size]:
            features = self._extract_features(packet)
            feature_vectors.append(features)
        
        return np.array(feature_vectors)
    
    def train_baseline(self) -> bool:
        """
        Train model on baseline data.
        
        Returns:
            True if training successful, False otherwise
        """
        if len(self.baseline_data) < self.baseline_size:
            logger.warning(f"Insufficient baseline data: {len(self.baseline_data)}/{self.baseline_size}")
            return False
        
        try:
            # Prepare training data
            X = self._prepare_training_data()
            if X is None:
                return False
            
            # Scale features
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)
            
            # Train Isolation Forest
            self.model = IsolationForest(
                n_estimators=100,
                contamination=0.1,  # Expect 10% anomalies
                random_state=42,
                n_jobs=-1
            )
            self.model.fit(X_scaled)
            
            self.is_trained = True
            logger.info(f"Model trained on {len(self.baseline_data)} baseline packets")
            
            # Save model
            self._save_model()
            
            # Clear baseline data after training
            self.baseline_data = []
            
            return True
            
        except Exception as e:
            logger.error(f"Training failed: {e}")
            return False
    
    def analyze_packet(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze packet for threats.
        
        Args:
            packet_data: Packet information dictionary
            
        Returns:
            Analysis result with threat score and classification
        """
        result = {
            'is_threat': False,
            'threat_score': 0.0,
            'anomaly_score': 0.0,
            'classification': 'Normal'
        }
        
        # If model not trained, collect baseline data
        if not self.is_trained:
            self.baseline_data.append(packet_data)
            
            if len(self.baseline_data) >= self.baseline_size:
                logger.info("Baseline size reached, training model...")
                self.train_baseline()
            
            # Return neutral result during baseline collection
            result['classification'] = 'Baseline Collection'
            return result
        
        try:
            # Extract features
            features = self._extract_features(packet_data)
            features = features.reshape(1, -1)
            
            # Scale features
            if self.scaler:
                features_scaled = self.scaler.transform(features)
            else:
                features_scaled = features
            
            # Predict anomaly
            if self.model:
                prediction = self.model.predict(features_scaled)[0]
                anomaly_score = self.model.score_samples(features_scaled)[0]
                
                # Normalize anomaly score to 0-100 threat score
                # Lower scores = more anomalous
                threat_score = max(0, min(100, (anomaly_score + 0.5) * 100))
                
                result['anomaly_score'] = float(anomaly_score)
                result['threat_score'] = float(threat_score)
                
                # Prediction: -1 = anomaly, 1 = normal
                if prediction == -1:
                    result['is_threat'] = True
                    result['classification'] = 'Anomaly Detected'
                else:
                    result['classification'] = 'Normal'
                
                # Adjust threat score based on classification
                if result['is_threat']:
                    result['threat_score'] = max(50, result['threat_score'])
            
        except Exception as e:
            logger.error(f"Analysis error: {e}")
            result['classification'] = 'Analysis Error'
        
        return result

