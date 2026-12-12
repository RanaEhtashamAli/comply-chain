"""
Machine Learning Engine for ComplyChain threat detection.

This module provides ML-based anomaly detection using Isolation Forest
and other algorithms for GLBA compliance monitoring.
"""

import json
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional

if TYPE_CHECKING:
    from .drift import DriftDetector
    from .ensemble import EnsembleDetector
    from .velocity import VelocityDetector
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
from sklearn.preprocessing import StandardScaler

from ..config.logging_config import get_logger
from ..constants import ML_CONTAMINATION, ML_N_ESTIMATORS, ML_RANDOM_STATE
from ..exceptions import ModelTrainingError, ThreatScanException

logger = get_logger(__name__)


class MLEngine:
    """Machine Learning Engine for threat detection."""

    def __init__(self, model_path: Optional[Path] = None):
        """
        Initialize ML Engine.

        Args:
            model_path: Path to store/load ML models
        """
        self.model_path = Path(model_path) if model_path else Path("./models")
        self.model_path.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()

        # Optional enterprise extensions (attached via enable_* methods)
        # Annotated: each is assigned a real detector by the matching
        # enable_* method, and inferring the type from the None here made
        # those assignments type errors and the None checks dead code.
        self._ensemble: Optional[EnsembleDetector] = None
        self._drift: Optional[DriftDetector] = None
        self._velocity: Optional[VelocityDetector] = None

        self.model: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.feature_names: list[str] = []
        self.metrics: dict[str, float] = {}
        self._is_fitted: bool = False

        # Load existing model if available
        self._load_model()

    def _load_model(self) -> None:
        """Load existing model and scaler if available."""
        model_file = self.model_path / "isolation_forest.pkl"
        scaler_file = self.model_path / "scaler.pkl"
        metadata_file = self.model_path / "model_metadata.json"

        if model_file.exists() and scaler_file.exists():
            try:
                self.model = joblib.load(model_file)
                self.scaler = joblib.load(scaler_file)

                if metadata_file.exists():
                    with open(metadata_file) as f:
                        metadata = json.load(f)
                        self.feature_names = metadata.get("feature_names", [])
                        self.metrics = metadata.get("metrics", {})

                self._is_fitted = True
                logger.info("Loaded existing ML model and scaler")
            except Exception as e:
                logger.warning(f"Failed to load existing model: {e}")
                self._initialize_new_model()
        else:
            self._initialize_new_model()

    def _initialize_new_model(self) -> None:
        """Initialize new model and scaler."""
        self.model = IsolationForest(
            contamination=ML_CONTAMINATION,
            random_state=ML_RANDOM_STATE,
            n_estimators=ML_N_ESTIMATORS,
        )
        self.scaler = StandardScaler()
        logger.info("Initialized new ML model")

    def _extract_features(self, transaction: dict[str, Any]) -> np.ndarray:
        """
        Extract numerical features from transaction data.

        Args:
            transaction: Transaction data dictionary

        Returns:
            Feature array
        """
        features = []

        # Transaction amount features
        amount = float(transaction.get("amount", 0))
        features.extend(
            [
                amount,
                np.log1p(amount) if amount > 0 else 0,
                amount / 1000,  # Normalized amount
            ]
        )

        # Time-based features
        timestamp = transaction.get("timestamp", 0)
        if timestamp:
            features.extend(
                [
                    timestamp % 86400,  # Time of day
                    timestamp % 604800,  # Day of week
                    timestamp % 2592000,  # Day of month
                ]
            )
        else:
            features.extend([0, 0, 0])

        # Geographic features
        features.extend(
            [
                float(transaction.get("latitude", 0)),
                float(transaction.get("longitude", 0)),
            ]
        )

        # Account features
        features.extend(
            [
                float(transaction.get("account_age_days", 0)),
                float(transaction.get("transaction_count", 0)),
                float(transaction.get("avg_transaction_amount", 0)),
            ]
        )

        # Risk indicators
        risk_indicators = [
            "is_high_value",
            "is_cross_border",
            "is_wire_transfer",
            "is_new_recipient",
            "is_after_hours",
        ]

        for indicator in risk_indicators:
            features.append(float(transaction.get(indicator, False)))

        return np.array(features).reshape(1, -1)

    def train(
        self,
        training_data: list[dict[str, Any]],
        validation_data: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, float]:
        """
        Train the ML model on transaction data.

        Args:
            training_data: List of transaction dictionaries for training
            validation_data: Optional validation data for metrics

        Returns:
            Training metrics
        """
        if not training_data:
            raise ModelTrainingError("No training data provided")

        logger.info(f"Training ML model on {len(training_data)} transactions")

        # Two names, not one: the rows are a list and the matrix is an
        # ndarray, and reusing a single name for both made every later use
        # ambiguous to the checker.
        X_train_rows = []
        for transaction in training_data:
            features = self._extract_features(transaction)
            X_train_rows.append(features.flatten())
        X_train = np.array(X_train_rows)

        feature_names = [
            "amount",
            "log_amount",
            "normalized_amount",
            "time_of_day",
            "day_of_week",
            "day_of_month",
            "latitude",
            "longitude",
            "account_age",
            "transaction_count",
            "avg_amount",
            "is_high_value",
            "is_cross_border",
            "is_wire_transfer",
            "is_new_recipient",
            "is_after_hours",
        ]

        with self._lock:
            if self.scaler is None:
                raise ModelTrainingError("Scaler not initialized")
            X_train_scaled = self.scaler.fit_transform(X_train)

            if self.model is None:
                raise ModelTrainingError("Model not initialized")
            self.model.fit(X_train_scaled)
            self.feature_names = feature_names

            train_predictions = self.model.predict(X_train_scaled)
            train_scores = self.model.score_samples(X_train_scaled)

        metrics: dict[str, float] = {
            "training_samples": len(training_data),
            "anomaly_ratio": float(np.mean(train_predictions == -1)),
            "avg_anomaly_score": float(np.mean(train_scores)),
        }

        if validation_data:
            val_metrics = self._calculate_validation_metrics(validation_data)
            metrics.update(val_metrics)

        with self._lock:
            self.metrics = metrics
            self._is_fitted = True

        self._save_model()
        logger.info(f"Training completed. Metrics: {metrics}")
        return metrics

    def _calculate_validation_metrics(
        self, validation_data: list[dict[str, Any]]
    ) -> dict[str, float]:
        """Calculate validation metrics."""
        # Two names, as in train(): rows are a list, the matrix is an ndarray.
        X_val_rows = []
        y_true = []  # Assuming we have labels for validation

        for transaction in validation_data:
            features = self._extract_features(transaction)
            X_val_rows.append(features.flatten())
            y_true.append(transaction.get("is_anomaly", 0))

        X_val = np.array(X_val_rows)
        if self.scaler is None or self.model is None:
            raise ModelTrainingError("Model or scaler not initialized")
        X_val_scaled = self.scaler.transform(X_val)

        predictions = self.model.predict(X_val_scaled)
        scores = self.model.score_samples(X_val_scaled)

        # Convert predictions to binary (1 for anomaly, 0 for normal)
        y_pred = (predictions == -1).astype(int)

        # Calculate metrics
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_true, y_pred, average="binary", zero_division=0
        )

        try:
            auc = roc_auc_score(y_true, scores)
        except ValueError:
            auc = 0.5  # Default if only one class present

        return {
            "validation_samples": len(validation_data),
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "auc_score": auc,
            "val_anomaly_ratio": np.mean(y_pred),
        }

    def predict(self, transaction: dict[str, Any]) -> tuple[bool, float]:
        """
        Predict if a transaction is anomalous.

        Args:
            transaction: Transaction data dictionary

        Returns:
            Tuple of (is_anomaly, anomaly_score)
        """
        with self._lock:
            if self.model is None or self.scaler is None or not self._is_fitted:
                raise ThreatScanException("ML model not trained — call train() first")

            features = self._extract_features(transaction)
            features_scaled = self.scaler.transform(features)

            prediction = self.model.predict(features_scaled)[0]
            score = float(self.model.score_samples(features_scaled)[0])

        is_anomaly = bool(prediction == -1)
        return is_anomaly, score

    def _save_model(self) -> None:
        """Save model, scaler, and metadata."""
        try:
            # Save model
            model_file = self.model_path / "isolation_forest.pkl"
            joblib.dump(self.model, model_file)

            # Save scaler
            scaler_file = self.model_path / "scaler.pkl"
            joblib.dump(self.scaler, scaler_file)

            # Save metadata
            metadata = {
                "feature_names": self.feature_names,
                "metrics": self.metrics,
                "model_type": "IsolationForest",
                "scaler_type": "StandardScaler",
            }

            metadata_file = self.model_path / "model_metadata.json"
            with open(metadata_file, "w") as f:
                json.dump(metadata, f, indent=2)

            logger.info(f"Saved ML model to {self.model_path}")
        except Exception as e:
            raise ModelTrainingError(f"Failed to save model: {e}") from e

    def get_model_info(self) -> dict[str, Any]:
        """Get information about the current model."""
        return {
            "model_path": str(self.model_path),
            "is_trained": self._is_fitted,
            "feature_count": len(self.feature_names),
            "feature_names": self.feature_names,
            "metrics": self.metrics,
        }

    # ------------------------------------------------------------------
    # Opt-in enterprise extensions
    # ------------------------------------------------------------------

    def enable_ensemble(self, contamination: float = 0.1) -> "MLEngine":
        """Attach an EnsembleDetector; it trains whenever train() is called."""
        from .ensemble import EnsembleDetector

        with self._lock:
            self._ensemble = EnsembleDetector(contamination=contamination)
        return self

    def enable_drift_detection(
        self,
        threshold: float = 50.0,
        on_drift: Optional[Callable] = None,
    ) -> "MLEngine":
        """Attach a DriftDetector; each predict() call feeds it a score."""
        from .drift import DriftDetector

        with self._lock:
            self._drift = DriftDetector(threshold=threshold, on_drift=on_drift)
        return self

    def enable_velocity(
        self,
        window_seconds: int = 86_400,
        max_count_threshold: int = 10,
        max_total_threshold: float = 50_000.0,
    ) -> "VelocityDetector":
        """Attach a VelocityDetector and return it for direct use."""
        from .velocity import VelocityDetector

        vd = VelocityDetector(
            window_seconds=window_seconds,
            max_count_threshold=max_count_threshold,
            max_total_threshold=max_total_threshold,
        )
        with self._lock:
            self._velocity = vd
        return vd
