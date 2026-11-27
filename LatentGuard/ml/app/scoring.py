"""M4 Reconstruction Error Scoring Module.

This module provides functions to calculate autoencoder reconstruction errors
for incoming requests. The reconstruction error is used by the drift detector
to identify anomalies and trigger retraining.

The autoencoder is loaded from autoencoder.keras with metadata from
autoencoder.json. The reconstruction error is normalized to [0, 1] range
using the trained threshold as reference.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

import numpy as np

logger = logging.getLogger("latentguard.ml.scoring")

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
AE_PATH = MODELS_DIR / "autoencoder.keras"
AE_SCALER_PATH = MODELS_DIR / "autoencoder_scaler.pkl"
AE_META_PATH = MODELS_DIR / "autoencoder.json"


class ReconstructionScorer:
    """Calculates autoencoder reconstruction errors for anomaly detection."""

    def __init__(self) -> None:
        """Initialize the scorer. Models are loaded lazily on first use."""
        self._ae_model = None
        self._ae_scaler = None
        self._ae_threshold: Optional[float] = None
        self._ae_meta: dict = {}
        self._loaded = False

    def load(self) -> bool:
        """Load autoencoder and scaler from disk.

        Returns:
            True if models loaded successfully, False otherwise.
        """
        if self._loaded:
            return self._ae_model is not None

        try:
            if not AE_PATH.exists() or not AE_SCALER_PATH.exists():
                logger.warning("Autoencoder artifacts not found at %s", MODELS_DIR)
                self._loaded = True
                return False

            # Load the trained model
            from tensorflow import keras
            import joblib

            self._ae_model = keras.models.load_model(AE_PATH, compile=False)
            self._ae_scaler = joblib.load(AE_SCALER_PATH)

            # Load metadata
            if AE_META_PATH.exists():
                with open(AE_META_PATH) as f:
                    self._ae_meta = json.load(f)
                    self._ae_threshold = float(self._ae_meta.get("threshold", 0.0001))
            else:
                self._ae_threshold = 0.0001

            logger.info(
                "Autoencoder loaded: version=%s, threshold=%.6f",
                self._ae_meta.get("version", "unknown"),
                self._ae_threshold,
            )
            self._loaded = True
            return True

        except Exception as exc:
            logger.exception("Failed to load autoencoder: %s", exc)
            self._loaded = True
            return False

    def calculate_reconstruction_error(self, features: list[float]) -> float:
        """Calculate raw reconstruction error for a feature vector.

        Args:
            features: List of floats representing extracted request features.

        Returns:
            Raw reconstruction error (not normalized).
        """
        if not self.load() or self._ae_model is None:
            logger.warning("Autoencoder not loaded, returning 0.0")
            return 0.0

        try:
            x = np.array([features], dtype="float32")

            # Handle feature dimension mismatches (e.g., old models expecting 7 features)
            expected_dim = getattr(self._ae_scaler, "n_features_in_", x.shape[1])
            if x.shape[1] != expected_dim:
                if x.shape[1] > expected_dim:
                    x = x[:, :expected_dim]
                else:
                    pad = np.zeros((1, expected_dim - x.shape[1]), dtype="float32")
                    x = np.concatenate([x, pad], axis=1)

            # Scale features
            xs = self._ae_scaler.transform(x).astype("float32")

            # Get reconstruction from autoencoder
            recon = np.asarray(self._ae_model(xs, training=False))

            # Calculate mean squared error
            err = float(np.mean(np.square(xs - recon), axis=1)[0])
            return err

        except Exception as exc:
            logger.exception("Error calculating reconstruction error: %s", exc)
            return 0.0

    def normalize_error(self, reconstruction_error: float) -> float:
        """Normalize reconstruction error to [0, 1] range.

        Uses the threshold from the trained model as reference. The
        normalization formula is: normalized = min(1.0, error / (2 * threshold))

        Args:
            reconstruction_error: Raw reconstruction error.

        Returns:
            Normalized score in [0, 1] range.
        """
        if self._ae_threshold is None:
            self.load()

        threshold = self._ae_threshold or 1e-6
        # Scale by 2x the threshold so normal requests (within p99) score < 0.5
        normalized = reconstruction_error / (2.0 * threshold)
        return float(min(1.0, max(0.0, normalized)))

    def score(self, features: list[float]) -> dict:
        """Calculate reconstruction error and return normalized score.

        Args:
            features: List of floats representing extracted request features.

        Returns:
            Dictionary with:
                - reconstruction_error: Raw error value
                - normalized_score: Error normalized to [0, 1]
                - threshold: The model's threshold for reference
        """
        reconstruction_error = self.calculate_reconstruction_error(features)
        normalized_score = self.normalize_error(reconstruction_error)

        return {
            "reconstruction_error": reconstruction_error,
            "normalized_score": normalized_score,
            "threshold": self._ae_threshold or 0.0,
            "model_version": self._ae_meta.get("version", "unknown"),
        }

    def get_threshold(self) -> float:
        """Get the trained model's threshold."""
        if not self.load():
            return 0.0
        return self._ae_threshold or 0.0


# Global singleton instance
_scorer: Optional[ReconstructionScorer] = None


def get_scorer() -> ReconstructionScorer:
    """Get the global reconstruction scorer instance."""
    global _scorer
    if _scorer is None:
        _scorer = ReconstructionScorer()
    return _scorer


def reset_scorer() -> None:
    """Drop the cached scorer so the next get_scorer() reloads from disk.

    This module duplicates models._Store's own AE load (originally for M11
    drift detection) but, unlike _Store, was never wired into the promotion
    reload path -- after promote(), main.py's /score kept calling the live,
    reloaded _Store for the actual block/allow decision (correct), but this
    singleton kept serving the OLD model's metadata into the displayed
    ml_score object and into drift detection, silently misleading both.
    Call this wherever _Store.reload() is called.
    """
    global _scorer
    _scorer = None


def score_features(features: list[float]) -> dict:
    """Convenience function to score features using the global scorer."""
    return get_scorer().score(features)
