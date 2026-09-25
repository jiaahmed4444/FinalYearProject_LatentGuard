#!/usr/bin/env python3
"""
Drift Detection Service for LatentGuard
Continuously monitors audit log for drift patterns and creates candidate models

This detector watches for increases in autoencoder reconstruction errors, which
indicate that recent traffic patterns diverge from the training distribution.
When drift is detected (>20% of requests exceed the reconstruction error threshold),
a candidate model is created for retraining.
"""

import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Optional
from pymongo import MongoClient
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class DriftDetector:
    """Detects distribution drift in request reconstruction errors."""

    def __init__(self, mongo_url: Optional[str] = None):
        """Initialize drift detector with MongoDB connection.

        Args:
            mongo_url: MongoDB connection URI. Defaults to MONGO_URI env var
                      or 'mongodb://localhost:27017'.
        """
        if mongo_url is None:
            mongo_url = os.environ.get("MONGO_URI", "mongodb://localhost:27017")

        self.mongo_url = mongo_url
        self.client = MongoClient(mongo_url)
        self.db = self.client[os.environ.get("MONGO_DB", "latentguard")]
        self.requests_col = self.db['requests']
        self.candidates_col = self.db.get_collection('candidates')
        self.models_dir = Path(__file__).parent.parent / "models"
        self.ae_meta = self._load_ae_metadata()
        self.threshold = self.ae_meta.get("threshold", 0.0001)

    def _load_ae_metadata(self) -> dict:
        """Load autoencoder metadata from model file.

        Returns:
            Dictionary with model metadata including threshold, version, etc.
        """
        ae_path = self.models_dir / "autoencoder.json"
        if ae_path.exists():
            try:
                with open(ae_path) as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Failed to load autoencoder metadata: {e}")
        return {"threshold": 0.0001}

    def detect_drift(self, lookback_minutes: int = 60) -> Dict:
        """
        Detect drift by analyzing recent requests' reconstruction errors.

        Looks for a significant increase in the proportion of requests with
        reconstruction errors above the model's threshold.

        Args:
            lookback_minutes: How far back to analyze (default 60 minutes)

        Returns:
            Dictionary with drift analysis:
                - drift_detected: bool, True if >20% requests exceed threshold
                - drift_ratio: float, proportion of high-error requests
                - high_error_count: int, count of requests exceeding threshold
                - total_analyzed: int, total requests analyzed
                - threshold: float, model's reconstruction error threshold
                - mean_error: float, mean reconstruction error
                - p95_error: float, 95th percentile reconstruction error
                - lookback_minutes: int, analysis window size
        """
        cutoff_time = datetime.utcnow() - timedelta(minutes=lookback_minutes)

        # Get recent requests with their reconstruction errors
        try:
            recent_requests = list(self.requests_col.find({
                "timestamp": {"$gte": cutoff_time}
            }).sort("timestamp", -1).limit(1000))
        except Exception as e:
            logger.error(f"MongoDB query failed: {e}")
            return {
                "drift_detected": False,
                "reason": f"Database error: {str(e)}",
                "lookback_minutes": lookback_minutes,
            }

        if not recent_requests:
            return {
                "drift_detected": False,
                "reason": "No recent requests found",
                "lookback_minutes": lookback_minutes,
            }

        # Analyze reconstruction errors
        high_error_count = 0
        total_count = len(recent_requests)
        errors = []

        for req in recent_requests:
            # Try to get reconstruction error from ml_score
            ml_score = req.get("ml_score") or {}
            if isinstance(ml_score, dict):
                recon_error = ml_score.get("autoencoder_error", 0.0)
            else:
                recon_error = 0.0

            errors.append(recon_error)

            if recon_error > self.threshold:
                high_error_count += 1

        # Calculate statistics
        drift_ratio = high_error_count / total_count if total_count > 0 else 0
        mean_error = sum(errors) / len(errors) if errors else 0.0

        # Calculate 95th percentile
        sorted_errors = sorted(errors)
        p95_idx = int(0.95 * len(sorted_errors)) if sorted_errors else 0
        p95_error = sorted_errors[p95_idx] if 0 <= p95_idx < len(sorted_errors) else 0.0

        # Drift threshold: if >20% requests have high reconstruction error
        drift_detected = drift_ratio > 0.20 and total_count >= 30

        logger.info(
            f"Drift analysis: {high_error_count}/{total_count} requests above threshold "
            f"(ratio={drift_ratio:.2%}), mean={mean_error:.6f}, p95={p95_error:.6f}"
        )

        return {
            "drift_detected": drift_detected,
            "drift_ratio": drift_ratio,
            "high_error_count": high_error_count,
            "total_analyzed": total_count,
            "threshold": self.threshold,
            "mean_error": mean_error,
            "p95_error": p95_error,
            "lookback_minutes": lookback_minutes,
            "model_version": self.ae_meta.get("version", "unknown"),
        }

    def create_candidate(self, drift_analysis: Dict) -> Optional[str]:
        """
        Create a candidate model for retraining if drift detected
        Returns: candidate ID or None
        """
        if not drift_analysis.get("drift_detected"):
            return None

        # Check if candidate already exists (within last 2 hours)
        recent_candidate = self.candidates_col.find_one({
            "created": {"$gte": datetime.utcnow() - timedelta(hours=2)},
            "status": {"$in": ["pending", "approved"]}
        })

        if recent_candidate:
            logger.info(f"Candidate already exists: {recent_candidate['_id']}")
            return str(recent_candidate['_id'])

        # Create new candidate
        candidate = {
            "status": "pending",
            "source": "drift_detection",
            "created": datetime.utcnow(),
            "triggered_by": "automated_drift_detector",
            "drift_analysis": drift_analysis,
            "version": self._get_next_version(),
            "samples_analyzed": drift_analysis.get("total_analyzed", 0),
            "drift_ratio": drift_analysis.get("drift_ratio", 0),
            "approved": False,
            "actions": [],
        }

        result = self.candidates_col.insert_one(candidate)
        logger.info(f"✅ Candidate created: {result.inserted_id}")
        return str(result.inserted_id)

    def _get_next_version(self) -> str:
        """Generate next candidate version number"""
        latest = self.candidates_col.find_one(sort=[("created", -1)])
        if latest and "version" in latest:
            version_num = int(latest["version"].split("-")[-1]) + 1
        else:
            version_num = 1
        return f"candidate-{version_num:04d}"

    def run_continuous(self, check_interval: int = 300):
        """
        Run drift detection continuously
        check_interval: seconds between drift checks
        """
        logger.info("🔄 Starting drift detection service...")

        check_count = 0
        while True:
            try:
                check_count += 1
                logger.info(f"\n📊 Drift check #{check_count} at {datetime.utcnow()}")

                # Detect drift
                drift_analysis = self.detect_drift(lookback_minutes=60)
                logger.info(f"   Drift detected: {drift_analysis['drift_detected']}")
                logger.info(f"   Drift ratio: {drift_analysis.get('drift_ratio', 0):.2%}")
                logger.info(f"   High error count: {drift_analysis.get('high_error_count', 0)}/{drift_analysis.get('total_analyzed', 0)}")

                # Create candidate if drift detected
                if drift_analysis.get("drift_detected"):
                    candidate_id = self.create_candidate(drift_analysis)
                    if candidate_id:
                        logger.info(f"   ✅ Candidate created: {candidate_id}")

                # Wait before next check
                logger.info(f"   ⏳ Next check in {check_interval}s...")
                time.sleep(check_interval)

            except Exception as e:
                logger.error(f"❌ Error in drift detection: {e}")
                time.sleep(check_interval)


def main():
    """Run drift detector"""
    detector = DriftDetector()
    detector.run_continuous(check_interval=300)  # Check every 5 minutes


if __name__ == "__main__":
    main()
