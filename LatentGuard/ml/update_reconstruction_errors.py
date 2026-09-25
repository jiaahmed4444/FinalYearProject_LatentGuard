#!/usr/bin/env python3
"""
Update MongoDB audit log with autoencoder reconstruction errors.

This script reads recent requests from MongoDB and calculates reconstruction
errors using the trained autoencoder, updating ml_score to be an object
containing the reconstruction error instead of just a float.
"""
import sys
sys.path.insert(0, '/app')

from datetime import datetime, timedelta
from pymongo import MongoClient
import logging
import json
from pathlib import Path

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def get_autoencoder_metadata():
    """Load autoencoder metadata"""
    ae_meta_path = Path("/app/models/autoencoder.json")
    if ae_meta_path.exists():
        with open(ae_meta_path) as f:
            return json.load(f)
    return {"threshold": 0.0001}

def load_reconstruction_scorer():
    """Load the reconstruction scorer module"""
    try:
        from app.scoring import get_scorer
        return get_scorer()
    except ImportError as e:
        logger.warning(f"Could not import scorer: {e}")
        return None

def extract_feature_vector(request):
    """Extract feature vector from a request record"""
    features = request.get('features', {})
    try:
        vec = [
            float(features.get('length', 0)),
            float(features.get('entropy', 0)),
            float(features.get('token_count', 0)),
            float(features.get('special_ratio', 0)),
            float(features.get('digit_ratio', 0)),
            float(features.get('uppercase_ratio', 0)),
            1.0 if features.get('method_is_post') else 0.0,
            float(features.get('ngram3_entropy', 0)),
            float(features.get('ngram3_unique_ratio', 0)),
            float(features.get('ngram4_entropy', 0)),
            float(features.get('ngram4_unique_ratio', 0)),
        ]
        return vec
    except (TypeError, ValueError) as e:
        logger.warning(f"Error extracting features: {e}")
        return None

def update_ml_scores(hours=6):
    """Update ml_score for recent requests with reconstruction errors"""

    # Load scorer
    scorer = load_reconstruction_scorer()
    if not scorer:
        logger.error("Could not load scorer, aborting")
        return False

    # Load metadata
    ae_meta = get_autoencoder_metadata()
    threshold = ae_meta.get("threshold", 0.0001)
    logger.info(f"Using threshold: {threshold}")

    # Connect to MongoDB
    client = MongoClient('mongodb://localhost:27017', serverSelectionTimeoutMS=5000)
    try:
        db = client['latentguard']
        requests_col = db['requests']

        # Get requests from last N hours
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        query = {'timestamp': {'$gte': cutoff}}

        requests = list(requests_col.find(query).sort('timestamp', -1))
        logger.info(f"Found {len(requests)} requests to update")

        updated = 0
        errors = 0

        for req in requests:
            try:
                # Skip if already has reconstruction error
                ml_score = req.get('ml_score')
                if isinstance(ml_score, dict) and 'autoencoder_error' in ml_score:
                    continue

                # Extract features and calculate error
                feature_vec = extract_feature_vector(req)
                if feature_vec is None:
                    continue

                score_result = scorer.score(feature_vec)

                # Update the request with new ml_score object
                new_ml_score = {
                    'autoencoder_error': round(score_result['reconstruction_error'], 6),
                    'normalized_score': round(score_result['normalized_score'], 4),
                    'threshold': threshold,
                    'model_version': ae_meta.get('version', 'unknown'),
                }

                requests_col.update_one(
                    {'_id': req['_id']},
                    {'$set': {'ml_score': new_ml_score}}
                )
                updated += 1

                # Log progress
                if (updated + errors) % 100 == 0:
                    logger.info(f"Progress: {updated} updated, {errors} errors")

            except Exception as e:
                logger.error(f"Error processing request {req.get('request_id')}: {e}")
                errors += 1

        logger.info(f"✅ Complete: {updated} updated, {errors} errors")
        return True

    except Exception as e:
        logger.error(f"MongoDB connection failed: {e}")
        return False
    finally:
        client.close()

if __name__ == '__main__':
    import os
    hours = int(os.environ.get('UPDATE_HOURS', '6'))
    success = update_ml_scores(hours=hours)
    sys.exit(0 if success else 1)
