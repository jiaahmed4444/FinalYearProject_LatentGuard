# Reconstruction Error Scoring Implementation

## Overview

This implementation provides an ML-based reconstruction error scoring system for LatentGuard's drift detection. It calculates autoencoder reconstruction errors for incoming requests to identify anomalies and trigger model retraining.

## Components Implemented

### 1. Scoring Module (`ml/app/scoring.py`)

A self-contained module for autoencoder-based anomaly scoring with the following key features:

**Class: `ReconstructionScorer`**
- Lazy-loads the trained autoencoder model from `ml/models/autoencoder.keras`
- Loads the feature scaler from `ml/models/autoencoder_scaler.pkl`
- Reads model metadata from `ml/models/autoencoder.json`

**Methods:**
- `load()`: Load models from disk (cached, called once)
- `calculate_reconstruction_error(features)`: Raw MSE-based reconstruction error
- `normalize_error(error)`: Normalize error to [0, 1] using formula: `min(1.0, error / (2.0 * threshold))`
- `score(features)`: Full pipeline returning dict with:
  - `reconstruction_error`: Raw error value
  - `normalized_score`: Normalized to [0, 1]
  - `threshold`: Model's threshold for reference
  - `model_version`: Version string from metadata

**Global Functions:**
- `get_scorer()`: Get singleton scorer instance
- `score_features(features)`: Convenience wrapper

### 2. API Endpoint (`ml/app/api.py`)

Added authenticated endpoint `POST /api/score` for calculating reconstruction errors:

**Request Schema** (`ReconstructionScoreRequest`):
```json
{
  "request_id": "string",
  "method": "string",     // HTTP method (GET, POST, etc.)
  "path": "string",       // URL path
  "query": "string",      // Query string (optional)
  "body": "string/bytes"  // Request body (optional)
}
```

**Response Schema** (`ReconstructionScoreResponse`):
```json
{
  "request_id": "string",
  "autoencoder_error": 0.000123,    // Raw reconstruction error
  "normalized_score": 0.65,         // Normalized to [0, 1]
  "threshold": 0.000398,            // Model's p99 threshold
  "model_version": "ae-20260907",   // Model version identifier
  "is_anomaly": true                // If normalized_score >= 0.5
}
```

**Endpoint Behavior:**
1. Accepts request data (method, path, query, body)
2. Extracts features using existing feature extraction (`features.features_from_request`)
3. Calculates reconstruction error using `ReconstructionScorer`
4. Returns normalized score in [0, 1] range
5. Includes anomaly flag for convenience

**Feature Extraction:**
The endpoint uses the same feature extraction as the Go proxy to ensure train/serve parity:
- 7 original features: length, entropy, token_count, special_ratio, digit_ratio, uppercase_ratio, method_is_post
- 4 n-gram summary statistics: ngram3_entropy, ngram3_unique_ratio, ngram4_entropy, ngram4_unique_ratio

### 3. Drift Detector Updates (`ml/app/drift_detector.py`)

Enhanced drift detector that properly analyzes reconstruction errors:

**DriftDetector Class:**
- Loads autoencoder metadata (threshold, version, etc.)
- Queries MongoDB for recent requests within lookback window
- Analyzes `ml_score.autoencoder_error` field from requests

**Detection Logic:**
- Extracts reconstruction errors from `request.ml_score.autoencoder_error`
- Calculates: high-error count, drift ratio, mean error, p95 percentile
- **Drift threshold:** >20% of requests exceed model threshold (minimum 30 samples)
- Returns comprehensive analysis including:
  - `drift_detected`: Boolean flag
  - `drift_ratio`: Proportion of high-error requests
  - `high_error_count`: Count of anomalous requests
  - `mean_error`: Mean reconstruction error
  - `p95_error`: 95th percentile error
  - `model_version`: Version of model used

**Usage Example:**
```python
detector = DriftDetector()
analysis = detector.detect_drift(lookback_minutes=60)
if analysis["drift_detected"]:
    candidate = detector.create_candidate(analysis)
```

## Data Flow

```
1. Request arrives at Go proxy
   ↓
2. Proxy extracts features (normalizer.go)
   ↓
3. Proxy calls Python /score endpoint with features
   ↓
4. Python /score returns scores (anomaly_score, outlier_score, rule_score)
   ↓
5. Proxy stores request in MongoDB with ml_score populated
   ↓
6. Drift detector reads requests from MongoDB
   ↓
7. Detector analyzes reconstruction errors
   ↓
8. If drift detected, creates candidate model for retraining
```

## Feature Dimension Handling

The scoring module gracefully handles feature dimension mismatches:
- **Old models** (expecting 7 features): Truncates to first 7 features with one-time warning
- **New models** (expecting 11 features): Pads missing n-gram features with zeros for old requests

This ensures backward compatibility until models are retrained with new features.

## Normalization Formula

```
normalized_score = min(1.0, reconstruction_error / (2.0 * threshold))
```

Where:
- `reconstruction_error`: Mean squared error from autoencoder
- `threshold`: p99 error from training distribution (from autoencoder.json)
- Factor of 2: Scales so normal requests (p99) score ~0.5

**Score Interpretation:**
- 0.0-0.3: Normal traffic
- 0.3-0.7: Borderline (potential anomaly)
- 0.7-1.0: Likely anomaly

## Testing

The test suite in `ml/app/test_scoring.py` verifies:

1. **Model Loading** (`test_scorer_loads`):
   - Autoencoder model loads successfully
   - Metadata is read correctly

2. **Reconstruction Error** (`test_reconstruction_error`):
   - Calculates error for simple feature vectors
   - Error is non-negative float

3. **Normalization** (`test_normalization`):
   - Normalizes error to [0, 1]
   - No values exceed bounds

4. **Full Pipeline** (`test_full_scoring`):
   - End-to-end scoring works
   - All response fields present

5. **Feature Extraction** (`test_feature_extraction`):
   - Extracts 11 features from requests
   - Features are properly typed

6. **Request Scoring**:
   - Scores GET requests (`test_feature_extraction`)
   - Scores POST requests (`test_post_request_scoring`)
   - Scores potentially malicious requests (`test_malicious_request_scoring`)

**Run Tests:**
```bash
cd ml
python -m pytest app/test_scoring.py -v
# or with minimal pytest setup
python app/test_scoring.py
```

## Integration Points

### With Consensus Engine
The scoring module's normalized scores integrate seamlessly with the consensus engine:
- Autoencoder score: [0, 1] from `ReconstructionScorer.normalize_error()`
- HDBSCAN score: [0, 1] from clustering model
- Rule score: [0, 1] from Coraza rule hits
- Consensus: Weighted/majority/strict decision mode

### With Drift Detector
The drift detector uses reconstruction errors to identify distribution shifts:
- Monitors `ml_score.autoencoder_error` in requests
- Triggers retraining when drift ratio exceeds threshold
- Integrates with model promotion workflow

### With Go Proxy
The Go proxy calls `/score` endpoint with pre-extracted features:
- Proxy: Extracts features using normalizer.go
- Python: Calculates scores
- Proxy: Stores scores in MongoDB, makes final decision

## Configuration

**Environment Variables:**
- `MONGO_URI`: MongoDB connection (default: `mongodb://localhost:27017`)
- `MONGO_DB`: Database name (default: `latentguard`)
- `LOG_LEVEL`: Logging level (default: `INFO`)

**Model Files Required:**
- `ml/models/autoencoder.keras`: Trained autoencoder
- `ml/models/autoencoder_scaler.pkl`: Feature scaler
- `ml/models/autoencoder.json`: Model metadata

## Error Handling

The scoring module degrades gracefully when models are unavailable:

1. **Missing Models**: Returns 0.0 error with warning log
2. **Load Failure**: Continues with degraded mode
3. **Inference Error**: Caught and logged, returns 0.0
4. **Feature Mismatch**: Truncates/pads with warning until retrain

## Performance Notes

- **Lazy Loading**: Models loaded only on first use
- **JIT Warmup**: FastAPI startup calls dummy prediction to warm TensorFlow
- **Caching**: Singleton scorer instance reused across requests
- **Memory**: Model ~10-50MB, scaler ~1KB

## Known Limitations

1. **Manual ml_score Population**: Currently, the Go proxy must populate `ml_score.autoencoder_error`. Future work: automatic population via background task or proxy callback.

2. **Feature Dimension Migration**: When features expand from 7 to 11, old models truncate with warning. Full retraining required to use new features.

3. **Drift Threshold Static**: Currently >20% of requests above threshold. Future: adaptive threshold based on rolling baseline.

4. **No Concept Drift**: Only detects distribution shift, not novel attack patterns in normal distribution.

## Future Improvements

1. **Background Scoring**: Batch score old requests to backfill ml_score field
2. **Concept Drift Detection**: Augment with isolation forest for novel patterns
3. **Per-Path Scoring**: Separate thresholds for different endpoints
4. **Adaptive Thresholds**: Dynamic thresholds based on traffic profile
5. **Explainability**: Return feature importance (SHAP/LIME) for audit log
6. **Online Learning**: Continuous model updates without full retrain
