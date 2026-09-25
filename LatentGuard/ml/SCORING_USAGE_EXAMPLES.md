# Scoring Module Usage Examples

## Example 1: Direct Scoring Module Usage

Score a request using the scoring module directly:

```python
from ml.app.scoring import get_scorer
from ml.app.features import features_from_request

# Get the singleton scorer
scorer = get_scorer()

# Extract features from a request
features = features_from_request(
    method="GET",
    path="/api/users",
    raw_query="page=1&limit=10",
    body=None
)

# Convert to feature vector
feature_vec = features.to_vector()
print(f"Feature vector: {feature_vec}")

# Score the request
result = scorer.score(feature_vec)
print(f"Reconstruction error: {result['reconstruction_error']:.6f}")
print(f"Normalized score: {result['normalized_score']:.4f}")
print(f"Model version: {result['model_version']}")
print(f"Threshold: {result['threshold']:.6f}")
```

## Example 2: Using the API Endpoint

Call the authenticated API endpoint to score a request:

```bash
# Get authentication token first
TOKEN=$(curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your_password"}' \
  | jq -r '.access_token')

# Score a request
curl -X POST http://localhost:8000/api/score \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "request_id": "req_12345",
    "method": "GET",
    "path": "/api/users",
    "query": "page=1&limit=10",
    "body": null
  }'
```

**Response:**
```json
{
  "request_id": "req_12345",
  "autoencoder_error": 0.000012,
  "normalized_score": 0.3,
  "threshold": 0.000398,
  "model_version": "ae-20260907-063302",
  "is_anomaly": false
}
```

## Example 3: Batch Scoring Multiple Requests

Score multiple requests using Python:

```python
from ml.app.scoring import score_features
from ml.app.features import features_from_request

requests = [
    ("GET", "/api/users", "page=1", None),
    ("POST", "/login", "", "username=admin&password=test"),
    ("GET", "/search", "q=1' OR '1'='1", None),  # Potential SQLi
]

for method, path, query, body in requests:
    features = features_from_request(
        method=method,
        path=path,
        raw_query=query,
        body=body
    )
    
    result = score_features(features.to_vector())
    
    print(f"{method} {path}")
    print(f"  Error: {result['reconstruction_error']:.6f}")
    print(f"  Score: {result['normalized_score']:.4f}")
    print(f"  Anomaly: {'YES' if result['normalized_score'] >= 0.5 else 'NO'}")
```

## Example 4: Drift Detection

Use the drift detector to identify distribution shifts:

```python
from ml.app.drift_detector import DriftDetector

# Initialize detector
detector = DriftDetector()

# Run drift analysis
analysis = detector.detect_drift(lookback_minutes=60)

print(f"Drift detected: {analysis['drift_detected']}")
print(f"Drift ratio: {analysis['drift_ratio']:.2%}")
print(f"High error count: {analysis['high_error_count']}/{analysis['total_analyzed']}")
print(f"Mean error: {analysis['mean_error']:.6f}")
print(f"P95 error: {analysis['p95_error']:.6f}")

# Create candidate model if drift detected
if analysis['drift_detected']:
    candidate_id = detector.create_candidate(analysis)
    print(f"✓ Candidate model created: {candidate_id}")
else:
    print("✓ No drift detected, model is stable")
```

## Example 5: Scoring Malicious Requests

Score requests that look like attacks:

```python
from ml.app.scoring import get_scorer
from ml.app.features import features_from_request

scorer = get_scorer()
examples = [
    # SQL Injection
    ("GET", "/search", "q=1' OR '1'='1", None),
    
    # XSS
    ("GET", "/search", "q=<script>alert(1)</script>", None),
    
    # Path traversal
    ("GET", "/files", "path=../../../../etc/passwd", None),
    
    # Command injection
    ("GET", "/execute", "cmd=ls;cat /etc/passwd", None),
    
    # Large payload
    ("POST", "/upload", "", "x" * 100000),
]

for method, path, query, body in examples:
    features = features_from_request(method, path, query, body)
    result = scorer.score(features.to_vector())
    print(f"[{result['normalized_score']:.2f}] {method:4} {path:20} ({len(query or '')+len(body or '')} bytes)")
```

## Example 6: Monitoring Reconstruction Error Distribution

Track reconstruction error statistics over time:

```python
import json
from datetime import datetime, timedelta
from pymongo import MongoClient

# Connect to MongoDB
client = MongoClient("mongodb://localhost:27017")
db = client["latentguard"]
requests_col = db["requests"]

# Get requests from the last hour
cutoff = datetime.utcnow() - timedelta(hours=1)
requests = list(requests_col.find(
    {"timestamp": {"$gte": cutoff}},
    {"_id": 0, "ml_score": 1}
).limit(1000))

# Extract and analyze errors
errors = []
for req in requests:
    ml_score = req.get("ml_score") or {}
    if isinstance(ml_score, dict):
        error = ml_score.get("autoencoder_error", 0.0)
        errors.append(error)

# Calculate statistics
if errors:
    errors.sort()
    print(f"Total requests: {len(errors)}")
    print(f"Min error: {errors[0]:.6f}")
    print(f"Max error: {errors[-1]:.6f}")
    print(f"Mean error: {sum(errors)/len(errors):.6f}")
    print(f"Median (p50): {errors[len(errors)//2]:.6f}")
    print(f"P95 error: {errors[int(0.95*len(errors))]:.6f}")
    print(f"P99 error: {errors[int(0.99*len(errors))]:.6f}")
```

## Example 7: Continuous Monitoring

Run continuous monitoring in a background task:

```python
import asyncio
import logging
from datetime import datetime
from ml.app.drift_detector import DriftDetector

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

async def monitor_drift():
    """Monitor for drift every 5 minutes."""
    detector = DriftDetector()
    
    while True:
        try:
            analysis = detector.detect_drift(lookback_minutes=60)
            
            if analysis.get("drift_detected"):
                logger.warning(
                    f"⚠️  DRIFT DETECTED at {datetime.utcnow()}: "
                    f"{analysis['high_error_count']}/{analysis['total_analyzed']} "
                    f"requests exceed threshold (ratio={analysis['drift_ratio']:.2%})"
                )
                
                # Create candidate model
                candidate = detector.create_candidate(analysis)
                logger.info(f"✓ Candidate model created: {candidate}")
            else:
                logger.info(f"✓ Model stable: {analysis['drift_ratio']:.2%} anomalous requests")
            
            # Wait 5 minutes
            await asyncio.sleep(300)
            
        except Exception as e:
            logger.error(f"Error in drift monitoring: {e}")
            await asyncio.sleep(300)

# Run the monitor
if __name__ == "__main__":
    asyncio.run(monitor_drift())
```

## Example 8: Integration with FastAPI

Use the scoring module in a FastAPI route:

```python
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from ml.app.scoring import get_scorer
from ml.app.features import features_from_request

app = FastAPI()

class ScoringRequest(BaseModel):
    request_id: str
    method: str
    path: str
    query: str | None = None
    body: str | bytes | None = None

@app.post("/custom-score")
async def custom_score(req: ScoringRequest):
    """Custom scoring endpoint using the scoring module."""
    try:
        # Extract features
        features = features_from_request(
            method=req.method,
            path=req.path,
            raw_query=req.query or "",
            body=req.body
        )
        
        # Score using the module
        scorer = get_scorer()
        result = scorer.score(features.to_vector())
        
        return {
            "request_id": req.request_id,
            "reconstruction_error": result["reconstruction_error"],
            "normalized_score": result["normalized_score"],
            "is_anomaly": result["normalized_score"] >= 0.5,
            "model_version": result["model_version"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
```

## Example 9: Backfilling ML Scores

Backfill ml_score field for existing requests in MongoDB:

```python
from pymongo import MongoClient
from ml.app.scoring import get_scorer
from ml.app.features import features_from_request
from datetime import datetime, timezone

client = MongoClient("mongodb://localhost:27017")
db = client["latentguard"]
requests_col = db["requests"]
scorer = get_scorer()

# Find requests without ml_score
missing_score = requests_col.find(
    {"ml_score": {"$exists": False}},
    {"_id": 1, "method": 1, "path": 1, "canonical_query": 1, "canonical_body": 1}
).limit(1000)

updated = 0
for req in missing_score:
    try:
        # Extract features
        features = features_from_request(
            method=req.get("method", "GET"),
            path=req.get("path", "/"),
            raw_query=req.get("canonical_query", ""),
            body=req.get("canonical_body", None)
        )
        
        # Score
        result = scorer.score(features.to_vector())
        
        # Update MongoDB
        requests_col.update_one(
            {"_id": req["_id"]},
            {"$set": {
                "ml_score": {
                    "autoencoder_error": result["reconstruction_error"],
                    "normalized_score": result["normalized_score"],
                    "model_version": result["model_version"],
                    "scored_at": datetime.now(timezone.utc)
                }
            }}
        )
        updated += 1
        
        if updated % 100 == 0:
            print(f"✓ Updated {updated} requests")
    
    except Exception as e:
        print(f"✗ Error scoring request {req['_id']}: {e}")

print(f"✓ Backfill complete: {updated} requests updated")
```

## Testing Workflows

### Test 1: Verify Model Loads
```python
from ml.app.scoring import get_scorer
scorer = get_scorer()
assert scorer.load(), "Model should load"
print("✓ Model loaded successfully")
```

### Test 2: Score Range Validation
```python
from ml.app.scoring import score_features
result = score_features([0.0] * 11)
assert 0.0 <= result["normalized_score"] <= 1.0, "Score must be in [0, 1]"
print(f"✓ Score in valid range: {result['normalized_score']}")
```

### Test 3: Feature Extraction Verification
```python
from ml.app.features import features_from_request
features = features_from_request("POST", "/login", "", "user=test")
vec = features.to_vector()
assert len(vec) == 11, "Should have 11 features"
print(f"✓ Feature vector has {len(vec)} elements")
```

## Error Scenarios

### Handle Missing Model
```python
from ml.app.scoring import get_scorer

scorer = get_scorer()
if not scorer.load():
    print("⚠️  Models not loaded, scoring degraded")
    # Use default scores
    result = {"reconstruction_error": 0.0, "normalized_score": 0.0}
else:
    result = scorer.score([0.0] * 11)
```

### Handle MongoDB Connection Error
```python
from ml.app.drift_detector import DriftDetector

detector = DriftDetector()
try:
    analysis = detector.detect_drift()
except Exception as e:
    print(f"✗ Database error: {e}")
    # Degrade gracefully
    analysis = {"drift_detected": False, "reason": str(e)}
```

### Handle Feature Mismatch
```python
from ml.app.scoring import get_scorer

scorer = get_scorer()
# Old code might pass 7 features instead of 11
features_7d = [0.0] * 7
result = scorer.score(features_7d)  # Automatically padded to 11
print(f"✓ Handled feature dimension mismatch: {result}")
```
