from app.drift_detector import DriftDetector

detector = DriftDetector()
result = detector.detect_drift(lookback_minutes=60)

print('=== DRIFT DETECTION RESULTS ===')
print(f'Drift Detected: {result.get("drift_detected")}')
print(f'Drift Ratio: {result.get("drift_ratio"):.2%}')
print(f'High Error Count: {result.get("high_error_count")}')
print(f'Total Analyzed: {result.get("total_analyzed")}')
print(f'Threshold: {result.get("threshold"):.6f}')

if result.get('drift_detected'):
    print('\n✅ DRIFT DETECTED! Creating candidate...')
    candidate_id = detector.create_candidate(result)
    print(f'Candidate ID: {candidate_id}')
else:
    print('\n❌ No drift detected yet')
