from app.model_promotion import list_candidates

candidates = list_candidates()
print(f'Candidates found: {len(candidates)}')
if candidates:
    for c in candidates:
        print(f"  - ID: {c.get('_id')}")
        print(f"    Status: {c.get('status')}")
        print(f"    Drift Ratio: {c.get('drift_ratio', 0):.2%}")
else:
    print('No candidates')
