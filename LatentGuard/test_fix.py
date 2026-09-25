from app.model_promotion import _collection, list_candidates

col = _collection()
print(f'Collection name: {col.name}')
docs = list_candidates()
print(f'Found {len(docs)} candidates')
if docs:
    doc = docs[0]
    print(f"First candidate ID: {doc.get('_id')}")
    print(f"Status: {doc.get('status')}")
    print(f"Drift Ratio: {doc.get('drift_ratio', 0):.2%}")
