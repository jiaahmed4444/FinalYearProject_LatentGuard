from pymongo import MongoClient

db = MongoClient('mongodb://localhost:27017')['latentguard']
count = db['requests'].count_documents({})
print(f'Total requests in DB: {count}')

# Check last request
last = db['requests'].find_one(sort=[('timestamp', -1)])
if last:
    print(f'Last request path: {last.get("path")}')
    print(f'ML Score: {last.get("ml_score")}')
else:
    print('No requests found')
