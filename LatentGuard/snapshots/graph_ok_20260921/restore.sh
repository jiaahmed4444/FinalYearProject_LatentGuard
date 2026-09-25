#!/usr/bin/env bash
# Puts the HDBSCAN graph back exactly as it was on 2026-09-21: models, the
# code that draws the graph, and the traffic rows it plots.
#   bash snapshots/graph_ok_20260921/restore.sh      (run from C:\newFYP\LatentGuard)
set -e
export MSYS_NO_PATHCONV=1
SNAP="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SNAP/../.." && pwd)"

cp -r "$SNAP/models/." "$ROOT/ml/models/"
cp "$SNAP/code/generate_traffic.sh" "$ROOT/generate_traffic.sh"
cp "$SNAP/code/app.js" "$ROOT/dashboard/js/app.js"
cp "$SNAP/code/api.py" "$ROOT/ml/app/api.py"
cp "$SNAP/code/style.css" "$ROOT/dashboard/assets/style.css"
cp "$SNAP/code/index.html" "$ROOT/dashboard/index.html"
cp "$SNAP/code/docker-compose.yml" "$ROOT/infra/docker-compose.yml"

docker cp "$SNAP/mongo" latentguard-mongo:/tmp/restore
docker exec latentguard-mongo mongorestore --drop --quiet --db latentguard /tmp/restore/latentguard
docker restart latentguard-ml >/dev/null
echo "Restored. Hard-refresh the dashboard (Ctrl+Shift+R)."
