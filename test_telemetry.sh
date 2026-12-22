#!/bin/bash
# Test telemetry endpoints with various paths and methods

ENDPOINTS=(
    "https://beacon.netflix.com"
    "https://ichnaea.netflix.com"
    "https://nmtracking.netflix.com"
    "https://customerevents.netflix.com"
    "https://presentationtracking.netflix.com"
)

ORIGIN="https://bax-probe.example"

for EP in "${ENDPOINTS[@]}"; do
    echo "=== Testing $EP ==="
    
    # Try common telemetry paths
    for PATH in "" "/events" "/collect" "/batch" "/v1/events" "/v1/collect" "/track" "/log"; do
        URL="${EP}${PATH}"
        echo "--- GET $URL ---"
        curl -s -I -H "Origin: $ORIGIN" "$URL" | grep -i "access-control"
        
        echo "--- POST $URL ---"
        curl -s -I -X POST -H "Origin: $ORIGIN" -H "Content-Type: application/json" -d '{"events":[]}' "$URL" | grep -i "access-control"
    done
    echo ""
done
