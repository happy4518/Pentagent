#!/bin/bash
# Test CORS on Netflix endpoints

ENDPOINTS=(
    "https://beacon.netflix.com"
    "https://ichnaea.netflix.com"
    "https://nmtracking.netflix.com"
    "https://customerevents.netflix.com"
    "https://presentationtracking.netflix.com"
    "https://www.netflix.com/graphql"
)

ORIGIN="https://bax-probe.example"

for EP in "${ENDPOINTS[@]}"; do
    echo "=== Testing $EP ==="
    # Test GET with Origin
    echo "--- GET ---"
    curl -s -I -H "Origin: $ORIGIN" "$EP" | grep -i "access-control"
    echo ""
    # Test POST with Origin (for telemetry)
    if [[ "$EP" != *"graphql"* ]]; then
        echo "--- POST ---"
        curl -s -I -X POST -H "Origin: $ORIGIN" -H "Content-Type: application/json" -d '{"test":1}' "$EP" | grep -i "access-control"
        echo ""
    fi
    # Test OPTIONS preflight for GraphQL
    if [[ "$EP" == *"graphql"* ]]; then
        echo "--- OPTIONS ---"
        curl -s -I -X OPTIONS -H "Origin: $ORIGIN" -H "Access-Control-Request-Method: POST" -H "Access-Control-Request-Headers: content-type" "$EP" | grep -i "access-control"
        echo ""
    fi
done
