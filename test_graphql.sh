#!/bin/bash
# Test GraphQL endpoint with actual queries

EP="https://www.netflix.com/graphql"
ORIGIN="https://bax-probe.example"

echo "=== GraphQL Introspection ==="
curl -s -X POST -H "Origin: $ORIGIN" -H "Content-Type: application/json" \
  -d '{"query":"{__typename}"}' \
  "$EP" | head -c 500
echo ""

echo "=== GraphQL Full Introspection ==="
curl -s -X POST -H "Origin: $ORIGIN" -H "Content-Type: application/json" \
  -d '{"query":"{__schema{queryType{name}mutationType{name}subscriptionType{name}}}"}' \
  "$EP" | head -c 1000
echo ""

echo "=== GraphQL Schema Types ==="
curl -s -X POST -H "Origin: $ORIGIN" -H "Content-Type: application/json" \
  -d '{"query":"{__schema{types{name kind description}}}"}' \
  "$EP" | head -c 3000
echo ""
