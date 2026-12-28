#!/bin/bash
echo "=== GET /ready ==="
curl -i -m 2 http://localhost:5000/ready
echo ""
echo "=== GET /health ==="
curl -i -m 2 http://localhost:5000/health
echo ""
echo "=== GET /sdn/snapshot ==="
curl -i -m 5 http://localhost:5000/sdn/snapshot
echo ""
