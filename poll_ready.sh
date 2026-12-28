#!/bin/bash
for i in {1..20}; do
    code=$(curl -s -m 2 -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
    echo "Poll $i: HTTP $code"
    sleep 2
done
