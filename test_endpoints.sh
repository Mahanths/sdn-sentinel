#!/bin/bash
curl -i -m 2 http://localhost:5000/ready
curl -i -m 2 http://localhost:5000/health
