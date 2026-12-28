#!/bin/bash

echo "Checking training status..."
echo ""

# Check if log exists and show last update
if [ -f "/home/mahanth-s/sdnproject/zerotrust_framework/lightweight_final_v2.log" ]; then
    echo "📊 Training log found"
    echo "Last update:" 
    tail -n 1 /home/mahanth-s/sdnproject/zerotrust_framework/lightweight_final_v2.log 2>/dev/null | grep -o "[0-9]\{2\}:[0-9]\{2\}:[0-9]\{2\}"
    echo ""
fi

# Check if models exist
echo "🔍 Checking for trained models:"
ls -lh /home/mahanth-s/sdnproject/zerotrust_framework/training_models/*.pkl 2>/dev/null | wc -l
if [ -f "/home/mahanth-s/sdnproject/zerotrust_framework/training_models/isolation_forest.pkl" ]; then
    echo "✅ isolation_forest.pkl - FOUND"
fi
if [ -f "/home/mahanth-s/sdnproject/zerotrust_framework/training_models/xgboost_classifier.pkl" ]; then
    echo "✅ xgboost_classifier.pkl - FOUND"
fi
if [ -f "/home/mahanth-s/sdnproject/zerotrust_framework/training_models/scaler.pkl" ]; then
    echo "✅ scaler.pkl - FOUND"
fi
if [ -f "/home/mahanth-s/sdnproject/zerotrust_framework/training_models/training_summary.json" ]; then
    echo "✅ training_summary.json - FOUND"
    cat /home/mahanth-s/sdnproject/zerotrust_framework/training_models/training_summary.json
fi

echo ""
echo "Status: WAITING FOR COMPLETION"
