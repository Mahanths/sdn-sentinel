const assert = require('assert');

function simulateWsMessage(canonicalHostMap, payload) {
    let result = canonicalHostMap;
    
    // Simulate setCanonicalHostMap(prev => ...)
    const prev = canonicalHostMap;
    const id = payload.device_id;
    const existing = prev[id];
    
    // WS GUARD: Prevent WebSocket from introducing phantom devices
    if (!existing) {
        console.warn(`[WS-GUARD] Rejected untrusted/unknown identity: ${id}`);
        return prev;
    }
    
    // Hard version guard
    if (payload.version <= (existing.version || 0)) {
        return prev;
    }
    
    return {
        ...prev,
        [id]: { ...existing, ...payload }
    };
}

function runFrontendRegression() {
    console.log("Running frontend WS regression test...");
    
    const initialMap = {
        "EA:56:04:C1:31:3B": { device_id: "EA:56:04:C1:31:3B", version: 1, trust: 100 }
    };
    
    console.log("Testing rogue device injection (50:d4:f7:72:be:cd)...");
    const roguePayload = { device_id: "50:d4:f7:72:be:cd", version: 1, trust: 50 };
    const mapAfterRogue = simulateWsMessage(initialMap, roguePayload);
    
    assert.deepStrictEqual(mapAfterRogue, initialMap, "Rogue device was injected into canonicalHostMap!");
    assert.ok(!mapAfterRogue["50:d4:f7:72:be:cd"], "Rogue MAC is present!");
    console.log("✅ Phantom identity successfully rejected.");
    
    console.log("Testing legitimate device update (EA:56:04:C1:31:3B)...");
    const legitPayload = { device_id: "EA:56:04:C1:31:3B", version: 2, trust: 90 };
    const mapAfterLegit = simulateWsMessage(mapAfterRogue, legitPayload);
    
    assert.strictEqual(mapAfterLegit["EA:56:04:C1:31:3B"].version, 2, "Legitimate update failed!");
    assert.strictEqual(mapAfterLegit["EA:56:04:C1:31:3B"].trust, 90, "Legitimate update failed!");
    console.log("✅ Legitimate identity successfully updated.");
    
    console.log("🎉 ALL FRONTEND REGRESSION TESTS PASSED.");
}

runFrontendRegression();
