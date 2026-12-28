package org.sdnsentinel.security.config;

import org.onlab.util.Tools;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.cm.ConfigurationAdmin;
import org.sdnsentinel.security.SecurityConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Dictionary;

/**
 * Centralized, runtime-configurable properties service for the SDN Sentinel Security Platform.
 * Supports modification via ONOS CLI 'cfg set' without bundle reloading.
 */
@Component(immediate = true, service = SecurityConfig.class, scope = org.osgi.service.component.annotations.ServiceScope.SINGLETON)
public class SecurityConfig {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ConfigurationAdmin cfgAdmin;

    private float trustThresholdTrusted = SecurityConstants.TRUST_TRUSTED;
    private float trustThresholdRateLimit5Mbps = SecurityConstants.TRUST_RATE_LIMIT_5MBPS;
    private float trustThresholdRateLimit1Mbps = SecurityConstants.TRUST_RATE_LIMIT_1MBPS;
    private float trustThresholdRateLimit512Kbps = SecurityConstants.TRUST_RATE_LIMIT_512KBPS;
    private float trustThresholdIsolate = SecurityConstants.TRUST_ISOLATE;
    private float trustThresholdBlock = SecurityConstants.TRUST_BLOCK;

    private int rateLowKbps = SecurityConstants.RATE_LOW_KBPS;
    private int rateMediumKbps = SecurityConstants.RATE_MEDIUM_KBPS;
    private int rateHighKbps = SecurityConstants.RATE_HIGH_KBPS;

    private int recoveryTimeoutSeconds = SecurityConstants.RECOVERY_TIMEOUT_LAB;
    private int syncIntervalSeconds = SecurityConstants.SYNC_INTERVAL_SECONDS;
    private int hysteresisCount = SecurityConstants.HYSTERESIS_COUNT;

    @Activate
    protected void activate(ComponentContext context) {
        modified(context);
        log.info("SecurityConfig Component Activated");
    }

    @Deactivate
    protected void deactivate() {
        log.info("SecurityConfig Component Deactivated");
    }

    @Modified
    protected void modified(ComponentContext context) {
        if (context == null) {
            return;
        }
        Dictionary<?, ?> properties = context.getProperties();

        try {
            String s = Tools.get(properties, "trustThresholdTrusted");
            if (s != null) trustThresholdTrusted = Float.parseFloat(s);

            s = Tools.get(properties, "trustThresholdRateLimit5Mbps");
            if (s != null) trustThresholdRateLimit5Mbps = Float.parseFloat(s);

            s = Tools.get(properties, "trustThresholdRateLimit1Mbps");
            if (s != null) trustThresholdRateLimit1Mbps = Float.parseFloat(s);

            s = Tools.get(properties, "trustThresholdRateLimit512Kbps");
            if (s != null) trustThresholdRateLimit512Kbps = Float.parseFloat(s);

            s = Tools.get(properties, "trustThresholdIsolate");
            if (s != null) trustThresholdIsolate = Float.parseFloat(s);

            s = Tools.get(properties, "trustThresholdBlock");
            if (s != null) trustThresholdBlock = Float.parseFloat(s);

            s = Tools.get(properties, "rateLowKbps");
            if (s != null) rateLowKbps = Integer.parseInt(s);

            s = Tools.get(properties, "rateMediumKbps");
            if (s != null) rateMediumKbps = Integer.parseInt(s);

            s = Tools.get(properties, "rateHighKbps");
            if (s != null) rateHighKbps = Integer.parseInt(s);

            s = Tools.get(properties, "recoveryTimeoutSeconds");
            if (s != null) recoveryTimeoutSeconds = Integer.parseInt(s);

            s = Tools.get(properties, "syncIntervalSeconds");
            if (s != null) syncIntervalSeconds = Integer.parseInt(s);

            s = Tools.get(properties, "hysteresisCount");
            if (s != null) hysteresisCount = Integer.parseInt(s);

            log.info("SecurityConfig properties modified and updated successfully");
        } catch (Exception e) {
            log.error("Error parsing SecurityConfig component properties", e);
        }
    }

    public float getTrustThresholdTrusted() { return trustThresholdTrusted; }
    public float getTrustThresholdRateLimit5Mbps() { return trustThresholdRateLimit5Mbps; }
    public float getTrustThresholdRateLimit1Mbps() { return trustThresholdRateLimit1Mbps; }
    public float getTrustThresholdRateLimit512Kbps() { return trustThresholdRateLimit512Kbps; }
    public float getTrustThresholdIsolate() { return trustThresholdIsolate; }
    public float getTrustThresholdBlock() { return trustThresholdBlock; }
    public int getRateLowKbps() { return rateLowKbps; }
    public int getRateMediumKbps() { return rateMediumKbps; }
    public int getRateHighKbps() { return rateHighKbps; }
    public int getRecoveryTimeoutSeconds() { return recoveryTimeoutSeconds; }
    public int getSyncIntervalSeconds() { return syncIntervalSeconds; }
    public int getHysteresisCount() { return hysteresisCount; }
}
