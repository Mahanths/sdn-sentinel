package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Immutable diagnostic result returned when the {@link org.sdnsentinel.security.service.ProtectedAssetsRegistryService}
 * executes a transactional configuration reload from disk.
 */
public class ReloadResult implements Serializable {

    private static final long serialVersionUID = 1L;

    private final RegistryState state;
    private final int loadedAssets;
    private final List<String> warnings;
    private final long loadTimeMs;

    public ReloadResult(RegistryState state, int loadedAssets, List<String> warnings, long loadTimeMs) {
        this.state = state != null ? state : RegistryState.NOT_INITIALIZED;
        this.loadedAssets = loadedAssets;
        this.warnings = warnings != null ? Collections.unmodifiableList(new ArrayList<>(warnings)) : Collections.emptyList();
        this.loadTimeMs = loadTimeMs;
    }

    public static ReloadResult success(int loadedAssets, List<String> warnings, long loadTimeMs) {
        return new ReloadResult(RegistryState.READY, loadedAssets, warnings, loadTimeMs);
    }

    public static ReloadResult failure(List<String> errors, long loadTimeMs) {
        return new ReloadResult(RegistryState.FAILED, 0, errors, loadTimeMs);
    }

    public RegistryState getState() {
        return state;
    }

    public int getLoadedAssets() {
        return loadedAssets;
    }

    public List<String> getWarnings() {
        return warnings;
    }

    public long getLoadTimeMs() {
        return loadTimeMs;
    }

    public boolean isSuccess() {
        return state == RegistryState.READY;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ReloadResult that = (ReloadResult) o;
        return loadedAssets == that.loadedAssets &&
                loadTimeMs == that.loadTimeMs &&
                state == that.state &&
                Objects.equals(warnings, that.warnings);
    }

    @Override
    public int hashCode() {
        return Objects.hash(state, loadedAssets, warnings, loadTimeMs);
    }

    @Override
    public String toString() {
        return "ReloadResult{" +
                "state=" + state +
                ", loadedAssets=" + loadedAssets +
                ", warnings=" + warnings +
                ", loadTimeMs=" + loadTimeMs +
                '}';
    }
}
