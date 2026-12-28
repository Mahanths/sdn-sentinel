package org.sdnsentinel.security.service.demo;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable metadata record advertised by a demonstration scenario for
 * live dashboard inspection, topology verification, and scoring baselines.
 */
public final class ScenarioMetadata implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String id;
    private final String name;
    private final String description;
    private final String difficulty;
    private final long expectedDurationMs;
    private final int expectedScore;
    private final int expectedEvents;
    private final String supportedTopology;
    private final String inspectionNotes;

    public ScenarioMetadata(String id,
                            String name,
                            String description,
                            String difficulty,
                            long expectedDurationMs,
                            int expectedScore,
                            int expectedEvents,
                            String supportedTopology,
                            String inspectionNotes) {
        this.id = Objects.requireNonNull(id, "id cannot be null");
        this.name = Objects.requireNonNull(name, "name cannot be null");
        this.description = Objects.requireNonNull(description, "description cannot be null");
        this.difficulty = Objects.requireNonNull(difficulty, "difficulty cannot be null");
        this.expectedDurationMs = expectedDurationMs;
        this.expectedScore = expectedScore;
        this.expectedEvents = expectedEvents;
        this.supportedTopology = Objects.requireNonNull(supportedTopology, "supportedTopology cannot be null");
        this.inspectionNotes = Objects.requireNonNull(inspectionNotes, "inspectionNotes cannot be null");
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getDescription() {
        return description;
    }

    public String getDifficulty() {
        return difficulty;
    }

    public long getExpectedDurationMs() {
        return expectedDurationMs;
    }

    public int getExpectedScore() {
        return expectedScore;
    }

    public int getExpectedEvents() {
        return expectedEvents;
    }

    public String getSupportedTopology() {
        return supportedTopology;
    }

    public String getInspectionNotes() {
        return inspectionNotes;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String id = "";
        private String name = "";
        private String description = "";
        private String difficulty = "STANDARD";
        private long expectedDurationMs = 20L;
        private int expectedScore = 100;
        private int expectedEvents = 8;
        private String supportedTopology = "Mininet Leaf-Spine / Dual-Switch";
        private String inspectionNotes = "Deterministic demonstration scenario";

        public Builder id(String id) {
            this.id = id;
            return this;
        }

        public Builder name(String name) {
            this.name = name;
            return this;
        }

        public Builder description(String description) {
            this.description = description;
            return this;
        }

        public Builder difficulty(String difficulty) {
            this.difficulty = difficulty;
            return this;
        }

        public Builder expectedDurationMs(long expectedDurationMs) {
            this.expectedDurationMs = expectedDurationMs;
            return this;
        }

        public Builder expectedScore(int expectedScore) {
            this.expectedScore = expectedScore;
            return this;
        }

        public Builder expectedEvents(int expectedEvents) {
            this.expectedEvents = expectedEvents;
            return this;
        }

        public Builder supportedTopology(String supportedTopology) {
            this.supportedTopology = supportedTopology;
            return this;
        }

        public Builder inspectionNotes(String inspectionNotes) {
            this.inspectionNotes = inspectionNotes;
            return this;
        }

        public ScenarioMetadata build() {
            return new ScenarioMetadata(id, name, description, difficulty,
                    expectedDurationMs, expectedScore, expectedEvents, supportedTopology, inspectionNotes);
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ScenarioMetadata)) return false;
        ScenarioMetadata that = (ScenarioMetadata) o;
        return expectedDurationMs == that.expectedDurationMs &&
                expectedScore == that.expectedScore &&
                expectedEvents == that.expectedEvents &&
                Objects.equals(id, that.id) &&
                Objects.equals(name, that.name) &&
                Objects.equals(description, that.description) &&
                Objects.equals(difficulty, that.difficulty) &&
                Objects.equals(supportedTopology, that.supportedTopology) &&
                Objects.equals(inspectionNotes, that.inspectionNotes);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, name, description, difficulty, expectedDurationMs, expectedScore, expectedEvents, supportedTopology, inspectionNotes);
    }

    @Override
    public String toString() {
        return "ScenarioMetadata{" +
                "id='" + id + '\'' +
                ", name='" + name + '\'' +
                ", difficulty='" + difficulty + '\'' +
                ", expectedScore=" + expectedScore +
                '}';
    }
}
