package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable domain model representing the exact self-verifying evidence
 * expected when a demonstration attack pattern or recovery scenario completes.
 */
public final class DemoEvidence implements Serializable {
    private static final long serialVersionUID = 1L;

    private final EnforcementState expectedState;
    private final String expectedPolicy;
    private final int expectedScore;
    private final int expectedEventCount;
    private final long expectedSuccessIncrement;
    private final String expectedUiColor;
    private final String expectedUiIcon;
    private final int expectedProgressPercentage;

    public DemoEvidence(EnforcementState expectedState,
                        String expectedPolicy,
                        int expectedScore,
                        int expectedEventCount,
                        long expectedSuccessIncrement,
                        String expectedUiColor,
                        String expectedUiIcon,
                        int expectedProgressPercentage) {
        this.expectedState = Objects.requireNonNull(expectedState, "expectedState cannot be null");
        this.expectedPolicy = Objects.requireNonNull(expectedPolicy, "expectedPolicy cannot be null");
        this.expectedScore = expectedScore;
        this.expectedEventCount = expectedEventCount;
        this.expectedSuccessIncrement = expectedSuccessIncrement;
        this.expectedUiColor = Objects.requireNonNull(expectedUiColor, "expectedUiColor cannot be null");
        this.expectedUiIcon = Objects.requireNonNull(expectedUiIcon, "expectedUiIcon cannot be null");
        this.expectedProgressPercentage = expectedProgressPercentage;
    }

    public EnforcementState getExpectedState() {
        return expectedState;
    }

    public String getExpectedPolicy() {
        return expectedPolicy;
    }

    public int getExpectedScore() {
        return expectedScore;
    }

    public int getExpectedEventCount() {
        return expectedEventCount;
    }

    public long getExpectedSuccessIncrement() {
        return expectedSuccessIncrement;
    }

    public String getExpectedUiColor() {
        return expectedUiColor;
    }

    public String getExpectedUiIcon() {
        return expectedUiIcon;
    }

    public int getExpectedProgressPercentage() {
        return expectedProgressPercentage;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private EnforcementState expectedState = EnforcementState.VERIFIED;
        private String expectedPolicy = "";
        private int expectedScore = 100;
        private int expectedEventCount = 8;
        private long expectedSuccessIncrement = 1L;
        private String expectedUiColor = "green";
        private String expectedUiIcon = "check";
        private int expectedProgressPercentage = 100;

        public Builder expectedState(EnforcementState expectedState) {
            this.expectedState = expectedState;
            return this;
        }

        public Builder expectedPolicy(String expectedPolicy) {
            this.expectedPolicy = expectedPolicy;
            return this;
        }

        public Builder expectedScore(int expectedScore) {
            this.expectedScore = expectedScore;
            return this;
        }

        public Builder expectedEventCount(int expectedEventCount) {
            this.expectedEventCount = expectedEventCount;
            return this;
        }

        public Builder expectedSuccessIncrement(long expectedSuccessIncrement) {
            this.expectedSuccessIncrement = expectedSuccessIncrement;
            return this;
        }

        public Builder expectedUiColor(String expectedUiColor) {
            this.expectedUiColor = expectedUiColor;
            return this;
        }

        public Builder expectedUiIcon(String expectedUiIcon) {
            this.expectedUiIcon = expectedUiIcon;
            return this;
        }

        public Builder expectedProgressPercentage(int expectedProgressPercentage) {
            this.expectedProgressPercentage = expectedProgressPercentage;
            return this;
        }

        public DemoEvidence build() {
            return new DemoEvidence(expectedState, expectedPolicy, expectedScore,
                    expectedEventCount, expectedSuccessIncrement, expectedUiColor,
                    expectedUiIcon, expectedProgressPercentage);
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DemoEvidence)) return false;
        DemoEvidence that = (DemoEvidence) o;
        return expectedScore == that.expectedScore &&
                expectedEventCount == that.expectedEventCount &&
                expectedSuccessIncrement == that.expectedSuccessIncrement &&
                expectedProgressPercentage == that.expectedProgressPercentage &&
                expectedState == that.expectedState &&
                Objects.equals(expectedPolicy, that.expectedPolicy) &&
                Objects.equals(expectedUiColor, that.expectedUiColor) &&
                Objects.equals(expectedUiIcon, that.expectedUiIcon);
    }

    @Override
    public int hashCode() {
        return Objects.hash(expectedState, expectedPolicy, expectedScore, expectedEventCount,
                expectedSuccessIncrement, expectedUiColor, expectedUiIcon, expectedProgressPercentage);
    }

    @Override
    public String toString() {
        return "DemoEvidence{" +
                "expectedState=" + expectedState +
                ", expectedPolicy='" + expectedPolicy + '\'' +
                ", expectedScore=" + expectedScore +
                ", expectedEventCount=" + expectedEventCount +
                ", expectedSuccessIncrement=" + expectedSuccessIncrement +
                ", expectedUiColor='" + expectedUiColor + '\'' +
                ", expectedUiIcon='" + expectedUiIcon + '\'' +
                ", expectedProgressPercentage=" + expectedProgressPercentage +
                '}';
    }
}
