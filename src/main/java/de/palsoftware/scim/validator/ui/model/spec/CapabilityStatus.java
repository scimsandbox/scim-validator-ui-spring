package de.palsoftware.scim.validator.ui.model.spec;

/**
 * Evaluation summary for a single optional SCIM capability.
 *
 * <p>When the capability is supported ({@link CapabilitySupportLevel#SUPPORTED_COMPLIANT} or
 * {@link CapabilitySupportLevel#SUPPORTED_PARTIAL}), {@code totalTests} and {@code abortedTests}
 * reflect applicable (optional-abort-excluded) counts used for {@code passRate}. When
 * {@link CapabilitySupportLevel#UNSUPPORTED}, they retain the raw catalog counts.</p>
 */
public record CapabilityStatus(
        String capability,
        String displayName,
        String rfcSection,
        CapabilitySupportLevel status,
        int totalTests,
        int executedTests,
        int passedTests,
        int failedTests,
        int abortedTests,
        double passRate,
        boolean isSupported
) {
    public static CapabilityStatus of(
            String capability,
            String displayName,
            String rfcSection,
            CapabilitySupportLevel status,
            int totalTests,
            int executedTests,
            int passedTests,
            int failedTests,
            int abortedTests) {
        double rate = totalTests > 0 ? (passedTests * 100.0) / totalTests : 0.0;
        if (passedTests < totalTests && Math.round(rate) == 100) {
            rate = 99.0;
        }
        boolean supported = status == CapabilitySupportLevel.SUPPORTED_COMPLIANT ||
                status == CapabilitySupportLevel.SUPPORTED_PARTIAL;
        return new CapabilityStatus(
                capability,
                displayName,
                rfcSection,
                status,
                totalTests,
                executedTests,
                passedTests,
                failedTests,
                abortedTests,
                rate,
                supported
        );
    }
}
