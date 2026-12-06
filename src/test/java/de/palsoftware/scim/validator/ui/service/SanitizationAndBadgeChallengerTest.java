package de.palsoftware.scim.validator.ui.service;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import de.palsoftware.scim.validator.ui.model.ValidationRun;
import de.palsoftware.scim.validator.ui.model.ValidationRunPublication;
import de.palsoftware.scim.validator.ui.model.ValidationTestResult;
import de.palsoftware.scim.validator.ui.model.spec.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Empirical challenger test suite for data sanitization zero-leak invariants,
 * submitter privacy guarantees, and SVG XML DOM geometry & gradient parsing.
 */
class SanitizationAndBadgeChallengerTest {

    private ComplianceBadgeGenerator badgeGenerator;
    private ObjectMapper objectMapper;
    private DocumentBuilder documentBuilder;

    @BeforeEach
    void setUp() throws Exception {
        badgeGenerator = new ComplianceBadgeGenerator();
        objectMapper = JsonMapper.builder().build();

        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        documentBuilder = factory.newDocumentBuilder();
    }

    // =========================================================================
    // 1. Zero-Leak Sanitization Invariants
    // =========================================================================
    @Nested
    @DisplayName("Zero-Leak Sanitization Invariants")
    class ZeroLeakSanitizationTests {

        @Test
        @DisplayName("Should scrub adversarial URLs, credentials, tokens, IPs, and truncate long stack traces")
        void shouldScrubAdversarialErrorMessageInputs() {
            String targetUrl = "https://internal-vault.corp.local:8443/v2";

            // Test 1: Exact target URL in error message
            String err1 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Connection refused to https://internal-vault.corp.local:8443/v2/Users", targetUrl);
            assertThat(err1).doesNotContain("internal-vault.corp.local");
            assertThat(err1).contains("[TARGET_URL]");

            // Test 2: Bare target host
            String err2 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Host internal-vault.corp.local unreachable", targetUrl);
            assertThat(err2).doesNotContain("internal-vault.corp.local");
            assertThat(err2).contains("[TARGET_HOST]");

            // Test 3: Generic external or internal URL with credentials
            String err3 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Failure calling https://admin:superSecret123@10.0.0.1:8080/scim/v2/Users", null);
            assertThat(err3).doesNotContain("superSecret123");
            assertThat(err3).doesNotContain("https://admin:superSecret123@10.0.0.1:8080/scim/v2/Users");
            assertThat(err3).contains("[REDACTED_URL]");

            // Test 4: IPv4 address with port
            String err4 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Failed to connect to 192.168.1.100:8443 after timeout", null);
            assertThat(err4).doesNotContain("192.168.1.100");
            assertThat(err4).contains("[REDACTED_IP]");

            // Test 5: Authorization Bearer header
            String err5 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Failed with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretSignature12345", null);
            assertThat(err5).doesNotContain("secretSignature12345");
            assertThat(err5).contains("Authorization: [REDACTED]");

            // Test 6: Bare Bearer token
            String err6 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Invalid token bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.tokenBody12345678", null);
            assertThat(err6).doesNotContain("tokenBody12345678");
            assertThat(err6).contains("Bearer [REDACTED_TOKEN]");

            // Test 7: Basic Auth header and bare Basic auth
            String err7 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Header Authorization: Basic dXNlcm5hbWU6cGFzc3dvcmQ= rejected", null);
            assertThat(err7).doesNotContain("dXNlcm5hbWU6cGFzc3dvcmQ=");
            assertThat(err7).contains("Authorization: [REDACTED]");

            String err8 = ComplianceReportGenerator.sanitizeErrorMessage(
                    "Credentials Basic dXNlcm5hbWU6cGFzc3dvcmQxMjM0NQ== invalid", null);
            assertThat(err8).doesNotContain("dXNlcm5hbWU6cGFzc3dvcmQxMjM0NQ==");
            assertThat(err8).contains("Basic [REDACTED_AUTH]");

            // Test 8: Deep stack trace payload bounded to 300 chars
            String massiveStackTrace = "java.lang.RuntimeException: SCIM error\n" +
                    "    at de.palsoftware.scim.client.ScimClient.send(ScimClient.java:142)\n".repeat(20);
            String err9 = ComplianceReportGenerator.sanitizeErrorMessage(massiveStackTrace, null);
            assertThat(err9).isNotNull();
            assertThat(err9.length()).isLessThanOrEqualTo(300);
            assertThat(err9).endsWith("...");
        }

        @Test
        @DisplayName("Generated report JSON must contain zero target URLs or secrets and pass assertSanitized")
        void shouldProduceZeroLeakReportJson() throws Exception {
            String secretHost = "secret-scim-backend.corp.internal";
            String secretTargetUrl = "https://" + secretHost + ":8443/scim/v2";

            UUID runId = UUID.randomUUID();
            ValidationRun run = new ValidationRun();
            org.springframework.test.util.ReflectionTestUtils.setField(run, "id", runId);
            run.setName("Adversarial Invariant Run");
            run.setTargetUrl(secretTargetUrl);
            run.setStatus("FAILED");
            run.setExecutedAt(OffsetDateTime.now(ZoneOffset.UTC));

            ValidationRunPublication pub = new ValidationRunPublication();
            pub.setRunId(runId);
            pub.setProductName("Hardened SCIM Product");
            pub.setProductSlug("hardened-scim-product");
            pub.setProductVersion("3.0.0");
            pub.setVendorName("Acme Security Corp");
            pub.setProjectUrl("https://acme.org/scim");
            pub.setLicenseType("Apache-2.0");
            pub.setShowSubmitter(false);
            pub.setCreatedByEmail("auditor@corp.internal");
            pub.setPublishedAt(OffsetDateTime.now(ZoneOffset.UTC));

            ValidationTestResult tr1 = new ValidationTestResult();
            tr1.setTestIdentifier("SEC_01");
            tr1.setDisplayName("SEC_01: Secure User Provisioning");
            tr1.setStatus("FAILED");
            tr1.setErrorMessage("HTTP 500 from " + secretTargetUrl + "/Users with Bearer eyJhbGciOiJIUzI1NiJ9.adversarialSecretToken");

            ValidationTestResult tr2 = new ValidationTestResult();
            tr2.setTestIdentifier("SEC_02");
            tr2.setDisplayName("SEC_02: IP Bound Endpoint");
            tr2.setStatus("FAILED");
            tr2.setErrorMessage("Failed to route to 10.240.0.5:9443: Authorization: Basic YWRtaW46c2VjcmV0");

            ComplianceScorecardView scorecard = new ComplianceScorecardView(
                    runId, "Run", secretTargetUrl, OffsetDateTime.now(ZoneOffset.UTC), "FAILED",
                    65, ColourGradient.ORANGE, true, null,
                    null, null, null,
                    Collections.emptyList(), 6, 6, 10,
                    157, 100, 57, 0,
                    Collections.emptyMap(), Collections.emptyList()
            );

            SanitizedComplianceReport report = ComplianceReportGenerator.buildSanitizedReport(
                    run, pub, scorecard, List.of(tr1, tr2)
            );

            String json = objectMapper.writeValueAsString(report);

            // Invariant 1: Target URL and host are never in JSON
            assertThat(json).doesNotContain(secretTargetUrl);
            assertThat(json).doesNotContain(secretHost);

            // Invariant 2: Bearer and Basic tokens are scrubbed
            assertThat(json).doesNotContain("eyJhbGciOiJIUzI1NiJ9.adversarialSecretToken");
            assertThat(json).doesNotContain("YWRtaW46c2VjcmV0");

            // Invariant 3: Raw IP address is scrubbed
            assertThat(json).doesNotContain("10.240.0.5");

            // Invariant 4: No raw HTTP exchange structures
            assertThat(json).doesNotContain("\"requestBody\"");
            assertThat(json).doesNotContain("\"responseBody\"");
            assertThat(json).doesNotContain("\"requestHeaders\"");
            assertThat(json).doesNotContain("\"responseHeaders\"");

            // Invariant 5: Programmatic assertion barrier passes cleanly
            assertThatCode(() -> ComplianceReportGenerator.assertSanitized(json, secretTargetUrl))
                    .doesNotThrowAnyException();
        }

        @Test
        @DisplayName("assertSanitized must reject leaked targetUrl")
        void assertSanitizedShouldThrowOnLeakedTargetUrl() {
            String targetUrl = "https://sensitive-target.corp:8443/scim";
            String leak = "{\"url\":\"https://sensitive-target.corp:8443/scim\"}";
            assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(leak, targetUrl))
                    .isInstanceOf(SecurityException.class)
                    .hasMessageContaining("targetUrl detected");
        }

        @Test
        @DisplayName("assertSanitized must reject leaked target host (FINDING: caught and swallowed by try-catch)")
        void assertSanitizedShouldThrowOnLeakedTargetHost() {
            String targetUrl = "https://sensitive-target.corp:8443/scim";
            String leak = "{\"host\":\"sensitive-target.corp\"}";
            assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(leak, targetUrl))
                    .isInstanceOf(SecurityException.class)
                    .hasMessageContaining("target host");
        }

        @Test
        @DisplayName("assertSanitized must reject leaked Bearer token pattern")
        void assertSanitizedShouldThrowOnLeakedBearerToken() {
            String targetUrl = "https://sensitive-target.corp:8443/scim";
            String leak = "{\"token\":\"Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\"}";
            assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(leak, targetUrl))
                    .isInstanceOf(SecurityException.class)
                    .hasMessageContaining("authorization token pattern");
        }

        @Test
        @DisplayName("assertSanitized must reject raw HTTP exchange payload fields")
        void assertSanitizedShouldThrowOnRawHttpExchangePayload() {
            String targetUrl = "https://sensitive-target.corp:8443/scim";
            String leak = "{\"requestBody\":\"{\\\"name\\\":\\\"alice\\\"}\"}";
            assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(leak, targetUrl))
                    .isInstanceOf(SecurityException.class)
                    .hasMessageContaining("raw HTTP exchange payload");
        }

        @Test
        @DisplayName("Query parameters on targetUrl must not leak secrets into sanitized error message")
        void queryParametersOnTargetUrlMustNotLeakSecrets() {
            String targetUrl = "https://sensitive.corp";
            String rawError = "Error connecting to https://sensitive.corp/scim/v2/Users?apiKey=secret-api-key-12345";
            String sanitized = ComplianceReportGenerator.sanitizeErrorMessage(rawError, targetUrl);
            assertThat(sanitized).doesNotContain("secret-api-key-12345");
        }

        @Test
        @DisplayName("Private key fragments in error messages must not leak into report")
        void privateKeyFragmentsMustNotLeak() {
            String rawError = "Crypto error using key: -----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC...\n-----END PRIVATE KEY-----";
            String sanitized = ComplianceReportGenerator.sanitizeErrorMessage(rawError, null);
            assertThat(sanitized).doesNotContain("BEGIN PRIVATE KEY");
        }

        @Test
        @DisplayName("Should scrub case-variant target hosts/URLs and IPv6 addresses and fail assertSanitized on leaks")
        void shouldScrubCaseVariantHostsAndIpv6Literals() {
            String targetUrl = "https://SCIM.Internal.Corp:8443/scim/v2";
            String rawError = "Connection failed to https://scim.internal.corp:8443/scim/v2/Users on host scim.internal.corp and [2001:db8::1] or [::1]";
            String sanitized = ComplianceReportGenerator.sanitizeErrorMessage(rawError, targetUrl);
            assertThat(sanitized).doesNotContainIgnoringCase("scim.internal.corp");
            assertThat(sanitized).doesNotContain("2001:db8::1");
            assertThat(sanitized).doesNotContain("[::1]");

            // assertSanitized rejects case-differing host leaks and IPv6 literals
            assertThatThrownBy(() ->
                    ComplianceReportGenerator.assertSanitized(
                            "{\"metadata\":{\"productName\":\"Leak scim.internal.corp\"}}",
                            "https://SCIM.INTERNAL.CORP/v2"
                    )
            ).isInstanceOf(SecurityException.class);

            assertThatThrownBy(() ->
                    ComplianceReportGenerator.assertSanitized(
                            "{\"metadata\":{\"productName\":\"IPv6 [2001:db8::1] leak\"}}",
                            "https://example.com/v2"
                    )
            ).isInstanceOf(SecurityException.class);
        }

        @Test
        @DisplayName("Method references like Foo::add, User::create, and List::of must not trigger false-positive IPv6 sanitization errors")
        void methodReferencesShouldNotTriggerFalsePositiveIpv6SanitizationErrors() throws Exception {
            String targetUrl = "https://scim.internal.corp/v2";
            String errorWithMethodRefs = "Assertion failed in Foo::add, User::create, and List::of during validation";
            String sanitized = ComplianceReportGenerator.sanitizeErrorMessage(errorWithMethodRefs, targetUrl);
            assertThat(sanitized).contains("Foo::add").contains("User::create").contains("List::of");
            assertThat(sanitized).doesNotContain("[REDACTED_IP]");

            ValidationRun run = new ValidationRun();
            org.springframework.test.util.ReflectionTestUtils.setField(run, "id", UUID.randomUUID());
            run.setName("Method Ref Run");
            run.setTargetUrl(targetUrl);
            run.setStatus("PASSED");
            run.setExecutedAt(OffsetDateTime.now(ZoneOffset.UTC));

            ValidationRunPublication pub = new ValidationRunPublication();
            pub.setRunId(run.getId());
            pub.setProductName("SCIM Server");
            pub.setProductSlug("scim-server");
            pub.setProductVersion("1.0.0");
            pub.setLicenseType("Apache-2.0");

            ValidationTestResult tr = new ValidationTestResult();
            tr.setTestIdentifier("USR_01");
            tr.setDisplayName("USR_01: Verify Foo::add and User::create with List::of");
            tr.setTestName("Foo::add");
            tr.setClassName("de.palsoftware.scim.Foo");
            tr.setStatus("FAILED");
            tr.setErrorMessage(errorWithMethodRefs);

            ComplianceScorecardView scorecard = new ComplianceScorecardView(
                    run.getId(), "Run", targetUrl, OffsetDateTime.now(ZoneOffset.UTC), "PASSED",
                    95, ColourGradient.EMERALD, true, null,
                    null, null, null, Collections.emptyList(), 8, 8, 10,
                    157, 140, 17, 0, Collections.emptyMap(), Collections.emptyList()
            );

            SanitizedComplianceReport report = ComplianceReportGenerator.buildSanitizedReport(
                    run, pub, scorecard, List.of(tr));
            String json = objectMapper.writeValueAsString(report);
            assertThat(json).contains("Foo::add").contains("User::create").contains("List::of");
            assertThatCode(() -> ComplianceReportGenerator.assertSanitized(json, targetUrl))
                    .doesNotThrowAnyException();

            // Meanwhile, genuine compressed/loopback/trailing/IPv4-mapped IPv6 literals are still caught
            assertThat(ComplianceReportGenerator.sanitizeErrorMessage(
                    "Connect to fe80::1 or ::1 or 2001:db8:: or fe80:: or ::ffff:192.0.2.1 or [::ffff:192.0.2.1]:8080 failed",
                    targetUrl))
                    .doesNotContain("fe80::1")
                    .doesNotContain("::1")
                    .doesNotContain("2001:db8::")
                    .doesNotContain("fe80::")
                    .doesNotContain("::ffff:192.0.2.1")
                    .doesNotContain("192.0.2.1");
            for (String leakedIpv6 : List.of("fe80::1", "::1", "2001:db8::", "fe80::", "::ffff:192.0.2.1", "[::ffff:192.0.2.1]:8080")) {
                assertThatThrownBy(() ->
                        ComplianceReportGenerator.assertSanitized("{\"err\":\"Connect to " + leakedIpv6 + " failed\"}", targetUrl)
                ).as("Should reject leaked IPv6 literal: %s", leakedIpv6)
                        .isInstanceOf(SecurityException.class);
            }
        }

        @Test
        @DisplayName("Adversarial Zero-Leak: Sensitive query parameters and diverse credential headers are scrubbed")
        void testAdversarialCredentialsAndQuerySecretsSanitization() {
            String targetUrl = "https://idp.example.com/scim/v2";
            List<String> rawErrorsWithCredentials = List.of(
                    "Failure calling https://idp.example.com/Users?apiKey=SECRET_API_KEY_VALUE_12345",
                    "Auth failed at https://idp.example.com/Users?access_token=ya29.a0AfH6SMB_secretAccessToken123",
                    "Token expired: https://idp.example.com/Users?token=super_secret_session_token_xyz",
                    "Client rejected: https://idp.example.com/Users?client_secret=TOP_SECRET_CLIENT_SECRET_987",
                    "Invalid password parameter: https://idp.example.com/Users?password=SuperSecretPassword!#1",
                    "Header Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signatureValue123",
                    "Header Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ1Ng==",
                    "Raw Authorization: Bearer ghs_someVeryLongRandomInstallationTokenString9876543210"
            );

            for (String raw : rawErrorsWithCredentials) {
                String sanitized = ComplianceReportGenerator.sanitizeErrorMessage(raw, targetUrl);
                assertThat(sanitized).doesNotContain("SECRET_API_KEY_VALUE_12345");
                assertThat(sanitized).doesNotContain("ya29.a0AfH6SMB_secretAccessToken123");
                assertThat(sanitized).doesNotContain("super_secret_session_token_xyz");
                assertThat(sanitized).doesNotContain("TOP_SECRET_CLIENT_SECRET_987");
                assertThat(sanitized).doesNotContain("SuperSecretPassword!#1");
                assertThat(sanitized).doesNotContain("signatureValue123");
                assertThat(sanitized).doesNotContain("dXNlcjpwYXNzd29yZDEyMzQ1Ng==");
                assertThat(sanitized).doesNotContain("ghs_someVeryLongRandomInstallationTokenString9876543210");
            }
        }

        @Test
        @DisplayName("Adversarial Zero-Leak: PEM private keys of various formats are scrubbed from error messages")
        void testAdversarialPemPrivateKeyBlockSanitization() {
            String targetUrl = "https://scim.company.internal";
            String rsaKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAz7...rsaPrivateData...\n-----END RSA PRIVATE KEY-----";
            String ecKey = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIg...ecPrivateData...\n-----END EC PRIVATE KEY-----";
            String pkcs8Key = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADAN...pkcs8Data...\n-----END PRIVATE KEY-----";

            String rawMsg = "TLS handshake failed with keys:\n" + rsaKey + "\n" + ecKey + "\n" + pkcs8Key;
            String sanitized = ComplianceReportGenerator.sanitizeErrorMessage(rawMsg, targetUrl);

            assertThat(sanitized).doesNotContain("rsaPrivateData");
            assertThat(sanitized).doesNotContain("ecPrivateData");
            assertThat(sanitized).doesNotContain("pkcs8Data");
            assertThat(sanitized).doesNotContain("BEGIN RSA PRIVATE KEY");
            assertThat(sanitized).doesNotContain("BEGIN EC PRIVATE KEY");
            assertThat(sanitized).doesNotContain("BEGIN PRIVATE KEY");

            // assertSanitized rejects any JSON containing private key header
            for (String header : List.of("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----")) {
                assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized("{\"key\":\"" + header + "\"}", targetUrl))
                        .isInstanceOf(SecurityException.class)
                        .hasMessageContaining("private key pattern detected");
            }
        }

        @Test
        @DisplayName("Adversarial Zero-Leak: Raw HTTP exchange properties in report JSON are rejected by assertSanitized")
        void testAdversarialRawPayloadLeakDetection() {
            String targetUrl = "https://scim.example.com";
            for (String payloadField : List.of("\"requestBody\"", "\"responseBody\"", "\"requestHeaders\"", "\"responseHeaders\"")) {
                String leakingJson = "{\"status\":\"ok\"," + payloadField + ":\"leaked\"}";
                assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(leakingJson, targetUrl))
                        .isInstanceOf(SecurityException.class)
                        .hasMessageContaining("raw HTTP exchange payload detected");
            }
        }
    }

    // =========================================================================
    // 2. Submitter Attribution Privacy Invariants
    // =========================================================================
    @Nested
    @DisplayName("Submitter Attribution Privacy Invariants")
    class SubmitterPrivacyTests {

        @Test
        @DisplayName("When showSubmitter is false, submitter email must be null and omitted from JSON")
        void shouldNullifySubmitterWhenShowSubmitterIsFalse() throws Exception {
            UUID runId = UUID.randomUUID();
            CompliancePublishRequest request = new CompliancePublishRequest(
                    runId, "Privacy SCIM", "privacy-scim", "1.0.0",
                    "Privacy Org", "https://privacy.org", "Apache-2.0",
                    false, // showSubmitter = false
                    90, "TEAL_GREEN", 9, 10,
                    "confidential-submitter@privacy.org"
            );

            ComplianceReportGenerator generator = new ComplianceReportGenerator();
            SanitizedComplianceReport report = generator.generate(request, OffsetDateTime.now(ZoneOffset.UTC));

            // Java record model verification
            assertThat(report.metadata().submitter()).isNull();

            // Serialized JSON verification (NON_NULL must omit "submitter")
            String json = objectMapper.writeValueAsString(report);
            assertThat(json).doesNotContain("confidential-submitter@privacy.org");
            assertThat(json).doesNotContain("\"submitter\"");
        }

        @Test
        @DisplayName("When showSubmitter is true, submitter email must be included in metadata and JSON")
        void shouldIncludeSubmitterWhenShowSubmitterIsTrue() throws Exception {
            UUID runId = UUID.randomUUID();
            CompliancePublishRequest request = new CompliancePublishRequest(
                    runId, "Public SCIM", "public-scim", "1.0.0",
                    "Public Org", "https://public.org", "MIT",
                    true, // showSubmitter = true
                    95, "EMERALD", 10, 10,
                    "public-author@public.org"
            );

            ComplianceReportGenerator generator = new ComplianceReportGenerator();
            SanitizedComplianceReport report = generator.generate(request, OffsetDateTime.now(ZoneOffset.UTC));

            assertThat(report.metadata().submitter()).isEqualTo("public-author@public.org");

            String json = objectMapper.writeValueAsString(report);
            assertThat(json).contains("\"submitter\":\"public-author@public.org\"");
        }

        @Test
        @DisplayName("buildSanitizedReport adheres to ValidationRunPublication.showSubmitter flag")
        void shouldAdhereToPublicationShowSubmitterFlag() {
            ValidationRun run = new ValidationRun();
            org.springframework.test.util.ReflectionTestUtils.setField(run, "id", UUID.randomUUID());
            run.setTargetUrl("https://scim.example.com");

            ComplianceScorecardView scorecard = new ComplianceScorecardView(
                    run.getId(), "Run", "https://scim.example.com", OffsetDateTime.now(ZoneOffset.UTC),
                    "PASSED", 88, ColourGradient.TEAL_GREEN, true, null,
                    null, null, null, Collections.emptyList(), 9, 9, 10,
                    157, 130, 27, 0, Collections.emptyMap(), Collections.emptyList()
            );

            // Case 1: showSubmitter = false
            ValidationRunPublication pubFalse = new ValidationRunPublication();
            pubFalse.setShowSubmitter(false);
            pubFalse.setCreatedByEmail("secret@internal.corp");
            SanitizedComplianceReport report1 = ComplianceReportGenerator.buildSanitizedReport(run, pubFalse, scorecard, Collections.emptyList());
            assertThat(report1.metadata().submitter()).isNull();

            // Case 2: showSubmitter = true
            ValidationRunPublication pubTrue = new ValidationRunPublication();
            pubTrue.setShowSubmitter(true);
            pubTrue.setCreatedByEmail("public@corp.org");
            SanitizedComplianceReport report2 = ComplianceReportGenerator.buildSanitizedReport(run, pubTrue, scorecard, Collections.emptyList());
            assertThat(report2.metadata().submitter()).isEqualTo("public@corp.org");
        }
    }

    // =========================================================================
    // 3. SVG XML DOM Geometry & Gradient Parsing across all 5 Brackets
    // =========================================================================
    @Nested
    @DisplayName("SVG XML DOM Geometry & Gradient Invariants")
    class SvgXmlDomInvariantsTests {

        @ParameterizedTest(name = "Bracket {0}: score={1}%, caps={2}/{3}, expectedGradient={4}")
        @CsvSource({
                "RED (0%),        0,   0, 10, RED",
                "RED (25%),      25,   2, 10, RED",
                "RED (49%),      49,   4, 10, RED",
                "ORANGE (50%),   50,   5, 10, ORANGE",
                "ORANGE (69%),   69,   6, 10, ORANGE",
                "AMBER (70%),    70,   7, 10, AMBER",
                "AMBER (75%),    75,   7, 10, AMBER",
                "AMBER (84%),    84,   8, 10, AMBER",
                "TEAL_GREEN (85%), 85, 8, 10, TEAL_GREEN",
                "TEAL_GREEN (94%), 94, 9, 10, TEAL_GREEN",
                "EMERALD (95%),  95,   9, 10, EMERALD",
                "EMERALD (100%), 100, 10, 10, EMERALD"
        })
        @DisplayName("SVG badges across all 5 brackets must parse as valid XML DOM with exact gradient stops and geometry")
        void shouldParseSvgXmlDomAcrossAllGradientBrackets(
                String label, int score, int compliantCaps, int totalCaps, String gradientName) throws Exception {

            ColourGradient expectedGradient = ColourGradient.valueOf(gradientName);
            String badgeId = "bracket-" + score;
            String svg = badgeGenerator.generate(score, compliantCaps, totalCaps, badgeId);

            assertThat(svg).isNotBlank();

            // 1. Parse with standard XML DocumentBuilder DOM parser (verifies well-formed XML)
            Document doc = documentBuilder.parse(new ByteArrayInputStream(svg.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();

            // 2. Verify root <svg> geometry and namespaces
            assertThat(root.getTagName()).isEqualTo("svg");
            assertThat(root.getAttribute("xmlns")).isEqualTo("http://www.w3.org/2000/svg");
            assertThat(root.getAttribute("xmlns:xlink")).isEqualTo("http://www.w3.org/1999/xlink");
            assertThat(root.getAttribute("height")).isEqualTo("20");

            int width = Integer.parseInt(root.getAttribute("width"));
            assertThat(width).isGreaterThanOrEqualTo(152); // leftWidth(60) + rightWidth(>=92)
            assertThat(root.getAttribute("viewBox")).isEqualTo("0 0 " + width + " 20");
            assertThat(root.getAttribute("role")).isEqualTo("img");

            String expectedValueText = score + "% · " + compliantCaps + "/" + totalCaps + " caps";
            assertThat(root.getAttribute("aria-label")).isEqualTo("SCIM 2.0: " + expectedValueText);

            // 3. Accessibility elements (<title> and <desc>)
            NodeList titleList = root.getElementsByTagName("title");
            assertThat(titleList.getLength()).isEqualTo(1);
            assertThat(titleList.item(0).getTextContent()).isEqualTo("SCIM 2.0: " + expectedValueText);

            NodeList descList = root.getElementsByTagName("desc");
            assertThat(descList.getLength()).isEqualTo(1);
            assertThat(descList.item(0).getTextContent())
                    .contains("SCIM 2.0 compliance scorecard: " + score + "% Core Conformance");

            // 4. Defs: LinearGradients and ClipPath
            String expectedGradId = "scim-g-" + badgeId;
            String expectedOverlayId = "scim-o-" + badgeId;
            String expectedClipId = "scim-c-" + badgeId;

            NodeList linearGradients = root.getElementsByTagName("linearGradient");
            assertThat(linearGradients.getLength()).isEqualTo(2);

            // Verify main score gradient
            Element mainGrad = findElementById(linearGradients, expectedGradId);
            assertThat(mainGrad).isNotNull();
            assertThat(mainGrad.getAttribute("x1")).isEqualTo("0%");
            assertThat(mainGrad.getAttribute("y1")).isEqualTo("0%");
            assertThat(mainGrad.getAttribute("x2")).isEqualTo("100%");
            assertThat(mainGrad.getAttribute("y2")).isEqualTo("100%");

            NodeList stops = mainGrad.getElementsByTagName("stop");
            assertThat(stops.getLength()).isEqualTo(2);
            Element stop0 = (Element) stops.item(0);
            Element stop1 = (Element) stops.item(1);
            assertThat(stop0.getAttribute("offset")).isEqualTo("0%");
            assertThat(stop0.getAttribute("stop-color")).isEqualTo(expectedGradient.getStartColor());
            assertThat(stop1.getAttribute("offset")).isEqualTo("100%");
            assertThat(stop1.getAttribute("stop-color")).isEqualTo(expectedGradient.getEndColor());

            // Verify overlay gloss gradient
            Element overlayGrad = findElementById(linearGradients, expectedOverlayId);
            assertThat(overlayGrad).isNotNull();

            // Verify clipPath
            NodeList clipPaths = root.getElementsByTagName("clipPath");
            assertThat(clipPaths.getLength()).isEqualTo(1);
            Element clipPath = (Element) clipPaths.item(0);
            assertThat(clipPath.getAttribute("id")).isEqualTo(expectedClipId);
            Element clipRect = (Element) clipPath.getElementsByTagName("rect").item(0);
            assertThat(clipRect.getAttribute("width")).isEqualTo(String.valueOf(width));
            assertThat(clipRect.getAttribute("height")).isEqualTo("20");
            assertThat(clipRect.getAttribute("rx")).isEqualTo("3");

            // 5. Geometry containers (<g clip-path="...">)
            NodeList rects = root.getElementsByTagName("rect");
            // 1 in clipPath + 3 in clipped group = 4 rects
            assertThat(rects.getLength()).isEqualTo(4);

            // Verify gradient fill reference
            Element gradientRect = (Element) rects.item(2);
            assertThat(gradientRect.getAttribute("fill")).isEqualTo("url(#" + expectedGradId + ")");
            assertThat(Integer.parseInt(gradientRect.getAttribute("x"))).isEqualTo(60);
            assertThat(Integer.parseInt(gradientRect.getAttribute("width"))).isGreaterThanOrEqualTo(92);

            // 6. Text Elements & Anchors
            NodeList textGroups = root.getElementsByTagName("g");
            Element textGroup = (Element) textGroups.item(1);
            assertThat(textGroup.getAttribute("text-anchor")).isEqualTo("middle");
            assertThat(textGroup.getAttribute("aria-hidden")).isEqualTo("true");

            NodeList textNodes = textGroup.getElementsByTagName("text");
            assertThat(textNodes.getLength()).isEqualTo(4);
            assertThat(textNodes.item(0).getTextContent()).isEqualTo("SCIM 2.0");
            assertThat(textNodes.item(1).getTextContent()).isEqualTo("SCIM 2.0");
            assertThat(textNodes.item(2).getTextContent()).isEqualTo(expectedValueText);
            assertThat(textNodes.item(3).getTextContent()).isEqualTo(expectedValueText);
        }

        @Test
        @DisplayName("SVG badge ID sanitization prevents XML attribute injection")
        void shouldSanitizeBadgeIdToPreventXmlInjection() throws Exception {
            String maliciousId = "\"><script>alert(1)</script><linearGradient id=\"injected";
            String svg = badgeGenerator.generate(95, 10, 10, maliciousId);

            // Must parse cleanly without throwing XML parse exception
            Document doc = documentBuilder.parse(new ByteArrayInputStream(svg.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();

            // Malicious script tags must not exist
            assertThat(root.getElementsByTagName("script").getLength()).isEqualTo(0);

            // ID should only retain alphanumeric characters
            String sanitizedSafeId = "scriptalert1scriptlinearGradientidinjected";
            assertThat(root.getElementsByTagName("linearGradient").item(0).getAttributes().getNamedItem("id").getTextContent())
                    .isEqualTo("scim-g-" + sanitizedSafeId);
        }

        @ParameterizedTest(name = "Fallback test for ID: ''{0}''")
        @ValueSource(strings = {"", "   ", "???", "$$$", "><", "   !@#   "})
        @DisplayName("SVG badge ID fallback to 'def' when badgeId is empty, blank, or stripped")
        void shouldFallbackToDefWhenBadgeIdIsBlankOrStripped(String blankOrStrippedId) throws Exception {
            String svg = badgeGenerator.generate(95, 10, 10, blankOrStrippedId);
            Document doc = documentBuilder.parse(new ByteArrayInputStream(svg.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();
            int width = Integer.parseInt(root.getAttribute("width"));
            assertThat(root.getAttribute("viewBox")).isEqualTo("0 0 " + width + " 20");
            assertThat(root.getElementsByTagName("linearGradient").item(0).getAttributes().getNamedItem("id").getTextContent())
                    .isEqualTo("scim-g-def");
            assertThat(root.getElementsByTagName("clipPath").item(0).getAttributes().getNamedItem("id").getTextContent())
                    .isEqualTo("scim-c-def");
        }

        @Test
        @DisplayName("SVG badge ID fallback to 'def' when badgeId is null")
        void shouldFallbackToDefWhenBadgeIdIsNull() throws Exception {
            String svg = badgeGenerator.generate(95, 10, 10, null);
            Document doc = documentBuilder.parse(new ByteArrayInputStream(svg.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();
            int width = Integer.parseInt(root.getAttribute("width"));
            assertThat(root.getAttribute("viewBox")).isEqualTo("0 0 " + width + " 20");
            assertThat(root.getElementsByTagName("linearGradient").item(0).getAttributes().getNamedItem("id").getTextContent())
                    .isEqualTo("scim-g-def");
        }

        private Element findElementById(NodeList list, String id) {
            for (int i = 0; i < list.getLength(); i++) {
                Element el = (Element) list.item(i);
                if (id.equals(el.getAttribute("id"))) {
                    return el;
                }
            }
            return null;
        }
    }

    // =========================================================================
    // 4. Sample Fixture Run IDs & Badge Generation Invariants
    // =========================================================================
    @Nested
    @DisplayName("Sample Fixture Run IDs & Badge Generation Invariants")
    class SampleFixtureAndBadgeInvariantsTests {

        @Test
        @DisplayName("Sample badge must generate exact text 'SCIM 2.0 | 98% · 9/10 sample' and sample aria-label")
        void testSampleFixtureBadgeGenerationExactTextAndVisual() throws Exception {
            String badgeSvg = badgeGenerator.generate(98, 9, 10, "fixture-run-1", true);
            assertThat(badgeSvg).isNotBlank();

            Document doc = documentBuilder.parse(new ByteArrayInputStream(badgeSvg.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();

            // 1. Accessibility attributes
            assertThat(root.getAttribute("aria-label")).isEqualTo("SCIM 2.0 (sample): 98% · 9/10");

            NodeList titleList = root.getElementsByTagName("title");
            assertThat(titleList.getLength()).isEqualTo(1);
            assertThat(titleList.item(0).getTextContent()).isEqualTo("SCIM 2.0 (sample): 98% · 9/10");

            NodeList descList = root.getElementsByTagName("desc");
            assertThat(descList.getLength()).isEqualTo(1);
            assertThat(descList.item(0).getTextContent())
                    .isEqualTo("SCIM 2.0 sample compliance scorecard fixture: 98% Core Conformance, 9/10 capabilities");

            // 2. Visible text elements: Left='SCIM 2.0', Right='98% · 9/10 sample'
            NodeList textNodes = root.getElementsByTagName("text");
            assertThat(textNodes.getLength()).isEqualTo(4); // 2 shadow + 2 main
            assertThat(textNodes.item(0).getTextContent()).isEqualTo("SCIM 2.0");
            assertThat(textNodes.item(1).getTextContent()).isEqualTo("SCIM 2.0");
            assertThat(textNodes.item(2).getTextContent()).isEqualTo("98% · 9/10 sample");
            assertThat(textNodes.item(3).getTextContent()).isEqualTo("98% · 9/10 sample");
        }

        @Test
        @DisplayName("Non-sample badge must generate 'SCIM 2.0 | 98% · 9/10 caps' without 'sample' tag")
        void testNonSampleFixtureBadgeGenerationText() throws Exception {
            String badgeSvg = badgeGenerator.generate(98, 9, 10, "fixture-run-2", false);
            assertThat(badgeSvg).isNotBlank();

            Document doc = documentBuilder.parse(new ByteArrayInputStream(badgeSvg.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();

            assertThat(root.getAttribute("aria-label")).isEqualTo("SCIM 2.0: 98% · 9/10 caps");

            NodeList textNodes = root.getElementsByTagName("text");
            assertThat(textNodes.item(2).getTextContent()).isEqualTo("98% · 9/10 caps");
            assertThat(textNodes.item(3).getTextContent()).isEqualTo("98% · 9/10 caps");
            assertThat(badgeSvg).doesNotContain("sample");
        }

        @Test
        @DisplayName("Configurable sample run IDs recognition adheres to app.compliance.sample-run-ids")
        void testSampleFixtureRunIdRecognitionAndConfig() {
            UUID default1 = UUID.fromString("11111111-1111-1111-1111-111111111111");
            UUID default2 = UUID.fromString("22222222-2222-2222-2222-222222222222");
            UUID nonSample = UUID.fromString("33333333-3333-3333-3333-333333333333");

            // 1. Default sample IDs
            assertThat(ComplianceReportGenerator.isSampleRun(default1)).isTrue();
            assertThat(ComplianceReportGenerator.isSampleRun(default2)).isTrue();
            assertThat(ComplianceReportGenerator.isSampleRun(nonSample)).isFalse();

            // 2. Custom CSV matching
            String customCsv = "44444444-4444-4444-4444-444444444444, 55555555-5555-5555-5555-555555555555";
            UUID custom1 = UUID.fromString("44444444-4444-4444-4444-444444444444");
            assertThat(ComplianceReportGenerator.isConfiguredSampleRun(custom1, customCsv)).isTrue();
            assertThat(ComplianceReportGenerator.isConfiguredSampleRun(default1, customCsv)).isFalse();
            assertThat(ComplianceReportGenerator.isConfiguredSampleRun(null, customCsv)).isFalse();
            assertThat(ComplianceReportGenerator.isConfiguredSampleRun(custom1, null)).isFalse();
            assertThat(ComplianceReportGenerator.isConfiguredSampleRun(custom1, "  ")).isFalse();
        }

        @Test
        @DisplayName("Serialized report JSON includes isSampleFixture only when true")
        void testSampleReportSerializationMetadataAndJson() throws Exception {
            UUID sampleId = UUID.fromString("11111111-1111-1111-1111-111111111111");
            UUID standardId = UUID.randomUUID();

            ValidationRun runSample = new ValidationRun();
            org.springframework.test.util.ReflectionTestUtils.setField(runSample, "id", sampleId);
            runSample.setTargetUrl("https://scim.example.com");

            ValidationRun runStandard = new ValidationRun();
            org.springframework.test.util.ReflectionTestUtils.setField(runStandard, "id", standardId);
            runStandard.setTargetUrl("https://scim.example.com");

            ComplianceScorecardView scorecard = new ComplianceScorecardView(
                    sampleId, "Sample Run", "https://scim.example.com", OffsetDateTime.now(ZoneOffset.UTC),
                    "PASSED", 98, ColourGradient.EMERALD, true, null,
                    null, null, null, Collections.emptyList(), 9, 9, 10,
                    157, 140, 17, 0, Collections.emptyMap(), Collections.emptyList()
            );

            // Sample run generates isSampleFixture = true in metadata and JSON
            SanitizedComplianceReport sampleReport = ComplianceReportGenerator.buildSanitizedReport(
                    runSample, null, scorecard, Collections.emptyList()
            );
            assertThat(sampleReport.metadata().isSampleFixture()).isEqualTo(Boolean.TRUE);
            String sampleJson = objectMapper.writeValueAsString(sampleReport);
            assertThat(sampleJson).contains("\"isSampleFixture\":true");

            // Standard run has null isSampleFixture and omits field from JSON
            SanitizedComplianceReport standardReport = ComplianceReportGenerator.buildSanitizedReport(
                    runStandard, null, scorecard, Collections.emptyList()
            );
            assertThat(standardReport.metadata().isSampleFixture()).isNull();
            String standardJson = objectMapper.writeValueAsString(standardReport);
            assertThat(standardJson).doesNotContain("\"isSampleFixture\"");
        }
    }
}
