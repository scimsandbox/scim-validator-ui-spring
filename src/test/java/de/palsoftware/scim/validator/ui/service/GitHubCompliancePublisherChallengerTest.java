package de.palsoftware.scim.validator.ui.service;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import de.palsoftware.scim.validator.ui.mock.MockGitHubApiServer;
import de.palsoftware.scim.validator.ui.model.spec.ComplianceCatalogEntry;
import de.palsoftware.scim.validator.ui.model.spec.CompliancePublicationResult;
import de.palsoftware.scim.validator.ui.model.spec.CompliancePublishRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Empirical Challenger Verification Suite for GitHub Compliance Publisher & Mock GitHub API Server.
 * Stress-tests concurrency, fault injection (405, 422, 404, 401), branch cleanup invariant in finally,
 * and corrupt/adversarial PEM private key handling.
 */
class GitHubCompliancePublisherChallengerTest {

    private MockGitHubApiServer mockServer;
    private KeyPair rsaKeyPair;
    private String pkcs8Pem;
    private ObjectMapper objectMapper;
    private ComplianceBadgeGenerator badgeGenerator;
    private ComplianceReportGenerator reportGenerator;
    private GitHubAuthService authService;
    private GitHubCompliancePublisherService publisherService;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        rsaKeyPair = kpg.generateKeyPair();

        byte[] pkcs8Bytes = rsaKeyPair.getPrivate().getEncoded();
        pkcs8Pem = "-----BEGIN PRIVATE KEY-----\n" +
                Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(pkcs8Bytes) +
                "\n-----END PRIVATE KEY-----";

        mockServer = new MockGitHubApiServer();
        objectMapper = JsonMapper.builder().build();
        badgeGenerator = new ComplianceBadgeGenerator();
        reportGenerator = new ComplianceReportGenerator();

        authService = new GitHubAuthService(
                "123456",
                "78910",
                pkcs8Pem,
                mockServer.getBaseUrl(),
                objectMapper,
                HttpClient.newHttpClient()
        );

        publisherService = new GitHubCompliancePublisherService(
                authService,
                reportGenerator,
                badgeGenerator,
                objectMapper,
                HttpClient.newHttpClient(),
                mockServer.getBaseUrl()
        );
        publisherService.setEnabled(true);
        publisherService.setRepo("scimsandbox/scim-website");
        publisherService.setBranch("main");
        publisherService.setPublicBaseUrl("https://scimsandbox.net");
    }

    @AfterEach
    void tearDown() {
        if (mockServer != null) {
            mockServer.close();
        }
    }

    // =========================================================================
    // 1. CONCURRENCY & LOCK SERIALIZATION STRESS TESTS
    // =========================================================================

    @Test
    @DisplayName("Stress Test: 10 concurrent publish executions under fair ReentrantLock serialize cleanly without branch collisions")
    void testConcurrentPublishUnderHighContention() throws Exception {
        int concurrency = 10;
        ExecutorService executor = Executors.newFixedThreadPool(concurrency);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(concurrency);

        List<CompliancePublicationResult> results = new CopyOnWriteArrayList<>();
        List<Throwable> errors = new CopyOnWriteArrayList<>();

        for (int i = 0; i < concurrency; i++) {
            final int index = i;
            executor.submit(() -> {
                try {
                    startLatch.await(); // Synchronize all threads at the gate
                    UUID runId = UUID.randomUUID();
                    CompliancePublishRequest req = new CompliancePublishRequest(
                            runId,
                            "ConcurrentProduct " + index,
                            "concurrent-product-" + index,
                            "1.0." + index,
                            "Vendor " + index,
                            "https://example.com/p" + index,
                            "Apache-2.0",
                            80 + index,
                            "EMERALD",
                            8,
                            10
                    );
                    CompliancePublicationResult res = publisherService.publish(req);
                    results.add(res);
                } catch (Throwable t) {
                    errors.add(t);
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown(); // Unleash all threads simultaneously
        boolean finished = doneLatch.await(30, TimeUnit.SECONDS);
        executor.shutdown();

        assertThat(finished).as("All concurrent publishing tasks should complete within timeout").isTrue();
        assertThat(errors).as("No threads should encounter exceptions under fair lock").isEmpty();
        assertThat(results).hasSize(concurrency);

        for (CompliancePublicationResult result : results) {
            assertThat(result.success()).isTrue();
            assertThat(result.prUrl()).isNotBlank();
            assertThat(result.mergeCommitSha()).isNotBlank();
        }

        // Verify Branch Lifecycle: Exactly concurrency branches created, and all deleted in finally
        List<MockGitHubApiServer.RecordedRequest> recorded = mockServer.getRecordedRequests();
        long branchCreations = recorded.stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        long branchDeletions = recorded.stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains("/git/refs/heads/publish/"))
                .count();

        assertThat(branchCreations).as("Every concurrent publish should create its branch").isEqualTo(concurrency);
        assertThat(branchDeletions).as("Every created branch must be deleted in finally").isEqualTo(concurrency);
    }

    @Test
    @DisplayName("Stress Test: Double-checked locking prevents duplicate token exchanges under 20 concurrent threads")
    void testConcurrentAuthTokenExchangeDoubleCheckedLocking() throws Exception {
        int threads = 20;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threads);

        List<String> tokens = new CopyOnWriteArrayList<>();
        List<Throwable> errors = new CopyOnWriteArrayList<>();

        for (int i = 0; i < threads; i++) {
            executor.submit(() -> {
                try {
                    startLatch.await();
                    String token = authService.getInstallationAccessToken();
                    tokens.add(token);
                } catch (Throwable t) {
                    errors.add(t);
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        boolean completed = doneLatch.await(10, TimeUnit.SECONDS);
        executor.shutdown();

        assertThat(completed).isTrue();
        assertThat(errors).isEmpty();
        assertThat(tokens).hasSize(threads);

        // All 20 threads must receive the EXACT SAME token instance
        String firstToken = tokens.get(0);
        for (String t : tokens) {
            assertThat(t).isEqualTo(firstToken);
        }

        // Double-checked locking verification: exactly 1 HTTP request made to /app/installations/:id/access_tokens
        long tokenExchangeRequests = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().contains("/access_tokens"))
                .count();
        assertThat(tokenExchangeRequests).as("Exactly 1 token exchange request should be made despite 20 concurrent callers").isEqualTo(1);
    }

    // =========================================================================
    // 2. FAULT INJECTION TESTS: 405, 422, 404, 401
    // =========================================================================

    @Test
    @DisplayName("Fault Injection (422): Recovers from 'Reference already exists' by deleting stale branch and recreating")
    void testBranchAlreadyExists422Recovery() {
        mockServer.setSimulateBranchExists(true);

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "422 Product", "p422", "1.0.0",
                "Vendor", "https://example.com", "MIT", 90, "EMERALD", 9, 10
        );

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        List<MockGitHubApiServer.RecordedRequest> requests = mockServer.getRecordedRequests();
        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/p422-" + shortId;

        // Verify recovery sequence:
        // 1. POST /git/refs (returns 422)
        // 2. DELETE /git/refs/heads/publish/p422-... (clearing stale branch)
        // 3. POST /git/refs (retry succeeds with 201)
        // ... flow continues ...
        // 4. DELETE /git/refs/heads/publish/p422-... (step 10 cleanup in finally)
        long postRefCalls = requests.stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).as("Branch creation should have been attempted twice (1 initial + 1 retry)").isEqualTo(2);

        long deleteRefCalls = requests.stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).as("Branch should have been deleted twice: once on 422 recovery, once in finally").isEqualTo(2);
    }

    @Test
    @DisplayName("Fault Injection (405): Retries on merge conflict with backoff jitter and succeeds on attempt 2")
    void testMergeConflict405RetrySuccess() {
        mockServer.setSimulateMergeConflictTimes(1);

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Conflict Product", "conflict-p", "1.0.0",
                "Vendor", "https://example.com", "MIT", 85, "TEAL_GREEN", 8, 10
        );

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        // Ensure 2 branches created and 2 branches deleted (1 failed attempt cleaned up + 1 successful attempt cleaned up)
        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/conflict-p-" + shortId;

        long postRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).isEqualTo(2);

        long deleteRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).isEqualTo(2);
    }

    @Test
    @DisplayName("Fault Injection (405 Exhausted): Fails after 3 attempts and cleans up branch on EVERY attempt")
    void testMergeConflict405ExhaustedRetries() {
        mockServer.setSimulateMergeConflict(true); // Persist 405 indefinitely

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Persistent Conflict", "persistent-p", "1.0.0",
                "Vendor", "https://example.com", "MIT", 85, "TEAL_GREEN", 8, 10
        );

        assertThatThrownBy(() -> publisherService.publish(request))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to publish compliance report after 3 attempts");

        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/persistent-p-" + shortId;

        // Exactly 3 attempts, and exactly 3 branches cleaned up in finally
        long postRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).isEqualTo(3);

        long deleteRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).isEqualTo(3);
    }

    @Test
    @DisplayName("Fault Injection (409): Retries on HTTP 409 merge conflict during squash-merge and succeeds on attempt 2")
    void testMergeConflict409RetrySuccess() {
        mockServer.setSimulateMergeConflictTimes(1, 409);

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "409 Conflict Product", "conflict-409-p", "1.0.0",
                "Vendor", "https://example.com", "MIT", 85, "TEAL_GREEN", 8, 10
        );

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/conflict-409-p-" + shortId;

        // Ensure 2 branches created and 2 branches deleted (1 failed attempt cleaned up + 1 successful attempt cleaned up)
        long postRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).isEqualTo(2);

        long deleteRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).isEqualTo(2);
    }

    @Test
    @DisplayName("Fault Injection (409 Exhausted): Fails after 3 attempts on persistent 409 conflict and cleans up branch on every attempt")
    void testMergeConflict409ExhaustedRetries() {
        mockServer.setSimulateMergeConflict(true, 409); // Persist 409 indefinitely

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Persistent 409 Conflict", "persistent-409-p", "1.0.0",
                "Vendor", "https://example.com", "MIT", 85, "TEAL_GREEN", 8, 10
        );

        assertThatThrownBy(() -> publisherService.publish(request))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to publish compliance report after 3 attempts");

        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/persistent-409-p-" + shortId;

        long postRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).isEqualTo(3);

        long deleteRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).isEqualTo(3);
    }

    @Test
    @DisplayName("Fault Injection (422 Branch Update): Retries on HTTP 422 branch update conflict and succeeds on attempt 2")
    void testBranchUpdateConflict422RetrySuccess() {
        mockServer.setSimulateBranchUpdateConflict(422, 1);

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "422 Ref Conflict Product", "ref-conflict-422", "1.0.0",
                "Vendor", "https://example.com", "MIT", 90, "EMERALD", 9, 10
        );

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/ref-conflict-422-" + shortId;

        long postRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).isEqualTo(2);

        long deleteRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).isEqualTo(2);
    }

    @Test
    @DisplayName("Fault Injection (409 Branch Update): Retries on HTTP 409 branch update conflict and succeeds on attempt 2")
    void testBranchUpdateConflict409RetrySuccess() {
        mockServer.setSimulateBranchUpdateConflict(409, 1);

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "409 Ref Conflict Product", "ref-conflict-409", "1.0.0",
                "Vendor", "https://example.com", "MIT", 90, "EMERALD", 9, 10
        );

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        String shortId = runId.toString().substring(0, 8);
        String targetBranch = "publish/ref-conflict-409-" + shortId;

        long postRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                .count();
        assertThat(postRefCalls).isEqualTo(2);

        long deleteRefCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch))
                .count();
        assertThat(deleteRefCalls).isEqualTo(2);
    }

    @Test
    @DisplayName("Fault Injection (Branch Protection): Non-retryable 405 fails fast without wasting retries")
    void testBranchProtection405FailsFastWithoutRetry() throws Exception {
        String protectionError = "Pull request blocked by branch protection rule: review is required";
        try (FaultInjectingGitHubServer customServer = new FaultInjectingGitHubServer(9, false, 405, protectionError)) {
            GitHubAuthService customAuth = new GitHubAuthService(
                    "123456", "78910", pkcs8Pem, customServer.getBaseUrl(), objectMapper, HttpClient.newHttpClient()
            );
            GitHubCompliancePublisherService customPublisher = new GitHubCompliancePublisherService(
                    customAuth, reportGenerator, badgeGenerator, objectMapper, HttpClient.newHttpClient(), customServer.getBaseUrl()
            );
            customPublisher.setEnabled(true);
            customPublisher.setRepo("scimsandbox/scim-website");
            customPublisher.setBranch("main");

            UUID runId = UUID.randomUUID();
            CompliancePublishRequest request = new CompliancePublishRequest(
                    runId, "Protected Branch Product", "protected-prod", "1.0.0",
                    "Vendor", "https://example.com", "MIT", 90, "EMERALD", 9, 10
            );

            // Must throw RuntimeException wrapping IllegalStateException (non-retryable branch protection) immediately on attempt 1
            assertThatThrownBy(() -> customPublisher.publish(request))
                    .isInstanceOf(RuntimeException.class)
                    .hasCauseInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("blocked by repository branch protection (HTTP 405)");

            String shortId = runId.toString().substring(0, 8);
            String targetBranch = "publish/protected-prod-" + shortId;

            // Invariant 1: branch creation attempted exactly once (no useless retries)
            long postRefCalls = customServer.getRecordedRequests().stream()
                    .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/refs"))
                    .count();
            assertThat(postRefCalls).isEqualTo(1);

            // Invariant 2: temporary branch was cleaned up in finally
            boolean deleteCalled = customServer.getRecordedRequests().stream()
                    .anyMatch(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch));
            assertThat(deleteCalled).isTrue();
        }
    }

    @Test
    @DisplayName("Narrow publishLock: Two distinct runs publish concurrently without serializing external GitHub API calls")
    void testNarrowPublishLockAllowsConcurrentDistinctPublications() throws Exception {
        UUID run1 = UUID.randomUUID();
        UUID run2 = UUID.randomUUID();

        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch bothInFlightAtTreeStep = new CountDownLatch(2);
        CountDownLatch doneLatch = new CountDownLatch(2);
        AtomicInteger inFlightTrees = new AtomicInteger(0);
        AtomicInteger maxConcurrentTrees = new AtomicInteger(0);
        java.util.concurrent.atomic.AtomicBoolean overlapVerified = new java.util.concurrent.atomic.AtomicBoolean(false);

        mockServer.setRequestInterceptor(req -> {
            if ("POST".equalsIgnoreCase(req.method()) && req.path().endsWith("/git/trees")) {
                int current = inFlightTrees.incrementAndGet();
                maxConcurrentTrees.accumulateAndGet(current, Math::max);
                bothInFlightAtTreeStep.countDown();
                try {
                    if (bothInFlightAtTreeStep.await(5, TimeUnit.SECONDS)) {
                        overlapVerified.set(true);
                    }
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                } finally {
                    inFlightTrees.decrementAndGet();
                }
            }
        });

        List<CompliancePublicationResult> results = new CopyOnWriteArrayList<>();
        List<Throwable> errors = new CopyOnWriteArrayList<>();

        ExecutorService executor = Executors.newFixedThreadPool(2);

        executor.submit(() -> {
            try {
                startLatch.await();
                CompliancePublishRequest req1 = new CompliancePublishRequest(
                        run1, "Parallel A", "parallel-a", "1.0.0",
                        "Vendor", "https://example.com", "MIT", 90, "EMERALD", 9, 10
                );
                results.add(publisherService.publish(req1));
            } catch (Throwable t) {
                errors.add(t);
            } finally {
                doneLatch.countDown();
            }
        });

        executor.submit(() -> {
            try {
                startLatch.await();
                CompliancePublishRequest req2 = new CompliancePublishRequest(
                        run2, "Parallel B", "parallel-b", "1.0.0",
                        "Vendor", "https://example.com", "MIT", 90, "EMERALD", 9, 10
                );
                results.add(publisherService.publish(req2));
            } catch (Throwable t) {
                errors.add(t);
            } finally {
                doneLatch.countDown();
            }
        });

        startLatch.countDown();
        assertThat(doneLatch.await(10, TimeUnit.SECONDS)).isTrue();
        executor.shutdown();

        assertThat(errors).isEmpty();
        assertThat(overlapVerified.get())
                .as("Both distinct publications must execute GitHub API requests concurrently in-flight")
                .isTrue();
        assertThat(maxConcurrentTrees.get()).isEqualTo(2);
        assertThat(results).hasSize(2);
        assertThat(results.get(0).success()).isTrue();
        assertThat(results.get(1).success()).isTrue();
    }

    @Test
    @DisplayName("Fault Injection (404): Initial 404 on index.json gracefully initializes catalog without error")
    void testInitialIndexJson404CreatesFreshCatalog() throws Exception {
        mockServer.setExistingIndexJson(null); // Server returns 404 on contents/compliance/index.json

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Initial Product", "init-p", "1.0.0",
                "Vendor", "https://example.com", "Apache-2.0", 95, "EMERALD", 10, 10
        );

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        // Inspect tree payload to verify compliance/index.json was created with 1 entry
        var treeReq = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/trees"))
                .findFirst().orElseThrow();
        JsonNode treeJson = objectMapper.readTree(treeReq.body());
        String indexContent = null;
        for (JsonNode entry : treeJson.path("tree")) {
            if ("compliance/index.json".equals(entry.path("path").asString())) {
                indexContent = entry.path("content").asString();
            }
        }
        assertThat(indexContent).isNotNull();
        List<ComplianceCatalogEntry> list = objectMapper.readValue(indexContent, new TypeReference<>() {});
        assertThat(list).hasSize(1);
        assertThat(list.get(0).runId()).isEqualTo(runId);
        assertThat(list.get(0).productName()).isEqualTo("Initial Product");
    }

    @Test
    @DisplayName("Fault Injection (Corrupt index.json): Fails closed instead of wiping existing catalog")
    void testCorruptIndexJsonFailsClosedWithoutWipingCatalog() {
        mockServer.setExistingIndexJson("{corrupt-json-payload");

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Safe Product", "safe-product", "1.0.0",
                "Vendor", "https://example.com", "Apache-2.0", 95, "EMERALD", 10, 10
        );

        assertThatThrownBy(() -> publisherService.publish(request))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Error reading compliance/index.json");

        long treeCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/trees"))
                .count();
        assertThat(treeCalls).as("Must not create tree or overwrite index.json when catalog read fails").isZero();
    }

    @Test
    @DisplayName("Service Boundary Validation: Path traversal in productVersion is rejected before GitHub API calls")
    void testRejectPathTraversalInProductVersionAtServiceBoundary() {
        UUID runId = UUID.randomUUID();
        for (String badVersion : List.of("../evil", "v1/../../etc/passwd", "1.0..0", "v1\\foo", "")) {
            CompliancePublishRequest request = new CompliancePublishRequest(
                    runId, "Product", "valid-slug", badVersion,
                    "Vendor", "https://example.com", "Apache-2.0", 95, "EMERALD", 10, 10
            );
            assertThatThrownBy(() -> publisherService.publish(request))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid productVersion");
        }
        assertThat(mockServer.getRecordedRequests()).isEmpty();
    }

    @Test
    @DisplayName("Duplicate Publish Race: Concurrent threads publishing the same runId allow only one PR and reject duplicates")
    void testConcurrentDuplicateRunIdRejectedBeforeOpeningSecondGitHubPr() throws Exception {
        UUID sameRunId = UUID.randomUUID();
        int threads = 5;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threads);

        AtomicInteger successes = new AtomicInteger(0);
        AtomicInteger duplicateRejections = new AtomicInteger(0);
        List<Throwable> unexpectedErrors = new CopyOnWriteArrayList<>();

        for (int i = 0; i < threads; i++) {
            executor.submit(() -> {
                try {
                    startLatch.await();
                    CompliancePublishRequest req = new CompliancePublishRequest(
                            sameRunId, "Same Run Product", "same-run-product", "1.0.0",
                            "Vendor", "https://example.com", "Apache-2.0", 95, "EMERALD", 9, 10
                    );
                    CompliancePublicationResult res = publisherService.publish(req);
                    if (res.success()) {
                        successes.incrementAndGet();
                    }
                } catch (IllegalStateException ex) {
                    if (ex.getMessage() != null && ex.getMessage().contains("already been published")) {
                        duplicateRejections.incrementAndGet();
                    } else {
                        unexpectedErrors.add(ex);
                    }
                } catch (Throwable t) {
                    unexpectedErrors.add(t);
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        assertThat(doneLatch.await(15, TimeUnit.SECONDS)).isTrue();
        executor.shutdown();

        assertThat(unexpectedErrors).isEmpty();
        assertThat(successes.get()).isEqualTo(1);
        assertThat(duplicateRejections.get()).isEqualTo(threads - 1);

        long prsOpened = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/pulls"))
                .count();
        assertThat(prsOpened).as("Exactly 1 GitHub PR must be opened for the same runId").isEqualTo(1);
    }

    @Test
    @DisplayName("Sample Fixture End-to-End: Explicit isSampleFixture flag sets catalog flag and generates sample SVG badges")
    void testSampleFixtureEndToEndWiresCatalogFlagAndSampleBadges() throws Exception {
        UUID sampleRunId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                sampleRunId, "SCIM Sandbox (Go)", "scim-sandbox-go", "0.1.21",
                "SCIM Sandbox", "https://github.com/scimsandbox/scim-server-impl-go", "Apache-2.0",
                98, "EMERALD", 9, 10
        ).withSampleFixture(true);

        CompliancePublicationResult result = publisherService.publish(request);
        assertThat(result.success()).isTrue();

        var treeReq = mockServer.getRecordedRequests().stream()
                .filter(r -> "POST".equals(r.method()) && r.path().endsWith("/git/trees"))
                .findFirst().orElseThrow();
        JsonNode treeJson = objectMapper.readTree(treeReq.body());

        String indexContent = null;
        String runBadgeSvg = null;
        String productBadgeSvg = null;
        for (JsonNode entry : treeJson.path("tree")) {
            String p = entry.path("path").asString();
            if ("compliance/index.json".equals(p)) {
                indexContent = entry.path("content").asString();
            } else if (("compliance/badges/" + sampleRunId + ".svg").equals(p)) {
                runBadgeSvg = entry.path("content").asString();
            } else if ("compliance/badges/scim-sandbox-go.svg".equals(p)) {
                productBadgeSvg = entry.path("content").asString();
            }
        }

        assertThat(indexContent).isNotNull();
        List<ComplianceCatalogEntry> catalog = objectMapper.readValue(indexContent, new TypeReference<>() {});
        assertThat(catalog).hasSize(1);
        assertThat(catalog.get(0).isSampleFixture()).isTrue();

        assertThat(runBadgeSvg).contains("SCIM 2.0 (sample)").contains("sample");
        assertThat(productBadgeSvg).contains("SCIM 2.0 (sample)").contains("sample");
    }

    @Test
    @DisplayName("Metadata Sanitization: assertSanitized rejects full targetUrl in metadata and host in productName/vendorName")
    void testMetadataSanitizationCatchesTargetUrlInMetadataAndAllowsDistinctPublicProjectUrl() {
        String targetUrl = "https://scim-internal.corp.example.com/scim/v2";

        // 1. Pasting full targetUrl into projectUrl or productName must be rejected
        String leakedInProjectUrl = """
                {
                  "metadata": {
                    "productName": "Safe Name",
                    "projectUrl": "https://scim-internal.corp.example.com/scim/v2"
                  },
                  "scorecard": { "coreScore": 95 },
                  "testResults": []
                }
                """;
        assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(leakedInProjectUrl, targetUrl))
                .isInstanceOf(SecurityException.class)
                .hasMessageContaining("targetUrl detected");

        // 2. Target host leaked in metadata.productName must be rejected even when metadata is present
        String hostInProductName = """
                {
                  "metadata": {
                    "productName": "Server at scim-internal.corp.example.com",
                    "projectUrl": "https://github.com/org/repo"
                  },
                  "scorecard": { "coreScore": 95 },
                  "testResults": []
                }
                """;
        assertThatThrownBy(() -> ComplianceReportGenerator.assertSanitized(hostInProductName, targetUrl))
                .isInstanceOf(SecurityException.class)
                .hasMessageContaining("target host");

        // 3. Distinct public projectUrl and submitter on the same domain are allowed
        String legitimatePublicMetadata = """
                {
                  "metadata": {
                    "productName": "Corp SCIM Server",
                    "vendorName": "Corp Inc",
                    "projectUrl": "https://scim-internal.corp.example.com/open-source/scim",
                    "submitter": "admin@scim-internal.corp.example.com"
                  },
                  "scorecard": { "coreScore": 95 },
                  "testResults": []
                }
                """;
        ComplianceReportGenerator.assertSanitized(legitimatePublicMetadata, targetUrl);
    }

    @Test
    @DisplayName("Fault Injection (401): Authentication failure rejects operation without creating or leaking branches")
    void testAuthenticationFailure401RejectsOperation() {
        mockServer.setSimulateAuthFailure(true);

        UUID runId = UUID.randomUUID();
        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Auth Fail Product", "auth-fail", "1.0.0",
                "Vendor", "https://example.com", "Apache-2.0", 90, "EMERALD", 9, 10
        );

        assertThatThrownBy(() -> publisherService.publish(request))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed to exchange GitHub App installation token: HTTP 401");

        // Zero git branches or trees created
        long gitCalls = mockServer.getRecordedRequests().stream()
                .filter(r -> r.path().contains("/git/"))
                .count();
        assertThat(gitCalls).as("Zero git operations should be attempted when auth fails").isZero();
    }

    // =========================================================================
    // 3. MID-FLOW FAULT INJECTION & CLEANUP INVARIANT IN FINALLY
    // =========================================================================

    @Test
    @DisplayName("Cleanup Invariant: Branch deleted in finally when Step 5 (createTree) fails with HTTP 500")
    void testCleanupInvariantWhenCreateTreeFails500() throws Exception {
        runMidFlowFailureTest(5, "Error creating tree: Failed to create tree: HTTP 500");
    }

    @Test
    @DisplayName("Cleanup Invariant: Branch deleted in finally when Step 6 (createCommit) fails with HTTP 500")
    void testCleanupInvariantWhenCreateCommitFails500() throws Exception {
        runMidFlowFailureTest(6, "Error creating commit: Failed to create commit: HTTP 500");
    }

    @Test
    @DisplayName("Cleanup Invariant: Branch deleted in finally when Step 7 (updateBranchRef) fails with HTTP 500")
    void testCleanupInvariantWhenUpdateBranchRefFails500() throws Exception {
        runMidFlowFailureTest(7, "Error updating branch ref");
    }

    @Test
    @DisplayName("Cleanup Invariant: Branch deleted in finally when Step 8 (openPullRequest) fails with HTTP 500")
    void testCleanupInvariantWhenOpenPullRequestFails500() throws Exception {
        runMidFlowFailureTest(8, "Error opening pull request: Failed to open PR: HTTP 500");
    }

    @Test
    @DisplayName("Cleanup Invariant: Branch deleted in finally when Step 9 (squashMerge) fails with HTTP 500 (non-retryable)")
    void testCleanupInvariantWhenSquashMergeFails500() throws Exception {
        runMidFlowFailureTest(9, "Error squash-merging pull request: Failed to squash merge PR");
    }

    private void runMidFlowFailureTest(int failStep, String expectedErrorMessage) throws Exception {
        try (FaultInjectingGitHubServer customServer = new FaultInjectingGitHubServer(failStep)) {
            GitHubAuthService customAuth = new GitHubAuthService(
                    "123456", "78910", pkcs8Pem, customServer.getBaseUrl(), objectMapper, HttpClient.newHttpClient()
            );
            GitHubCompliancePublisherService customPublisher = new GitHubCompliancePublisherService(
                    customAuth, reportGenerator, badgeGenerator, objectMapper, HttpClient.newHttpClient(), customServer.getBaseUrl()
            );
            customPublisher.setEnabled(true);
            customPublisher.setRepo("scimsandbox/scim-website");
            customPublisher.setBranch("main");

            UUID runId = UUID.randomUUID();
            CompliancePublishRequest request = new CompliancePublishRequest(
                    runId, "FaultStep" + failStep, "fault-" + failStep, "1.0.0",
                    "Vendor", "https://example.com", "Apache-2.0", 88, "TEAL_GREEN", 8, 10
            );

            assertThatThrownBy(() -> customPublisher.publish(request))
                    .isInstanceOf(RuntimeException.class)
                    .hasMessageContaining(expectedErrorMessage);

            String shortId = runId.toString().substring(0, 8);
            String targetBranch = "publish/fault-" + failStep + "-" + shortId;

            // Invariant: Because Step 4 (createBranchRef) succeeded, DELETE MUST have been called in finally!
            boolean deleteCalled = customServer.getRecordedRequests().stream()
                    .anyMatch(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch));
            assertThat(deleteCalled)
                    .as("Temporary branch %s MUST be deleted in finally despite failure at Step %d", targetBranch, failStep)
                    .isTrue();
        }
    }

    @Test
    @DisplayName("Defensive Invariant: Branch deletion failure in finally does NOT mask original workflow exception")
    void testBranchDeletionFailureInFinallyDoesNotMaskOriginalException() throws Exception {
        // Fails Step 5 (createTree) with HTTP 500, AND fails Step 10 (deleteBranchRef) with HTTP 500
        try (FaultInjectingGitHubServer customServer = new FaultInjectingGitHubServer(5, true)) {
            GitHubAuthService customAuth = new GitHubAuthService(
                    "123456", "78910", pkcs8Pem, customServer.getBaseUrl(), objectMapper, HttpClient.newHttpClient()
            );
            GitHubCompliancePublisherService customPublisher = new GitHubCompliancePublisherService(
                    customAuth, reportGenerator, badgeGenerator, objectMapper, HttpClient.newHttpClient(), customServer.getBaseUrl()
            );
            customPublisher.setEnabled(true);
            customPublisher.setRepo("scimsandbox/scim-website");
            customPublisher.setBranch("main");

            UUID runId = UUID.randomUUID();
            CompliancePublishRequest request = new CompliancePublishRequest(
                    runId, "DoubleFault", "double-fault", "1.0.0",
                    "Vendor", "https://example.com", "Apache-2.0", 88, "TEAL_GREEN", 8, 10
            );

            // Caller MUST receive the original Step 5 error, not masked by the failed delete
            assertThatThrownBy(() -> customPublisher.publish(request))
                    .isInstanceOf(RuntimeException.class)
                    .hasMessageContaining("Error creating tree: Failed to create tree: HTTP 500");

            // But DELETE was still attempted!
            String shortId = runId.toString().substring(0, 8);
            String targetBranch = "publish/double-fault-" + shortId;
            boolean deleteAttempted = customServer.getRecordedRequests().stream()
                    .anyMatch(r -> "DELETE".equals(r.method()) && r.path().contains(targetBranch));
            assertThat(deleteAttempted).isTrue();
        }
    }

    // =========================================================================
    // 4. PRIVATE KEY PEM STRESS & ADVERSARIAL INPUT TESTS
    // =========================================================================

    @Test
    @DisplayName("PEM Stress: Rejects null, blank, and whitespace-only PEM strings")
    void testRejectsNullAndBlankPem() {
        assertThatThrownBy(() -> GitHubAuthService.parsePemPrivateKey(null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("must not be null or blank");

        assertThatThrownBy(() -> GitHubAuthService.parsePemPrivateKey(""))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("must not be null or blank");

        assertThatThrownBy(() -> GitHubAuthService.parsePemPrivateKey("   \n\t  "))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("must not be null or blank");
    }

    @Test
    @DisplayName("PEM Stress: Rejects invalid Base64 in PEM payload")
    void testRejectsInvalidBase64InPem() {
        String badBase64Pem = "-----BEGIN PRIVATE KEY-----\n!@#$%^&*()_+InvalidBase64\n-----END PRIVATE KEY-----";
        assertThatThrownBy(() -> GitHubAuthService.parsePemPrivateKey(badBase64Pem))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Invalid Base64 payload in private key PEM");
    }

    @Test
    @DisplayName("PEM Stress: Rejects valid Base64 with corrupt ASN.1 DER data")
    void testRejectsCorruptDerDataInPem() {
        byte[] randomBytes = new byte[128];
        new Random().nextBytes(randomBytes);
        String corruptDerPem = "-----BEGIN PRIVATE KEY-----\n" +
                Base64.getEncoder().encodeToString(randomBytes) +
                "\n-----END PRIVATE KEY-----";

        assertThatThrownBy(() -> GitHubAuthService.parsePemPrivateKey(corruptDerPem))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Failed to decode RSA private key");
    }

    @Test
    @DisplayName("PEM Stress: Explicitly rejects encrypted PEM keys with actionable guidance")
    void testRejectsEncryptedPem() {
        String encryptedPem = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI...\n-----END ENCRYPTED PRIVATE KEY-----";
        assertThatThrownBy(() -> GitHubAuthService.parsePemPrivateKey(encryptedPem))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Encrypted RSA private keys are not supported; provide an unencrypted PEM");
    }

    @Test
    @DisplayName("PEM Stress: Correctly parses complex quoted and escaped Kubernetes ConfigMap formatting")
    void testParsesQuotedAndEscapedKubernetesFormatting() {
        // Enclosing double quotes and escaped \n and \r\n
        String k8sFormatted = "\"" + pkcs8Pem.replace("\n", "\\r\\n") + "\"";
        PrivateKey parsed = GitHubAuthService.parsePemPrivateKey(k8sFormatted);
        assertThat(parsed).isNotNull();
        assertThat(parsed.getAlgorithm()).isEqualTo("RSA");

        // Single quotes
        String singleQuoted = "'" + pkcs8Pem.replace("\n", "\\n") + "'";
        PrivateKey parsed2 = GitHubAuthService.parsePemPrivateKey(singleQuoted);
        assertThat(parsed2).isNotNull();
        assertThat(parsed2.getEncoded()).isEqualTo(parsed.getEncoded());
    }

    @Test
    @DisplayName("Post-Merge Reconciliation: When PR merges on GitHub and DB finalization fails, tryReconcilePendingPublication completes publication")
    void testPostMergeReconciliationWorkflow() {
        UUID runId = UUID.randomUUID();
        ValidationRunServiceChallengerTest.InMemoryRunRepository runRepository =
                new ValidationRunServiceChallengerTest.InMemoryRunRepository();
        ValidationRunServiceChallengerTest.InMemoryUserRepository userRepository =
                new ValidationRunServiceChallengerTest.InMemoryUserRepository();
        java.util.concurrent.atomic.AtomicBoolean dbOutageDuringFinalization =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        ValidationRunServiceChallengerTest.InMemoryPublicationRepository publicationRepository =
                new ValidationRunServiceChallengerTest.InMemoryPublicationRepository() {
                    @Override
                    public Optional<de.palsoftware.scim.validator.ui.model.ValidationRunPublication> findById(UUID uuid) {
                        if (dbOutageDuringFinalization.get()) {
                            throw new RuntimeException("Simulated transient DB failure during post-merge finalization");
                        }
                        return super.findById(uuid);
                    }

                    @Override
                    public <S extends de.palsoftware.scim.validator.ui.model.ValidationRunPublication> S save(S entity) {
                        if (dbOutageDuringFinalization.get()) {
                            throw new RuntimeException("Simulated transient DB failure during post-merge finalization");
                        }
                        return super.save(entity);
                    }
                };

        de.palsoftware.scim.validator.ui.model.ValidationMgmtUser owner =
                new de.palsoftware.scim.validator.ui.model.ValidationMgmtUser("actor@example.com", OffsetDateTime.now(ZoneOffset.UTC));
        userRepository.save(owner);

        de.palsoftware.scim.validator.ui.model.ValidationRun run = new de.palsoftware.scim.validator.ui.model.ValidationRun();
        org.springframework.test.util.ReflectionTestUtils.setField(run, "id", runId);
        run.setName("Reconciliation Run");
        run.setTargetUrl("https://scim.example.com");
        run.setStatus("PASSED");
        run.setCreatedByUser(owner);
        runRepository.save(run);

        CompliancePublishRequest request = new CompliancePublishRequest(
                runId, "Reconciled Prod", "reconciled-prod", "1.0.0",
                "Vendor", "https://example.com", "MIT", 95, "EMERALD", 10, 10
        );

        ValidationRunService runService = new ValidationRunService(
                runRepository, userRepository, null, null, publicationRepository, null, null);
        runService.setPublicBaseUrl("https://scimsandbox.net");

        // 1. Reserve pending publication slot prior to GitHub merge
        runService.reservePublication(run, "actor@example.com", request);
        assertThat(run.hasPendingReservation()).isTrue();
        assertThat(run.isPublished()).isFalse();

        // 2. GitHub publish succeeds and merges PR
        CompliancePublicationResult ghResult = publisherService.publish(request);
        assertThat(ghResult.success()).isTrue();

        // 3. Initial post-merge DB finalization fails due to transient DB outage -> triggers markReconciliationRequired
        dbOutageDuringFinalization.set(true);
        assertThatThrownBy(() -> runService.recordPublication(run, "actor@example.com", request, ghResult))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Simulated transient DB failure");
        runService.markReconciliationRequired(runId, "actor@example.com", request, ghResult);

        // Invariant 1: run is flagged as requiring reconciliation and is not yet marked published
        dbOutageDuringFinalization.set(false);
        assertThat(runService.isReconciliationRequired(runId)).isTrue();
        assertThat(run.isPublished()).isFalse();
        assertThat(runService.getPublication(runId)).isEmpty();

        // 4. DB recovers; tryReconcilePendingPublication succeeds, persists the publication, and marks run as published
        Optional<CompliancePublicationResult> reconciled = runService.tryReconcilePendingPublication(run);
        assertThat(reconciled).isPresent();
        assertThat(reconciled.get().runId()).isEqualTo(runId);
        assertThat(reconciled.get().prUrl()).isEqualTo(ghResult.prUrl());

        // Invariant 3: reconciliationRequired flag is cleared and publication is persisted
        assertThat(runService.isReconciliationRequired(runId)).isFalse();
        assertThat(run.isPublished()).isTrue();
        assertThat(runService.getPublication(runId)).isPresent();
        assertThat(runService.getPublication(runId).get().isPendingReservation()).isFalse();
        assertThat(runService.getPublication(runId).get().getPrUrl()).isEqualTo(ghResult.prUrl());
        assertThat(runService.getPublication(runId).get().getProductSlug()).isEqualTo("reconciled-prod");
    }

    // =========================================================================
    // HELPER: FAULT-INJECTING HTTP SERVER FOR MID-FLOW ERROR TESTING
    // =========================================================================

    private static class FaultInjectingGitHubServer implements AutoCloseable {
        private final HttpServer server;
        private final int port;
        private final String baseUrl;
        private final ObjectMapper mapper = JsonMapper.builder().build();
        private final List<MockGitHubApiServer.RecordedRequest> recorded = new CopyOnWriteArrayList<>();
        private final int failStep;
        private final boolean failDelete;
        private final int failStatusCode;
        private final String failMessage;

        FaultInjectingGitHubServer(int failStep) throws IOException {
            this(failStep, false, 500, null);
        }

        FaultInjectingGitHubServer(int failStep, boolean failDelete) throws IOException {
            this(failStep, failDelete, 500, null);
        }

        FaultInjectingGitHubServer(int failStep, int failStatusCode, String failMessage) throws IOException {
            this(failStep, false, failStatusCode, failMessage);
        }

        FaultInjectingGitHubServer(int failStep, boolean failDelete, int failStatusCode, String failMessage) throws IOException {
            this.failStep = failStep;
            this.failDelete = failDelete;
            this.failStatusCode = failStatusCode;
            this.failMessage = failMessage;
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            this.server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
            this.server.createContext("/", new Handler());
            this.server.start();
            this.port = this.server.getAddress().getPort();
            this.baseUrl = "http://127.0.0.1:" + this.port;
        }

        String getBaseUrl() {
            return baseUrl;
        }

        List<MockGitHubApiServer.RecordedRequest> getRecordedRequests() {
            return Collections.unmodifiableList(recorded);
        }

        @Override
        public void close() {
            server.stop(0);
        }

        private class Handler implements HttpHandler {
            @Override
            public void handle(HttpExchange exchange) throws IOException {
                String method = exchange.getRequestMethod();
                String path = exchange.getRequestURI().getPath();
                String query = exchange.getRequestURI().getQuery();
                Map<String, List<String>> headers = exchange.getRequestHeaders();

                byte[] bodyBytes;
                try (InputStream in = exchange.getRequestBody()) {
                    bodyBytes = in.readAllBytes();
                }
                String body = new String(bodyBytes, StandardCharsets.UTF_8);
                recorded.add(new MockGitHubApiServer.RecordedRequest(method, path, query, headers, body, java.time.Instant.now()));

                // 1. Token Exchange: POST /app/installations/:id/access_tokens
                if ("POST".equalsIgnoreCase(method) && path.matches(".*/app/installations/\\d+/access_tokens")) {
                    sendJson(exchange, 201, Map.of("token", "ghs_fault_mock_token", "expires_at", "2030-01-01T00:00:00Z"));
                    return;
                }

                // 2. Base Branch Ref: GET /repos/:o/:r/git/ref/heads/:branch
                if ("GET".equalsIgnoreCase(method) && path.matches(".*/git/ref/heads/[^/]+")) {
                    sendJson(exchange, 200, Map.of("ref", "refs/heads/main", "object", Map.of("sha", "aa218f56b14c9653891f9e74264a383fa43fefbd", "type", "commit")));
                    return;
                }

                // 3. Base Commit: GET /repos/:o/:r/git/commits/:sha
                if ("GET".equalsIgnoreCase(method) && path.matches(".*/git/commits/[a-f0-9]+")) {
                    sendJson(exchange, 200, Map.of("sha", "aa218f56b14c9653891f9e74264a383fa43fefbd", "tree", Map.of("sha", "6ef19b41225c5369f1c104d45d8d85efa9b057b53b")));
                    return;
                }

                // 4. Index JSON Contents: GET /repos/:o/:r/contents/compliance/index.json
                if ("GET".equalsIgnoreCase(method) && path.endsWith("/contents/compliance/index.json")) {
                    sendJson(exchange, 404, Map.of("message", "Not Found"));
                    return;
                }

                // Step 4: Create Ref / Branch: POST /repos/:o/:r/git/refs
                if ("POST".equalsIgnoreCase(method) && path.endsWith("/git/refs")) {
                    sendJson(exchange, 201, Map.of("ref", "refs/heads/test", "object", Map.of("sha", "aa218f56b14c9653891f9e74264a383fa43fefbd", "type", "commit")));
                    return;
                }

                // Step 5: Create Tree: POST /repos/:o/:r/git/trees
                if ("POST".equalsIgnoreCase(method) && path.endsWith("/git/trees")) {
                    if (failStep == 5) {
                        sendJson(exchange, 500, Map.of("message", "Internal Server Error in Tree Service"));
                        return;
                    }
                    sendJson(exchange, 201, Map.of("sha", "tree789"));
                    return;
                }

                // Step 6: Create Commit: POST /repos/:o/:r/git/commits
                if ("POST".equalsIgnoreCase(method) && path.endsWith("/git/commits")) {
                    if (failStep == 6) {
                        sendJson(exchange, 500, Map.of("message", "Internal Server Error in Commit Service"));
                        return;
                    }
                    sendJson(exchange, 201, Map.of("sha", "commit012"));
                    return;
                }

                // Step 7: Update Branch Ref: PATCH /repos/:o/:r/git/refs/heads/...
                if ("PATCH".equalsIgnoreCase(method) && path.contains("/git/refs/heads/")) {
                    if (failStep == 7) {
                        sendJson(exchange, 500, Map.of("message", "Internal Server Error updating ref"));
                        return;
                    }
                    sendJson(exchange, 200, Map.of("ref", "refs/heads/test", "object", Map.of("sha", "commit012")));
                    return;
                }

                // Step 8: Open Pull Request: POST /repos/:o/:r/pulls
                if ("POST".equalsIgnoreCase(method) && path.endsWith("/pulls")) {
                    if (failStep == 8) {
                        sendJson(exchange, 500, Map.of("message", "Internal Server Error opening PR"));
                        return;
                    }
                    sendJson(exchange, 201, Map.of("number", 99, "html_url", "https://github.com/mock/pr/99"));
                    return;
                }

                // Step 9: Squash Merge: PUT /repos/:o/:r/pulls/:number/merge
                if ("PUT".equalsIgnoreCase(method) && path.matches(".*/pulls/\\d+/merge")) {
                    if (failStep == 9) {
                        String msg = failMessage != null ? failMessage : "Internal Server Error during squash merge";
                        sendJson(exchange, failStatusCode, Map.of("message", msg));
                        return;
                    }
                    sendJson(exchange, 200, Map.of("sha", "mergedSha", "merged", true));
                    return;
                }

                // Step 10: Delete Branch: DELETE /repos/:o/:r/git/refs/heads/...
                if ("DELETE".equalsIgnoreCase(method) && path.contains("/git/refs/heads/")) {
                    if (failDelete) {
                        sendJson(exchange, 500, Map.of("message", "GitHub internal error deleting ref"));
                        return;
                    }
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }

                sendJson(exchange, 404, Map.of("message", "Not Found"));
            }

            private void sendJson(HttpExchange exchange, int status, Object body) throws IOException {
                byte[] bytes = mapper.writeValueAsBytes(body);
                exchange.getResponseHeaders().set("Content-Type", "application/vnd.github+json; charset=utf-8");
                exchange.sendResponseHeaders(status, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            }
        }
    }
}
