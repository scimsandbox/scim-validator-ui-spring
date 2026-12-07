package de.palsoftware.scim.validator.ui.controller;

import de.palsoftware.scim.validator.ui.dto.ValidationRunView;
import de.palsoftware.scim.validator.ui.model.ValidationRun;
import de.palsoftware.scim.validator.ui.model.spec.ColourGradient;
import de.palsoftware.scim.validator.ui.model.spec.ComplianceScorecardView;
import de.palsoftware.scim.validator.ui.model.spec.NormativeBreakdown;
import de.palsoftware.scim.validator.ui.model.spec.RequirementTraceResult;
import de.palsoftware.scim.validator.ui.service.ComplianceScoreService;
import de.palsoftware.scim.validator.ui.service.MgmtUserService;
import de.palsoftware.scim.validator.ui.service.ValidationRunService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(controllers = ValidationController.class,
        properties = "app.compliance.public-base-url=https://website.example.test/",
        excludeAutoConfiguration = {
                OAuth2ClientAutoConfiguration.class,
                OAuth2ClientWebSecurityAutoConfiguration.class,
                SecurityAutoConfiguration.class,
                SecurityFilterAutoConfiguration.class
})
@AutoConfigureMockMvc(addFilters = false)
class ValidationControllerTemplateTest {

        private static final DefaultCsrfToken CSRF_TOKEN = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "test-token");

        @Autowired
        private MockMvc mockMvc;

        @MockitoBean
        private ValidationRunService validationRunService;

        @MockitoBean
        private MgmtUserService mgmtUserService;

        @MockitoBean
        private de.palsoftware.scim.validator.ui.service.ValidationProgressTracker validationProgressTracker;

        @MockitoBean
        private ComplianceScoreService complianceScoreService;

        @Test
        void indexUsesContextAwareCreateRunAction() throws Exception {
                when(validationRunService.listRuns(anyString(), anyBoolean())).thenReturn(List.of());

                mockMvc.perform(get("/validator-ui/")
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andExpect(content().string(org.hamcrest.Matchers
                                                .containsString("action=\"/validator-ui/runs\"")))
                                .andExpect(content().string(org.hamcrest.Matchers
                                                .containsString("href=\"https://website.example.test/#news\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString(
                                                "data-news-feed-url=\"https://website.example.test/news/index.json\"")))
                                .andExpect(content().string(org.hamcrest.Matchers
                                                .containsString("/js/dock-news.js")));
        }

        @Test
        void indexRerenderedAfterFormErrorsStillBuildsTheNewsLink() throws Exception {
                when(validationRunService.listRuns(anyString(), anyBoolean())).thenReturn(List.of());

                // Blank form fields send POST /runs down the binding-error branch, which re-renders "index"
                // from a hand-built model. The website URL must still be there, not "null/#news".
                mockMvc.perform(post("/validator-ui/runs")
                                .contextPath("/validator-ui")
                                .param("name", "")
                                .param("baseUrl", "")
                                .param("authToken", "")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.view().name("index"))
                                .andExpect(content().string(org.hamcrest.Matchers
                                                .containsString("href=\"https://website.example.test/#news\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString(
                                                "data-news-feed-url=\"https://website.example.test/news/index.json\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.not(
                                                org.hamcrest.Matchers.containsString("null/#news"))));
        }

        @Test
        void indexRendersShowOtherUsersCheckboxForAdmin() throws Exception {
                when(validationRunService.listRuns(anyString(), anyBoolean())).thenReturn(List.of());
                when(validationRunService.countOwnedRuns(anyString())).thenReturn(3L);

                var adminToken = new TestingAuthenticationToken("admin@example.com", "n/a",
                                List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_ADMIN")));

                mockMvc.perform(get("/validator-ui/")
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(adminToken))
                                .andExpect(status().isOk())
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("id=\"toggle-other-runs\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("Show runs from other users")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("data-runs-count=\"3\"")));
        }

        @Test
        void indexDoesNotRenderShowOtherUsersCheckboxForRegularUser() throws Exception {
                when(validationRunService.listRuns(anyString(), anyBoolean())).thenReturn(List.of());

                var userToken = new TestingAuthenticationToken("user@example.com", "n/a",
                                List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER")));

                mockMvc.perform(get("/validator-ui/")
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(userToken))
                                .andExpect(status().isOk())
                                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.content()
                                                .string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("id=\"toggle-other-runs\""))));
        }

        @Test
        void detailUsesContextAwareBackLink() throws Exception {
                UUID runId = UUID.randomUUID();
                when(validationRunService.getRun(eq(runId), anyString(), anyBoolean()))
                                .thenReturn(new ValidationRunView(
                                                runId,
                                                "Nightly validation",
                                                "https://example.test/scim/v2",
                                                OffsetDateTime.parse("2026-03-14T12:00:00Z"),
                                                "PASSED",
                                                "user@example.com",
                                                10,
                                                10,
                                                0));
                when(validationRunService.getTestResults(eq(runId), anyString(), anyBoolean())).thenReturn(List.of());

                mockMvc.perform(get("/validator-ui/runs/{runId}", runId)
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andExpect(content().string(
                                                org.hamcrest.Matchers.containsString("href=\"/validator-ui/\"")))
                                .andExpect(content().string(org.hamcrest.Matchers
                                                .containsString("href=\"https://website.example.test/#news\"")))
                                .andExpect(content().string(org.hamcrest.Matchers
                                                .containsString("/js/dock-news.js")));
        }

        @Test
        void detailRendersClickableRfcSectionLinksInRequirementMatrix() throws Exception {
                UUID runId = UUID.randomUUID();
                ValidationRun runEntity = new ValidationRun();
                runEntity.setName("RFC Link Test Run");
                runEntity.setStatus("PASSED");

                when(validationRunService.getRun(eq(runId), anyString(), anyBoolean()))
                                .thenReturn(new ValidationRunView(
                                                runId,
                                                "RFC Link Test Run",
                                                "https://example.test/scim/v2",
                                                OffsetDateTime.parse("2026-03-14T12:00:00Z"),
                                                "PASSED",
                                                "user@example.com",
                                                1,
                                                1,
                                                0));
                when(validationRunService.getTestResults(eq(runId), anyString(), anyBoolean())).thenReturn(List.of());
                when(validationRunService.getRunEntity(eq(runId), anyString(), anyBoolean())).thenReturn(runEntity);
                when(validationRunService.getRawTestResults(eq(runId))).thenReturn(List.of());
                when(validationRunService.getRawExchanges(eq(runId))).thenReturn(List.of());

                RequirementTraceResult trace = new RequirementTraceResult(
                                "RFC7644-4-R1",
                                "7644",
                                "4",
                                "GET /ServiceProviderConfig returns HTTP 200",
                                "MUST",
                                3,
                                "core",
                                true,
                                1,
                                1,
                                1,
                                0,
                                0,
                                3.0,
                                "COMPLIANT",
                                List.of("DSC_01"));
                RequirementTraceResult optTrace = new RequirementTraceResult(
                                "RFC9967-4-R1",
                                "9967",
                                "4",
                                "Asynchronous request processing with 202 Accepted",
                                "OPTIONAL",
                                1,
                                "async",
                                true,
                                1,
                                1,
                                1,
                                0,
                                0,
                                1.0,
                                "COMPLIANT",
                                List.of("ASY_01"));
                NormativeBreakdown breakdown = new NormativeBreakdown("MUST", 3, 1, 1, 0, 0, 3.0, 3.0, 100);
                NormativeBreakdown emptyBreakdown = new NormativeBreakdown("SHOULD", 2, 0, 0, 0, 0, 0.0, 0.0, 100);
                NormativeBreakdown optBreakdown = new NormativeBreakdown("OPTIONAL", 1, 1, 1, 0, 0, 1.0, 1.0, 100);
                ComplianceScorecardView scorecard = new ComplianceScorecardView(
                                runId,
                                "RFC Link Test Run",
                                "https://example.test/scim/v2",
                                OffsetDateTime.parse("2026-03-14T12:00:00Z"),
                                "PASSED",
                                100,
                                ColourGradient.EMERALD,
                                true,
                                null,
                                breakdown,
                                emptyBreakdown,
                                optBreakdown,
                                List.of(),
                                0,
                                0,
                                10,
                                159,
                                157,
                                2,
                                0,
                                java.util.Map.of(),
                                List.of(trace, optTrace));
                when(complianceScoreService.computeScorecard(eq(runEntity), eq(List.of()), eq(List.of())))
                                .thenReturn(scorecard);

                mockMvc.perform(get("/validator-ui/runs/{runId}", runId)
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andExpect(content().string(org.hamcrest.Matchers.containsString(
                                                "href=\"https://www.rfc-editor.org/rfc/rfc7644#section-4\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("class=\"req-rfc-link\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("target=\"_blank\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("rel=\"noopener noreferrer\"")))
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("normative-tag optional")));
        }

        @Test
        void detailRendersImplicitNoneRequirementsWithoutBrokenRfcLinksOrRfcNoneLabels() throws Exception {
                UUID runId = UUID.randomUUID();
                ValidationRun runEntity = new ValidationRun();
                runEntity.setName("Implicit Requirement Rendering Run");
                runEntity.setStatus("PASSED");

                when(validationRunService.getRun(eq(runId), anyString(), anyBoolean()))
                                .thenReturn(new ValidationRunView(
                                                runId,
                                                "Implicit Requirement Rendering Run",
                                                "https://example.test/scim/v2",
                                                OffsetDateTime.parse("2026-03-14T12:00:00Z"),
                                                "PASSED",
                                                "user@example.com",
                                                2,
                                                2,
                                                0));
                when(validationRunService.getTestResults(eq(runId), anyString(), anyBoolean())).thenReturn(List.of());
                when(validationRunService.getRunEntity(eq(runId), anyString(), anyBoolean())).thenReturn(runEntity);
                when(validationRunService.getRawTestResults(eq(runId))).thenReturn(List.of());
                when(validationRunService.getRawExchanges(eq(runId))).thenReturn(List.of());

                RequirementTraceResult rfcTrace = new RequirementTraceResult(
                                "RFC7644-4-R1", "7644", "4", "ServiceProviderConfig returns 200", "MUST", 3, "core",
                                true, 1, 1, 1, 0, 0, 3.0, "COMPLIANT", List.of("RFC7644-4-R1"));
                RequirementTraceResult implicitTrace = new RequirementTraceResult(
                                "IMP-general-123456", "none", "", "Repeated GET requests are idempotent", "", "SHOULD", 2, "core",
                                true, 1, 1, 1, 0, 0, 2.0, "COMPLIANT", List.of("IMP-general-123456"));
                NormativeBreakdown mustBreakdown = new NormativeBreakdown("MUST", 3, 1, 1, 0, 0, 3.0, 3.0, 100);
                NormativeBreakdown shouldBreakdown = new NormativeBreakdown("SHOULD", 2, 1, 1, 0, 0, 2.0, 2.0, 100);
                NormativeBreakdown mayBreakdown = new NormativeBreakdown("MAY", 1, 0, 0, 0, 0, 0.0, 0.0, 100);
                java.util.Map<String, de.palsoftware.scim.validator.ui.model.spec.RfcSectionSummary> summaries = new java.util.LinkedHashMap<>();
                summaries.put("7644", new de.palsoftware.scim.validator.ui.model.spec.RfcSectionSummary("7644", "RFC 7644: Protocol", 1, 1, 1, 3.0, 3.0, 100));
                summaries.put("none", new de.palsoftware.scim.validator.ui.model.spec.RfcSectionSummary("none", "Implicit", 1, 1, 1, 2.0, 2.0, 100));

                ComplianceScorecardView scorecard = new ComplianceScorecardView(
                                runId,
                                "Implicit Requirement Rendering Run",
                                "https://example.test/scim/v2",
                                OffsetDateTime.parse("2026-03-14T12:00:00Z"),
                                "PASSED",
                                100,
                                ColourGradient.EMERALD,
                                true,
                                null,
                                mustBreakdown,
                                shouldBreakdown,
                                mayBreakdown,
                                List.of(),
                                0,
                                0,
                                10,
                                2,
                                2,
                                0,
                                0,
                                summaries,
                                List.of(rfcTrace, implicitTrace));
                when(complianceScoreService.computeScorecard(eq(runEntity), eq(List.of()), eq(List.of())))
                                .thenReturn(scorecard);

                String html = mockMvc.perform(get("/validator-ui/runs/{runId}", runId)
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andReturn().getResponse().getContentAsString();

                org.assertj.core.api.Assertions.assertThat(html)
                                .contains("IMP-general-123456")
                                .contains("<span>Implicit</span>")
                                .contains("filterMatrixByRfc('none', this)")
                                .doesNotContain("rfcnone")
                                .doesNotContain("RFC none");
        }

        @Test
        void detailHidesScorecardAndMatrixForLegacyRunsWithoutActiveRequirements() throws Exception {
                UUID runId = UUID.randomUUID();
                ValidationRun runEntity = new ValidationRun();
                runEntity.setName("Legacy Pre-Compliance Run");
                runEntity.setStatus("PASSED");

                when(validationRunService.getRun(eq(runId), anyString(), anyBoolean()))
                                .thenReturn(new ValidationRunView(
                                                runId,
                                                "Legacy Pre-Compliance Run",
                                                "https://example.test/scim/v2",
                                                OffsetDateTime.parse("2026-01-10T12:00:00Z"),
                                                "PASSED",
                                                "user@example.com",
                                                42,
                                                42,
                                                0));
                when(validationRunService.getTestResults(eq(runId), anyString(), anyBoolean())).thenReturn(List.of());
                when(validationRunService.getRunEntity(eq(runId), anyString(), anyBoolean())).thenReturn(runEntity);
                when(validationRunService.getRawTestResults(eq(runId))).thenReturn(List.of());
                when(validationRunService.getRawExchanges(eq(runId))).thenReturn(List.of());

                NormativeBreakdown emptyMust = new NormativeBreakdown("MUST", 3, 0, 0, 0, 0, 0.0, 0.0, 0);
                NormativeBreakdown emptyShould = new NormativeBreakdown("SHOULD", 2, 0, 0, 0, 0, 0.0, 0.0, 0);
                NormativeBreakdown emptyOptional = new NormativeBreakdown("OPTIONAL", 1, 0, 0, 0, 0, 0.0, 0.0, 0);
                ComplianceScorecardView legacyScorecard = new ComplianceScorecardView(
                                runId,
                                "Legacy Pre-Compliance Run",
                                "https://example.test/scim/v2",
                                OffsetDateTime.parse("2026-01-10T12:00:00Z"),
                                "PASSED",
                                0,
                                ColourGradient.RED,
                                false,
                                "Core RFC Conformance score (0%) is below the minimum 50% publishing threshold.",
                                emptyMust,
                                emptyShould,
                                emptyOptional,
                                List.of(),
                                0,
                                0,
                                10,
                                550,
                                0,
                                0,
                                550,
                                java.util.Map.of(),
                                List.of());
                when(complianceScoreService.computeScorecard(eq(runEntity), eq(List.of()), eq(List.of())))
                                .thenReturn(legacyScorecard);

                mockMvc.perform(get("/validator-ui/runs/{runId}", runId)
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andExpect(content().string(org.hamcrest.Matchers.containsString("Legacy Pre-Compliance Run")))
                                .andExpect(content().string(org.hamcrest.Matchers.not(
                                                org.hamcrest.Matchers.containsString("SCIM 2.0 Compliance Scorecard"))))
                                .andExpect(content().string(org.hamcrest.Matchers.not(
                                                org.hamcrest.Matchers.containsString("RFC Requirement Traceability Matrix"))))
                                .andExpect(content().string(org.hamcrest.Matchers.not(
                                                org.hamcrest.Matchers.containsString("Not Eligible for Directory Publication"))))
                                .andExpect(content().string(org.hamcrest.Matchers.not(
                                                org.hamcrest.Matchers.containsString("Publish to Directory"))));
        }

        @Test
        void indexScript_doesNotLoadCredentialsFromQueryString() throws Exception {
                when(validationRunService.listRuns(anyString(), anyBoolean())).thenReturn(List.of());

                String html = mockMvc.perform(get("/validator-ui/")
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andReturn().getResponse().getContentAsString();

                org.assertj.core.api.Assertions.assertThat(html)
                                .doesNotContain("urlParams.get('token')")
                                .doesNotContain("urlParams.get('url')")
                                .doesNotContain("searchParams.get('token')")
                                .doesNotContain("searchParams.get('url')")
                                .contains("var hashStr = window.location.hash.substring(1);")
                                .contains("var hashParams = new URLSearchParams(hashStr);");
        }

        @Test
        void detailRendersAbortedTestsAndSkippedOptionalRequirementsAsSkipped() throws Exception {
                UUID runId = UUID.randomUUID();
                ValidationRun runEntity = new ValidationRun();
                runEntity.setName("Skipped Label Alignment Run");
                runEntity.setStatus("PASSED");

                OffsetDateTime started = OffsetDateTime.parse("2026-03-14T12:00:00Z");
                OffsetDateTime finished = OffsetDateTime.parse("2026-03-14T12:00:01Z");
                var passedTest = new de.palsoftware.scim.validator.ui.dto.ValidationTestResultView(
                                UUID.randomUUID(),
                                "specs.Rfc7644PatchSpec",
                                "RFC7644-3.5.2-pass",
                                "RFC7644-3.5.2-pass: Basic PATCH add",
                                "SUCCESS",
                                null,
                                null,
                                started,
                                finished,
                                List.of());
                var abortedTest = new de.palsoftware.scim.validator.ui.dto.ValidationTestResultView(
                                UUID.randomUUID(),
                                "specs.Rfc7644PatchSpec",
                                "RFC7644-3.5.2-0cc87d",
                                "RFC7644-3.5.2-0cc87d: PATCH add on unset immutable attribute",
                                "ABORTED",
                                "Server declares no optional single-valued immutable attribute",
                                "org.opentest4j.TestAbortedException: skipped precondition",
                                started,
                                finished,
                                List.of());
                var failedTest = new de.palsoftware.scim.validator.ui.dto.ValidationTestResultView(
                                UUID.randomUUID(),
                                "specs.Rfc7644CoreSpec",
                                "RFC7644-3.1-fail",
                                "RFC7644-3.1-fail: Failed assertion sample",
                                "FAILED",
                                "Expected HTTP 201",
                                "AssertionError: Expected 201",
                                started,
                                finished,
                                List.of());

                when(validationRunService.getRun(eq(runId), anyString(), anyBoolean()))
                                .thenReturn(new ValidationRunView(
                                                runId,
                                                "Skipped Label Alignment Run",
                                                "https://example.test/scim/v2",
                                                started,
                                                "PARTIAL",
                                                "user@example.com",
                                                3,
                                                1,
                                                1));
                when(validationRunService.getTestResults(eq(runId), anyString(), anyBoolean()))
                                .thenReturn(List.of(passedTest, abortedTest, failedTest));
                when(validationRunService.getRunEntity(eq(runId), anyString(), anyBoolean())).thenReturn(runEntity);
                when(validationRunService.getRawTestResults(eq(runId))).thenReturn(List.of());
                when(validationRunService.getRawExchanges(eq(runId))).thenReturn(List.of());

                RequirementTraceResult compliantReq = new RequirementTraceResult(
                                "RFC7644-3.5.2-pass", "7644", "3.5.2", "Basic PATCH add", "MUST", 3, "patch",
                                true, 1, 1, 1, 0, 0, 3.0, "COMPLIANT", List.of("RFC7644-3.5.2-pass"));
                RequirementTraceResult skippedOptionalReq = new RequirementTraceResult(
                                "RFC7644-3.5.2-0cc87d", "7644", "3.5.2", "PATCH add on unset immutable attribute", "MAY", 1, "patch",
                                false, 1, 0, 0, 0, 1, 0.0, "EXCLUDED_CAPABILITY", List.of("RFC7644-3.5.2-0cc87d"));
                RequirementTraceResult excludedProseReq = new RequirementTraceResult(
                                "RFC7643-4.1.1-na", "7643", "4.1.1", "Non-testable prose requirement", "SHOULD", 2, "core",
                                false, 0, 0, 0, 0, 0, 0.0, "EXCLUDED_CAPABILITY", List.of());

                NormativeBreakdown mustBreakdown = new NormativeBreakdown("MUST", 3, 1, 1, 0, 0, 3.0, 3.0, 100);
                NormativeBreakdown shouldBreakdown = new NormativeBreakdown("SHOULD", 2, 0, 0, 0, 0, 0.0, 0.0, 0);
                NormativeBreakdown mayBreakdown = new NormativeBreakdown("MAY", 1, 0, 0, 0, 0, 0.0, 0.0, 0);
                ComplianceScorecardView scorecard = new ComplianceScorecardView(
                                runId,
                                "Skipped Label Alignment Run",
                                "https://example.test/scim/v2",
                                started,
                                "PARTIAL",
                                100,
                                ColourGradient.EMERALD,
                                true,
                                null,
                                mustBreakdown,
                                shouldBreakdown,
                                mayBreakdown,
                                List.of(),
                                1,
                                1,
                                10,
                                3,
                                1,
                                2,
                                0,
                                java.util.Map.of(),
                                List.of(compliantReq, skippedOptionalReq, excludedProseReq));
                when(complianceScoreService.computeScorecard(eq(runEntity), eq(List.of()), eq(List.of())))
                                .thenReturn(scorecard);

                String html = mockMvc.perform(get("/validator-ui/runs/{runId}", runId)
                                .contextPath("/validator-ui")
                                .requestAttr("_csrf", CSRF_TOKEN)
                                .principal(new TestingAuthenticationToken("user@example.com", "n/a")))
                                .andExpect(status().isOk())
                                .andReturn().getResponse().getContentAsString();

                String normalizedHtml = html.replaceAll("\\s+", " ");
                org.assertj.core.api.Assertions.assertThat(normalizedHtml)
                                .contains("<tr data-status=\"ABORTED\">")
                                .contains("<span class=\"status-badge status-aborted\" data-status=\"ABORTED\">SKIPPED</span>")
                                .contains(">Skipped:</strong>")
                                .contains(">Stack Trace (Skipped):</strong>")
                                .contains(">Error:</strong>")
                                .contains(">Stack Trace:</strong>")
                                .contains("<span class=\"status-badge status-excluded\">2 Excluded / Skipped</span>")
                                .contains("filterMatrixByStatus('EXCLUDED_CAPABILITY', this)\">Excluded / Skipped</button>")
                                .contains("<tr id=\"req-RFC7644-3.5.2-0cc87d\" data-rfc=\"7644\" data-status=\"EXCLUDED_CAPABILITY\">")
                                .contains("<span class=\"status-badge status-skipped\" title=\"Skipped: optional capability or requirement precondition not applicable on this target\">SKIPPED</span>")
                                .contains("<tr id=\"req-RFC7643-4.1.1-na\" data-rfc=\"7643\" data-status=\"EXCLUDED_CAPABILITY\">")
                                .contains("<span class=\"status-badge status-excluded\" title=\"Excluded: optional capability not supported or non-testable prose\">EXCLUDED</span>")
                                .doesNotContain(">ABORTED</span>")
                                .doesNotContain("Stack Trace (Aborted):");
        }

        @Test
        void dockNewsScript_isServedSelfContainedAndSanitizesHrefAndFeedUrls() throws Exception {
                String dockNewsJs = mockMvc.perform(get("/validator-ui/js/dock-news.js")
                                .contextPath("/validator-ui"))
                                .andExpect(status().isOk())
                                .andReturn().getResponse().getContentAsString();

                org.assertj.core.api.Assertions.assertThat(dockNewsJs)
                                .as("dock-news.js must stay self-contained without external helper dependencies")
                                .contains("Keep this file identical in scim-server-ui-spring and scim-validator-ui-spring.")
                                .contains("function sanitizeHttpUrl(rawUrl)")
                                .contains("if (rawHref && !sanitizeHttpUrl(rawHref))")
                                .contains("btn.removeAttribute('href');")
                                .contains("const feedUrl = sanitizeHttpUrl(btn.getAttribute('data-news-feed-url'));")
                                .doesNotContain("api-client.js");
        }
}