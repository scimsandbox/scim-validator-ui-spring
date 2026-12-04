package de.palsoftware.scim.validator.ui.service;

import de.palsoftware.scim.validator.ui.model.spec.RequirementTraceResult;
import de.palsoftware.scim.validator.ui.model.spec.SpecRequirement;
import de.palsoftware.scim.validator.ui.model.spec.TestSpecMapping;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.io.support.ResourcePatternResolver;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SpecCatalogServiceTest {

    private static SpecCatalogService service;

    @BeforeAll
    static void setUp() {
        service = new SpecCatalogService(new PathMatchingResourcePatternResolver());
        service.init();
    }

    @Test
    @DisplayName("Loads all 4 RFC keyword catalogs (550 unique requirements) plus any bundled implicit catalogs")
    void testCatalogsLoaded_Exactly550Requirements() throws IOException {
        Map<String, SpecRequirement> reqs = service.getRequirements();
        long keywordCount = reqs.values().stream().filter(SpecRequirement::isKeyword).count();
        long implicitCount = reqs.values().stream().filter(SpecRequirement::isImplicit).count();

        assertThat(keywordCount).isEqualTo(550);
        assertThat(reqs).hasSize((int) (keywordCount + implicitCount));
        assertThat(service.getTotalRequirementsCount()).isEqualTo(reqs.size());

        boolean hasBundledImplicitCatalogs = false;
        try {
            Resource[] bundledImplicit = new PathMatchingResourcePatternResolver()
                    .getResources(SpecCatalogService.IMPLICIT_CATALOG_PATTERN);
            hasBundledImplicitCatalogs = bundledImplicit.length > 0;
        } catch (FileNotFoundException ignored) {
            // Older validator jars (e.g. 0.1.2) have no spec/implicit directory
        }
        if (hasBundledImplicitCatalogs) {
            assertThat(implicitCount).isGreaterThanOrEqualTo(19);
        } else {
            assertThat(implicitCount).isZero();
        }
    }

    @Test
    @DisplayName("Keyword requirement distribution across the 4 RFC catalogs matches canonical counts")
    void testRfcCatalogDistribution() {
        Map<String, SpecRequirement> reqs = service.getRequirements();

        long rfc7643Count = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(r -> "7643".equals(r.rfc())).count();
        long rfc7644Count = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(r -> "7644".equals(r.rfc())).count();
        long rfc9865Count = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(r -> "9865".equals(r.rfc())).count();
        long rfc9967Count = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(r -> "9967".equals(r.rfc())).count();

        assertThat(rfc7643Count).isEqualTo(195);
        assertThat(rfc7644Count).isEqualTo(275);
        assertThat(rfc9865Count).isEqualTo(31);
        assertThat(rfc9967Count).isEqualTo(49);
    }

    @Test
    @DisplayName("Normative RFC levels correctly assign MUST=3, SHOULD=2, MAY/OPTIONAL=1 weights")
    void testNormativeLevelDistributionAndWeights() {
        Map<String, SpecRequirement> reqs = service.getRequirements();

        long keywordMustCount = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(SpecRequirement::isMust).count();
        long keywordShouldCount = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(SpecRequirement::isShould).count();
        long keywordMayOrOptCount = reqs.values().stream().filter(SpecRequirement::isKeyword).filter(SpecRequirement::isMayOrOptional).count();

        assertThat(keywordMustCount).isEqualTo(300);
        assertThat(keywordShouldCount).isEqualTo(72);
        assertThat(keywordMayOrOptCount).isEqualTo(178);

        int keywordWeight = reqs.values().stream().filter(SpecRequirement::isKeyword).mapToInt(SpecRequirement::getWeight).sum();
        assertThat(keywordWeight).isEqualTo(300 * 3 + 72 * 2 + 178 * 1); // 900 + 144 + 178 = 1222

        long totalMustCount = reqs.values().stream().filter(SpecRequirement::isMust).count();
        long totalShouldCount = reqs.values().stream().filter(SpecRequirement::isShould).count();
        long totalMayOrOptCount = reqs.values().stream().filter(SpecRequirement::isMayOrOptional).count();
        int totalWeight = reqs.values().stream().mapToInt(SpecRequirement::getWeight).sum();
        assertThat(totalWeight).isEqualTo((int) (totalMustCount * 3 + totalShouldCount * 2 + totalMayOrOptCount * 1));
    }

    @Test
    @DisplayName("Level OPTIONAL is still weighted 1 by the weight function")
    void testOptionalLevelHandling() {
        SpecRequirement optReq = new SpecRequirement(
                "RFC9967-4-abcdef", "9967", "4", "", "OPTIONAL", "Sentence", "", "async", "unassigned");
        assertThat(optReq.getWeight()).isEqualTo(1);
        assertThat(optReq.isMayOrOptional()).isTrue();
    }

    @Test
    @DisplayName("Catalog fields from the generated YAML are exposed and title() returns the summary")
    void testGeneratedCatalogFieldsAndTitleAlias() {
        for (SpecRequirement req : service.getRequirements().values()) {
            assertThat(req.quote()).isNotBlank();
            assertThat(req.summary()).isNotBlank();
            assertThat(req.title()).isEqualTo(req.summary());
            assertThat(req.area()).isNotBlank();
        }

        SpecRequirement displayName = service.getRequirements().get("RFC7643-4.2-36465a");
        assertThat(displayName).isNotNull();
        assertThat(displayName.quote()).isEqualTo("REQUIRED.");
        assertThat(displayName.summary()).contains("Group").contains("displayName");
        assertThat(displayName.title()).isEqualTo(displayName.summary()).isNotEqualTo(displayName.quote());

        SpecRequirement withSummary = new SpecRequirement(
                "RFC7643-4.2-36465a", "7643", "4.2", "displayName", "MUST", "REQUIRED.",
                "In the \"Group\" resource schema, the \"displayName\" attribute (a human-readable name for the Group) is REQUIRED.",
                "user-group-schemas", "core", "tested"
        );
        assertThat(withSummary.quote()).isEqualTo("REQUIRED.");
        assertThat(withSummary.summary()).contains("displayName");
        assertThat(withSummary.title()).isEqualTo(withSummary.summary());

        SpecRequirement fallbackToQuote = new SpecRequirement(
                "RFC7643-4.2-36465a", "7643", "4.2", "displayName", "MUST", "REQUIRED.",
                " ", "user-group-schemas", "core", "tested"
        );
        assertThat(fallbackToQuote.summary()).isEqualTo("REQUIRED.");
        assertThat(fallbackToQuote.title()).isEqualTo("REQUIRED.");
    }

    @Test
    @DisplayName("Blank capability means core and 'core' is the core capability")
    void testCoreCapabilityConvention() {
        SpecRequirement blank = new SpecRequirement("RFC7644-3-abcdef", "7644", "3", "", "MUST", "q", "", " ", "unassigned");
        SpecRequirement core = new SpecRequirement("RFC7644-3-abcdee", "7644", "3", "", "MUST", "q", "", "core", "unassigned");
        SpecRequirement patch = new SpecRequirement("RFC7644-3-abcded", "7644", "3", "", "MUST", "q", "", "patch", "unassigned");
        assertThat(blank.capability()).isEqualTo("core");
        assertThat(blank.isCore()).isTrue();
        assertThat(core.isCore()).isTrue();
        assertThat(patch.isCore()).isFalse();
        assertThat(patch.isOptionalCapability()).isTrue();
    }

    @Test
    @DisplayName("Dispositions: unassigned/gap/tested/blank are scored, optional/na are not")
    void testDispositionScoredFlag() {
        for (String disposition : new String[]{"unassigned", "gap", "tested", "", null}) {
            SpecRequirement req = new SpecRequirement("R-1", "7644", "3", "", "MUST", "q", "", "core", disposition);
            assertThat(req.isScored()).as("disposition %s", disposition).isTrue();
        }
        for (String disposition : new String[]{"optional", "na"}) {
            SpecRequirement req = new SpecRequirement("R-1", "7644", "3", "", "MUST", "q", "", "core", disposition);
            assertThat(req.isScored()).as("disposition %s", disposition).isFalse();
        }
    }

    @Test
    @DisplayName("Reflective inspection discovers the spock features, each tied to exactly one requirement")
    void testSpockReflection_DiscoversFeatures() {
        Map<String, TestSpecMapping> testMappings = service.getAllTestMappings();
        assertThat(testMappings).isNotEmpty();
        assertThat(service.getTotalTestsCount()).isEqualTo(testMappings.size());

        // Display name is "<requirement id>: <label>" and carries exactly one @SpecRef(<requirement id>)
        for (TestSpecMapping mapping : testMappings.values()) {
            assertThat(mapping.testId()).isNotBlank();
            assertThat(mapping.displayName()).startsWith(mapping.testId() + ":");
            assertThat(mapping.className()).isNotBlank();
            assertThat(mapping.specRefs()).containsExactly(mapping.testId());
            assertThat(service.getRequirement(mapping.testId())).isPresent();
        }
    }

    @Test
    @DisplayName("Capability index agrees with the capability of the requirement each test covers")
    void testCapabilityCoverageMapping() {
        for (TestSpecMapping mapping : service.getAllMappings()) {
            SpecRequirement req = service.getRequirement(mapping.testId()).orElseThrow();
            assertThat(mapping.requiredCapabilities()).containsExactly(req.capability());
            assertThat(service.getTestsForCapability(req.capability())).contains(mapping.testId());
        }
        // All non-core capabilities of the catalog are known to the UI
        Set<String> catalogCapabilities = service.getRequirements().values().stream()
                .map(SpecRequirement::capability).collect(Collectors.toSet());
        assertThat(catalogCapabilities).isSubsetOf(
                "core", "patch", "filter", "sort", "etag", "bulk", "search",
                "changePassword", "enterprise", "cursorPagination", "async");
    }

    @Test
    @DisplayName("Lookup resolves by short testId and full displayName")
    void testDualLookup_ByTestIdAndDisplayName() {
        TestSpecMapping first = service.getAllMappings().get(0);
        String id = first.testId();

        Optional<TestSpecMapping> byId = service.getTestMapping(id);
        assertThat(byId).contains(first);
        assertThat(byId.get().specRefs()).contains(id);

        assertThat(service.getTestMapping(first.displayName())).contains(first);

        List<TestSpecMapping> list = service.getMappingsForTest(id + ": any extra text");
        assertThat(list).isNotEmpty();
        assertThat(list.get(0).testId()).isEqualTo(id);

        // Test ids are requirement ids (letters, digits, '-' and '.'), shared pattern constant
        assertThat(ComplianceScoreService.TEST_ID_PATTERN).isSameAs(SpecCatalogService.TEST_ID_PATTERN);
        assertThat(id).matches(SpecCatalogService.RAW_TEST_ID_SYNTAX);
        assertThat(service.getTestMapping(id + ": sample description")).contains(first);
    }

    @Test
    @DisplayName("Every requirement id is a valid test id and display names are parsed to the id")
    void testRequirementIdsAreValidTestIds() {
        for (String id : service.getRequirements().keySet()) {
            assertThat(id).matches(SpecCatalogService.RAW_TEST_ID_SYNTAX);
            assertThat(ComplianceScoreService.extractTestId(id + ": some label")).isEqualTo(id);
            assertThat(ComplianceScoreService.extractTestId(id)).isEqualTo(id);
        }
        assertThat(ComplianceScoreService.extractTestId("RFC7643-2.3.6-1a2b3c: Label: with colon"))
                .isEqualTo("RFC7643-2.3.6-1a2b3c");
        assertThat(ComplianceScoreService.extractTestId("lowercase-start: x")).isNull();
        assertThat(ComplianceScoreService.extractTestId("Has Space: x")).isNull();
    }

    @Test
    @DisplayName("Spec class discovery fails clearly when the classpath scan finds nothing")
    void testDiscoveryFailsWithoutSpecClasses() throws Exception {
        ResourcePatternResolver empty = mock(ResourcePatternResolver.class);
        when(empty.getResources(anyString())).thenReturn(new Resource[0]);
        assertThatThrownBy(() -> SpecCatalogService.discoverValidatorSpecClassNames(empty))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No validator spec classes");
    }

    @Test
    @DisplayName("Spec class discovery finds the validator specs and excludes the base spec and inner classes")
    void testDiscoveryFindsSpecClasses() throws Exception {
        Set<String> classNames = SpecCatalogService.discoverValidatorSpecClassNames();
        assertThat(classNames).isNotEmpty();
        assertThat(classNames).isEqualTo(specClassesOnClasspath());
        assertThat(classNames).allMatch(n -> n.matches("de\\.palsoftware\\.scim\\.validator\\.specs\\.Rfc\\d{4}[A-Za-z]+Spec"));
        assertThat(classNames).allMatch(n -> n.startsWith("de.palsoftware.scim.validator.specs.Rfc") && n.endsWith("Spec"));
        assertThat(classNames).noneMatch(n -> n.contains("ScimBaseSpec") || n.contains("$"));
    }


    private static Set<String> specClassesOnClasspath() throws java.io.IOException {
        Set<String> out = new java.util.TreeSet<>();
        for (org.springframework.core.io.Resource r : new org.springframework.core.io.support.PathMatchingResourcePatternResolver()
                .getResources("classpath*:de/palsoftware/scim/validator/specs/*Spec.class")) {
            String f = r.getFilename();
            if (f == null || f.contains("$") || f.equals("ScimBaseSpec.class")) continue;
            out.add("de.palsoftware.scim.validator.specs." + f.substring(0, f.length() - ".class".length()));
        }
        return out;
    }

    @Test
    @DisplayName("Every catalog requirement generates a valid RFC Editor section URL and label")
    void testRfcUrlGeneration() {
        for (SpecRequirement req : service.getRequirements().values()) {
            assertThat(req.rfcUrl())
                    .isEqualTo("https://www.rfc-editor.org/rfc/rfc" + req.rfc() + "#section-" + req.section());
            assertThat(req.rfcLabel())
                    .isEqualTo("RFC " + req.rfc() + " §" + req.section());
        }
    }

    @Test
    @DisplayName("rfcUrl() and rfcLabel() handle null and blank rfc or section safely")
    void testRfcUrlAndLabelBlankSectionAndRfcSafety() {
        // Blank or null section omits #section- and §
        SpecRequirement noSectionNull = new SpecRequirement(
                "REQ-1", "7644", null, "", "MUST", "Title", "", "core", "tested");
        assertThat(noSectionNull.rfcUrl()).isEqualTo("https://www.rfc-editor.org/rfc/rfc7644");
        assertThat(noSectionNull.rfcLabel()).isEqualTo("RFC 7644");

        SpecRequirement noSectionBlank = new SpecRequirement(
                "REQ-2", " 7643 ", "   ", "", "MUST", "Title", "", "core", "tested");
        assertThat(noSectionBlank.rfcUrl()).isEqualTo("https://www.rfc-editor.org/rfc/rfc7643");
        assertThat(noSectionBlank.rfcLabel()).isEqualTo("RFC 7643");

        RequirementTraceResult traceBlankSection = new RequirementTraceResult(
                "REQ-2", "7643", "", "Title", "MUST", 3, "core", true, 1, 1, 1, 0, 0, 3.0, "COMPLIANT", List.of("T1"));
        assertThat(traceBlankSection.rfcUrl()).isEqualTo("https://www.rfc-editor.org/rfc/rfc7643");
        assertThat(traceBlankSection.rfcLabel()).isEqualTo("RFC 7643");

        // Blank or null rfc returns null for rfcUrl() and empty string for rfcLabel()
        SpecRequirement noRfcNull = new SpecRequirement(
                "REQ-3", null, "4", "", "MUST", "Title", "", "core", "tested");
        assertThat(noRfcNull.rfcUrl()).isNull();
        assertThat(noRfcNull.rfcLabel()).isEmpty();

        SpecRequirement noRfcBlank = new SpecRequirement(
                "REQ-4", "   ", "4", "", "MUST", "Title", "", "core", "tested");
        assertThat(noRfcBlank.rfcUrl()).isNull();
        assertThat(noRfcBlank.rfcLabel()).isEmpty();

        RequirementTraceResult traceNullRfc = new RequirementTraceResult(
                "REQ-3", null, null, "Title", "MUST", 3, "core", false, 0, 0, 0, 0, 0, 0.0, "UNTESTED", List.of());
        assertThat(traceNullRfc.rfcUrl()).isNull();
        assertThat(traceNullRfc.rfcLabel()).isEmpty();

        // rfc == "none" (case-insensitive) returns null for rfcUrl() and "Implicit" for rfcLabel()
        for (String noneValue : List.of("none", "NONE", " None ")) {
            SpecRequirement implicitReq = new SpecRequirement(
                    "IMP-general-123456", noneValue, "", "", "MUST", "", "Implicit behavior",
                    "general", "core", "tested", "implicit", "Expected by interoperable SCIM clients");
            assertThat(implicitReq.rfcUrl()).as("rfcUrl for %s", noneValue).isNull();
            assertThat(implicitReq.rfcLabel()).as("rfcLabel for %s", noneValue).isEqualTo("Implicit");
            assertThat(implicitReq.isImplicit()).isTrue();
            assertThat(implicitReq.isKeyword()).isFalse();

            RequirementTraceResult implicitTrace = new RequirementTraceResult(
                    "IMP-general-123456", noneValue, "", "Implicit behavior", "MUST", 3, "core",
                    true, 1, 1, 1, 0, 0, 3.0, "COMPLIANT", List.of("IMP-general-123456"));
            assertThat(implicitTrace.rfcUrl()).as("trace rfcUrl for %s", noneValue).isNull();
            assertThat(implicitTrace.rfcLabel()).as("trace rfcLabel for %s", noneValue).isEqualTo("Implicit");
        }
    }

    private static Resource namedYamlResource(String filename, String yamlContent) {
        return new ByteArrayResource(yamlContent.getBytes(StandardCharsets.UTF_8)) {
            @Override
            public String getFilename() {
                return filename;
            }

            @Override
            public String getDescription() {
                return "synthetic implicit catalog [" + filename + "]";
            }
        };
    }

    private static ResourcePatternResolver delegatingResolverWithImplicit(Resource... implicitResources) throws Exception {
        PathMatchingResourcePatternResolver real = new PathMatchingResourcePatternResolver();
        ResourcePatternResolver mockResolver = mock(ResourcePatternResolver.class);
        when(mockResolver.getResource(anyString())).thenAnswer(inv -> real.getResource(inv.getArgument(0)));
        when(mockResolver.getResources(anyString())).thenAnswer(inv -> {
            String pattern = inv.getArgument(0);
            if (SpecCatalogService.IMPLICIT_CATALOG_PATTERN.equals(pattern)) {
                return implicitResources;
            }
            return real.getResources(pattern);
        });
        return mockResolver;
    }

    @Test
    @DisplayName("Synthetic implicit catalogs load both RFC-traced and rfc:none entries sorted deterministically by filename")
    void testImplicitCatalogLoading_RfcTracedAndNoneWithRationaleAndDeterministicOrder() throws Exception {
        String yamlB = """
                - id: IMP-general-123456
                  rfc: none
                  section: ""
                  subject: ""
                  level: MUST
                  quote: ""
                  summary: Servers handle repeated identical GET requests idempotently.
                  area: general
                  capability: core
                  disposition: tested
                  rationale: HTTP GET semantics and client polling require idempotent reads.
                """;
        String yamlA = """
                - id: RFC7643-2.2-imp-abcdef
                  rfc: "7643"
                  section: "2.2"
                  subject: "id"
                  level: MUST
                  quote: "A unique identifier for a SCIM resource as defined by the service provider."
                  summary: Every created resource carries a non-empty provider-assigned id.
                  area: schema-conformance
                  capability: core
                  disposition: tested
                  kind: IMPLICIT
                  rationale: Implied by RFC 7643 section 2.2 attribute definition prose.
                """;

        // Deliberately supply b-requirements.yaml before a-requirements.yaml to verify deterministic sorting
        ResourcePatternResolver resolver = delegatingResolverWithImplicit(
                namedYamlResource("b-requirements.yaml", yamlB),
                namedYamlResource("a-requirements.yaml", yamlA)
        );

        SpecCatalogService customService = new SpecCatalogService(resolver);
        customService.init();

        assertThat(customService.getTotalRequirementsCount()).isEqualTo(552);

        SpecRequirement rfcTraced = customService.getRequirement("RFC7643-2.2-imp-abcdef").orElseThrow();
        assertThat(rfcTraced.kind()).isEqualTo("implicit");
        assertThat(rfcTraced.isImplicit()).isTrue();
        assertThat(rfcTraced.isKeyword()).isFalse();
        assertThat(rfcTraced.rationale()).contains("RFC 7643 section 2.2");
        assertThat(rfcTraced.rfcUrl()).isEqualTo("https://www.rfc-editor.org/rfc/rfc7643#section-2.2");
        assertThat(rfcTraced.rfcLabel()).isEqualTo("RFC 7643 §2.2");

        SpecRequirement nonRfc = customService.getRequirement("IMP-general-123456").orElseThrow();
        assertThat(nonRfc.kind()).isEqualTo("implicit");
        assertThat(nonRfc.isImplicit()).isTrue();
        assertThat(nonRfc.isKeyword()).isFalse();
        assertThat(nonRfc.rationale()).contains("idempotent reads");
        assertThat(nonRfc.rfcUrl()).isNull();
        assertThat(nonRfc.rfcLabel()).isEqualTo("Implicit");

        // Keyword catalog entries default to kind = "keyword" with empty rationale
        SpecRequirement keywordReq = customService.getRequirement("RFC7643-4.2-36465a").orElseThrow();
        assertThat(keywordReq.kind()).isEqualTo("keyword");
        assertThat(keywordReq.isKeyword()).isTrue();
        assertThat(keywordReq.isImplicit()).isFalse();
        assertThat(keywordReq.rationale()).isEmpty();

        // Deterministic filename sorting: a-requirements.yaml entry precedes b-requirements.yaml entry
        List<String> keys = new ArrayList<>(customService.getRequirements().keySet());
        assertThat(keys.indexOf("RFC7643-2.2-imp-abcdef")).isLessThan(keys.indexOf("IMP-general-123456"));
    }

    @Test
    @DisplayName("Zero implicit catalog files (empty array or missing directory) succeeds cleanly")
    void testImplicitCatalogLoading_ZeroFilesSucceedsCleanly() throws Exception {
        SpecCatalogService emptyArrayService = new SpecCatalogService(delegatingResolverWithImplicit());
        emptyArrayService.init();
        assertThat(emptyArrayService.getTotalRequirementsCount()).isEqualTo(550);

        PathMatchingResourcePatternResolver real = new PathMatchingResourcePatternResolver();
        ResourcePatternResolver missingDirResolver = mock(ResourcePatternResolver.class);
        when(missingDirResolver.getResource(anyString())).thenAnswer(inv -> real.getResource(inv.getArgument(0)));
        when(missingDirResolver.getResources(anyString())).thenAnswer(inv -> {
            String pattern = inv.getArgument(0);
            if (SpecCatalogService.IMPLICIT_CATALOG_PATTERN.equals(pattern)) {
                throw new FileNotFoundException("spec/implicit directory not present in older validator jar");
            }
            return real.getResources(pattern);
        });

        SpecCatalogService missingDirService = new SpecCatalogService(missingDirResolver);
        missingDirService.init();
        assertThat(missingDirService.getTotalRequirementsCount()).isEqualTo(550);
    }

    @Test
    @DisplayName("Duplicate requirement ID across keyword and implicit catalogs throws IllegalStateException")
    void testImplicitCatalogLoading_DuplicateIdThrowsIllegalStateException() throws Exception {
        String duplicateWithKeyword = """
                - id: RFC7643-4.2-36465a
                  rfc: "7643"
                  section: "4.2"
                  subject: "displayName"
                  level: MUST
                  quote: "Duplicate"
                  summary: Duplicate of an existing keyword requirement ID.
                  area: user-group-schemas
                  capability: core
                  disposition: tested
                  rationale: Should be rejected.
                """;
        ResourcePatternResolver resolver = delegatingResolverWithImplicit(
                namedYamlResource("dup-requirements.yaml", duplicateWithKeyword)
        );
        SpecCatalogService customService = new SpecCatalogService(resolver);
        assertThatThrownBy(customService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Duplicate requirement ID")
                .hasMessageContaining("RFC7643-4.2-36465a");
    }

    @Test
    @DisplayName("TEST_ID_PATTERN and extractTestId match both RFC-traced and IMP-prefixed implicit IDs")
    void testImplicitIdsMatchTestIdPatterns() {
        for (String id : List.of("RFC7643-2.2-imp-abcdef", "IMP-general-123456")) {
            assertThat(id).matches(SpecCatalogService.RAW_TEST_ID_SYNTAX);
            assertThat(SpecCatalogService.TEST_ID_PATTERN.matcher(id + ": Implicit requirement check").find()).isTrue();
            assertThat(ComplianceScoreService.extractTestId(id)).isEqualTo(id);
            assertThat(ComplianceScoreService.extractTestId(id + ": Implicit requirement check")).isEqualTo(id);
        }
    }

    private static ResourcePatternResolver resolverOverridingCanonical(String targetLocation, Resource override) throws Exception {
        PathMatchingResourcePatternResolver real = new PathMatchingResourcePatternResolver();
        ResourcePatternResolver mockResolver = mock(ResourcePatternResolver.class);
        when(mockResolver.getResource(anyString())).thenAnswer(inv -> {
            String loc = inv.getArgument(0);
            return targetLocation.equals(loc) ? override : real.getResource(loc);
        });
        when(mockResolver.getResources(anyString())).thenAnswer(inv -> real.getResources(inv.getArgument(0)));
        return mockResolver;
    }

    @Test
    @DisplayName("Empty canonical catalog throws IllegalStateException")
    void testCanonicalCatalogLoading_EmptyThrowsIllegalStateException() throws Exception {
        ResourcePatternResolver resolver = resolverOverridingCanonical(
                "classpath:spec/rfc7643-requirements.yaml",
                namedYamlResource("rfc7643-requirements.yaml", "[]\n")
        );
        SpecCatalogService customService = new SpecCatalogService(resolver);
        assertThatThrownBy(customService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("empty or malformed");
    }

    @Test
    @DisplayName("Duplicate requirement ID within a canonical catalog throws IllegalStateException")
    void testCanonicalCatalogLoading_DuplicateIdThrowsIllegalStateException() throws Exception {
        String dupYaml = """
                - id: RFC7643-1-aaaaaa
                  rfc: "7643"
                  section: "1"
                  subject: "dup"
                  level: MUST
                  quote: "First"
                  summary: First entry
                  area: general
                  capability: core
                  disposition: tested
                - id: RFC7643-1-aaaaaa
                  rfc: "7643"
                  section: "1"
                  subject: "dup"
                  level: MUST
                  quote: "Second"
                  summary: Second entry
                  area: general
                  capability: core
                  disposition: tested
                """;
        ResourcePatternResolver resolver = resolverOverridingCanonical(
                "classpath:spec/rfc7643-requirements.yaml",
                namedYamlResource("rfc7643-requirements.yaml", dupYaml)
        );
        SpecCatalogService customService = new SpecCatalogService(resolver);
        assertThatThrownBy(customService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Duplicate requirement ID")
                .hasMessageContaining("RFC7643-1-aaaaaa");
    }

    @Test
    @DisplayName("Malformed YAML in canonical catalog wraps error in IllegalStateException")
    void testCanonicalCatalogLoading_MalformedYamlThrowsIllegalStateException() throws Exception {
        ResourcePatternResolver resolver = resolverOverridingCanonical(
                "classpath:spec/rfc7643-requirements.yaml",
                namedYamlResource("rfc7643-requirements.yaml", ": [invalid: yaml\n")
        );
        SpecCatalogService customService = new SpecCatalogService(resolver);
        assertThatThrownBy(customService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Could not load catalog");
    }

    @Test
    @DisplayName("Non-FileNotFound IOException during implicit catalog discovery throws IllegalStateException")
    void testImplicitCatalogLoading_DiscoveryIOExceptionThrowsIllegalStateException() throws Exception {
        PathMatchingResourcePatternResolver real = new PathMatchingResourcePatternResolver();
        ResourcePatternResolver failingResolver = mock(ResourcePatternResolver.class);
        when(failingResolver.getResource(anyString())).thenAnswer(inv -> real.getResource(inv.getArgument(0)));
        when(failingResolver.getResources(anyString())).thenAnswer(inv -> {
            String pattern = inv.getArgument(0);
            if (SpecCatalogService.IMPLICIT_CATALOG_PATTERN.equals(pattern)) {
                throw new IOException("simulated classpath scan failure");
            }
            return real.getResources(pattern);
        });

        SpecCatalogService customService = new SpecCatalogService(failingResolver);
        assertThatThrownBy(customService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Could not discover implicit catalogs");
    }

    @Test
    @DisplayName("Empty implicit catalog file is skipped cleanly without failing startup")
    void testImplicitCatalogLoading_EmptyFileIsSkipped() throws Exception {
        ResourcePatternResolver resolver = delegatingResolverWithImplicit(
                namedYamlResource("empty-list-requirements.yaml", "[]\n"),
                namedYamlResource("blank-requirements.yaml", "\n")
        );
        SpecCatalogService customService = new SpecCatalogService(resolver);
        customService.init();
        assertThat(customService.getTotalRequirementsCount()).isEqualTo(550);
    }

    @Test
    @DisplayName("Malformed YAML in implicit catalog wraps error in IllegalStateException")
    void testImplicitCatalogLoading_MalformedYamlThrowsIllegalStateException() throws Exception {
        ResourcePatternResolver resolver = delegatingResolverWithImplicit(
                namedYamlResource("broken-requirements.yaml", ": [invalid: yaml\n")
        );
        SpecCatalogService customService = new SpecCatalogService(resolver);
        assertThatThrownBy(customService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Could not load implicit catalog")
                .hasMessageContaining("broken-requirements.yaml");
    }
}
