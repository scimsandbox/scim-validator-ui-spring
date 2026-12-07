package de.palsoftware.scim.validator.ui.service;

import de.palsoftware.scim.validator.base.spec.RequiresCapability;
import de.palsoftware.scim.validator.base.spec.SpecRef;
import de.palsoftware.scim.validator.base.spec.SpecRefs;
import de.palsoftware.scim.validator.ui.model.spec.SpecRequirement;
import de.palsoftware.scim.validator.ui.model.spec.TestSpecMapping;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.spockframework.runtime.model.FeatureMetadata;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.io.support.ResourcePatternResolver;
import org.springframework.stereotype.Service;
import org.yaml.snakeyaml.Yaml;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class SpecCatalogService {

    private static final Logger log = LoggerFactory.getLogger(SpecCatalogService.class);

    public static final List<String> CATALOG_RESOURCES = List.of(
            "classpath:spec/rfc7643-requirements.yaml",
            "classpath:spec/rfc7644-requirements.yaml",
            "classpath:spec/rfc9865-requirements.yaml",
            "classpath:spec/rfc9967-requirements.yaml"
    );

    public static final String IMPLICIT_CATALOG_PATTERN = "classpath*:spec/implicit/*-requirements.yaml";

    public static final Pattern TEST_ID_PATTERN = Pattern.compile("^([A-Z][A-Za-z0-9_.\\-]*):\\s*(.*)");
    public static final Pattern RAW_TEST_ID_SYNTAX = Pattern.compile("^[A-Z][A-Za-z0-9_.\\-]*$");

    private final ResourcePatternResolver resourceResolver;
    private final Map<String, SpecRequirement> requirements = new LinkedHashMap<>();
    private final Map<String, TestSpecMapping> testMappingsById = new LinkedHashMap<>();
    private final Map<String, TestSpecMapping> testMappingsByDisplayName = new LinkedHashMap<>();
    private final Map<String, List<String>> requirementToTests = new LinkedHashMap<>();
    private final Map<String, List<String>> testsByCapability = new LinkedHashMap<>();
    private final List<TestSpecMapping> allMappings = new ArrayList<>();

    public SpecCatalogService(ResourcePatternResolver resourceResolver) {
        this.resourceResolver = resourceResolver;
    }

    @PostConstruct
    public void init() {
        loadCatalogs();
        scanSpockSpecifications();
        log.info("SpecCatalogService initialized with {} requirements and {} mapped tests across {} capabilities",
                requirements.size(), testMappingsById.size(), testsByCapability.size());
    }

    private void loadCatalogs() {
        Yaml yaml = new Yaml();
        for (String location : CATALOG_RESOURCES) {
            try (InputStream in = openResourceStream(location)) {
                List<Map<String, Object>> rows = yaml.load(in);
                if (rows == null || rows.isEmpty()) {
                    throw new IllegalStateException("Catalog at " + location + " is empty or malformed");
                }
                parseCatalogRows(rows, SpecRequirement.KIND_KEYWORD);
            } catch (IllegalStateException e) {
                log.error("Failed to load spec requirement catalog from {}", location, e);
                throw e;
            } catch (Exception e) {
                log.error("Failed to load spec requirement catalog from {}", location, e);
                throw new IllegalStateException("Could not load catalog: " + location, e);
            }
        }
        loadImplicitCatalogs(yaml);
    }

    private void loadImplicitCatalogs(Yaml yaml) {
        ResourcePatternResolver effectiveResolver =
                resourceResolver != null ? resourceResolver : new PathMatchingResourcePatternResolver();
        Resource[] discovered;
        try {
            discovered = effectiveResolver.getResources(IMPLICIT_CATALOG_PATTERN);
        } catch (FileNotFoundException e) {
            log.debug("No implicit requirement catalogs directory found for pattern {}", IMPLICIT_CATALOG_PATTERN);
            return;
        } catch (IOException e) {
            log.error("Failed to discover implicit spec requirement catalogs for pattern {}", IMPLICIT_CATALOG_PATTERN, e);
            throw new IllegalStateException("Could not discover implicit catalogs: " + IMPLICIT_CATALOG_PATTERN, e);
        }
        if (discovered == null || discovered.length == 0) {
            return;
        }

        List<Resource> sorted = new ArrayList<>(discovered.length);
        for (Resource res : discovered) {
            if (res != null && res.exists()) {
                sorted.add(res);
            }
        }
        sorted.sort(Comparator.comparing((Resource r) -> r.getFilename() != null ? r.getFilename() : "")
                .thenComparing(r -> r.getDescription() != null ? r.getDescription() : ""));

        for (Resource res : sorted) {
            String sourceLabel = res.getFilename() != null ? res.getFilename() : res.getDescription();
            try (InputStream in = res.getInputStream()) {
                List<Map<String, Object>> rows = yaml.load(in);
                if (rows == null || rows.isEmpty()) {
                    log.debug("Implicit catalog {} has no requirement entries; skipping", sourceLabel);
                    continue;
                }
                parseCatalogRows(rows, SpecRequirement.KIND_IMPLICIT);
            } catch (IllegalStateException e) {
                log.error("Failed to load implicit spec requirement catalog from {}", sourceLabel, e);
                throw e;
            } catch (Exception e) {
                log.error("Failed to load implicit spec requirement catalog from {}", sourceLabel, e);
                throw new IllegalStateException("Could not load implicit catalog: " + sourceLabel, e);
            }
        }
    }

    private void parseCatalogRows(List<Map<String, Object>> rows, String defaultKind) {
        for (Map<String, Object> map : rows) {
            String id = (String) map.get("id");
            String rfc = map.get("rfc") != null ? String.valueOf(map.get("rfc")) : "";
            String section = map.get("section") != null ? String.valueOf(map.get("section")) : "";
            String subject = (String) map.get("subject");
            String level = (String) map.get("level");
            String quote = (String) map.get("quote");
            String summary = (String) map.get("summary");
            String area = (String) map.get("area");
            String capability = (String) map.get("capability");
            String disposition = (String) map.get("disposition");
            String rawKind = map.get("kind") != null ? String.valueOf(map.get("kind")) : null;
            String kind = (rawKind == null || rawKind.isBlank()) ? defaultKind : rawKind;
            String rationale = map.get("rationale") != null ? String.valueOf(map.get("rationale")) : "";

            SpecRequirement req = new SpecRequirement(
                    id, rfc, section, subject, level, quote, summary, area, capability, disposition, kind, rationale
            );
            if (requirements.containsKey(req.id())) {
                throw new IllegalStateException("Duplicate requirement ID in catalog: " + req.id());
            }
            requirements.put(req.id(), req);
            requirementToTests.putIfAbsent(req.id(), new ArrayList<>());
        }
    }

    private InputStream openResourceStream(String location) throws IOException {
        if (resourceResolver != null) {
            Resource resource = resourceResolver.getResource(location);
            if (resource.exists()) {
                return resource.getInputStream();
            }
        }
        String cleanPath = location.replaceFirst("^classpath\\*?:/?", "");
        if (!cleanPath.startsWith("/")) {
            cleanPath = "/" + cleanPath;
        }
        InputStream in = getClass().getResourceAsStream(cleanPath);
        if (in == null) {
            ClassLoader cl = Thread.currentThread().getContextClassLoader();
            if (cl != null) {
                in = cl.getResourceAsStream(cleanPath.substring(1));
            }
        }
        if (in == null) {
            in = ClassLoader.getSystemResourceAsStream(cleanPath.substring(1));
        }
        if (in == null) {
            throw new IOException("Cannot find catalog resource: " + location);
        }
        return in;
    }

    private static volatile Set<String> cachedDefaultSpecClassNames;

    public static Set<String> discoverValidatorSpecClassNames() {
        Set<String> cached = cachedDefaultSpecClassNames;
        if (cached != null) {
            return cached;
        }
        Set<String> discovered = Collections.unmodifiableSet(
                discoverValidatorSpecClassNames(new PathMatchingResourcePatternResolver()));
        cachedDefaultSpecClassNames = discovered;
        return discovered;
    }

    public static Set<String> discoverValidatorSpecClassNames(ResourcePatternResolver resolver) {
        Set<String> classNames = new LinkedHashSet<>();
        try {
            ResourcePatternResolver effectiveResolver = resolver != null ? resolver : new PathMatchingResourcePatternResolver();
            Resource[] resources = effectiveResolver.getResources("classpath*:de/palsoftware/scim/validator/specs/*Spec.class");
            for (Resource res : resources) {
                String filename = res.getFilename();
                if (filename != null && filename.endsWith(".class") && !filename.contains("$")) {
                    String simpleName = filename.substring(0, filename.length() - ".class".length());
                    if (!"ScimBaseSpec".equals(simpleName)) {
                        classNames.add("de.palsoftware.scim.validator.specs." + simpleName);
                    }
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("Classpath scan for validator specs failed", e);
        }
        if (classNames.isEmpty()) {
            throw new IllegalStateException(
                    "No validator spec classes found on the classpath (expected de/palsoftware/scim/validator/specs/*Spec.class); "
                            + "check the scim-validator dependency");
        }
        return classNames;
    }

    private Set<String> resolveSpecClassNames() {
        return discoverValidatorSpecClassNames(resourceResolver);
    }

    private void scanSpockSpecifications() {
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        if (cl == null) {
            cl = getClass().getClassLoader();
        }

        for (String className : resolveSpecClassNames()) {
            try {
                // Keep initialize = false as defensive best practice to avoid running spec <clinit>()
                // during catalog reflection (scim-validator >= 0.1.5 also initializes ScimBaseSpec lazily).
                Class<?> clazz = Class.forName(className, false, cl);
                RequiresCapability classCap = clazz.getAnnotation(RequiresCapability.class);
                String classCapValue = (classCap != null && !classCap.value().isBlank()) ? classCap.value().trim() : null;

                for (Method method : clazz.getDeclaredMethods()) {
                    FeatureMetadata feature = method.getAnnotation(FeatureMetadata.class);
                    if (feature == null) {
                        continue;
                    }

                    String displayName = feature.name();
                    Matcher matcher = TEST_ID_PATTERN.matcher(displayName);
                    String testId = matcher.find() ? matcher.group(1) : displayName;
                    int lineNumber = feature.line();

                    RequiresCapability methodCap = method.getAnnotation(RequiresCapability.class);
                    String methodCapValue = (methodCap != null && !methodCap.value().isBlank()) ? methodCap.value().trim() : null;

                    List<String> requiredCaps = new ArrayList<>();
                    if (classCapValue != null && !SpecRequirement.CORE_CAPABILITY.equalsIgnoreCase(classCapValue)) {
                        requiredCaps.add(classCapValue);
                    }
                    if (methodCapValue != null && !SpecRequirement.CORE_CAPABILITY.equalsIgnoreCase(methodCapValue) && !requiredCaps.contains(methodCapValue)) {
                        requiredCaps.add(methodCapValue);
                    }
                    if (requiredCaps.isEmpty()) {
                        requiredCaps.add(SpecRequirement.CORE_CAPABILITY);
                    }

                    String primaryCap = requiredCaps.get(0);

                    SpecRef[] refs = method.getAnnotationsByType(SpecRef.class);
                    if (refs == null || refs.length == 0) {
                        SpecRefs container = method.getAnnotation(SpecRefs.class);
                        if (container != null && container.value() != null) {
                            refs = container.value();
                        }
                    }

                    List<String> refIds = new ArrayList<>();
                    if (refs != null) {
                        for (SpecRef ref : refs) {
                            String refId = ref.value().trim();
                            if (!refIds.contains(refId)) {
                                refIds.add(refId);
                                List<String> tests = requirementToTests.computeIfAbsent(refId, k -> new ArrayList<>());
                                if (!tests.contains(testId)) {
                                    tests.add(testId);
                                }
                            }
                        }
                    }

                    TestSpecMapping mapping = new TestSpecMapping(
                            testId,
                            displayName,
                            className,
                            lineNumber,
                            requiredCaps,
                            refIds
                    );

                    if (testMappingsById.containsKey(testId)) {
                        throw new IllegalStateException("Duplicate test mapping for test ID: " + testId);
                    }
                    testMappingsById.put(testId, mapping);
                    testMappingsByDisplayName.put(displayName, mapping);
                    allMappings.add(mapping);

                    for (String cap : requiredCaps) {
                        List<String> capTests = testsByCapability.computeIfAbsent(cap, k -> new ArrayList<>());
                        if (!capTests.contains(testId)) {
                            capTests.add(testId);
                        }
                    }
                }
            } catch (ClassNotFoundException e) {
                // The class was just listed by the classpath scan, so it must be loadable.
                throw new IllegalStateException("Spock spec class found by scan but not loadable: " + className, e);
            }
        }
    }

    public Map<String, SpecRequirement> getRequirements() {
        return Collections.unmodifiableMap(requirements);
    }

    public Optional<SpecRequirement> getRequirement(String id) {
        if (id == null) return Optional.empty();
        return Optional.ofNullable(requirements.get(id.trim()));
    }

    public Optional<TestSpecMapping> getTestMapping(String testId) {
        if (testId == null) return Optional.empty();
        String cleanId = testId.trim();
        TestSpecMapping direct = testMappingsById.get(cleanId);
        if (direct != null) return Optional.of(direct);

        Matcher m = TEST_ID_PATTERN.matcher(cleanId);
        if (m.find()) {
            TestSpecMapping byPrefix = testMappingsById.get(m.group(1));
            if (byPrefix != null) return Optional.of(byPrefix);
        }
        return Optional.ofNullable(testMappingsByDisplayName.get(cleanId));
    }

    public List<TestSpecMapping> getMappingsForTest(String testIdOrDisplayName) {
        Optional<TestSpecMapping> mapping = getTestMapping(testIdOrDisplayName);
        return mapping.map(List::of).orElse(Collections.emptyList());
    }

    public List<String> getTestsForRequirement(String reqId) {
        if (reqId == null) return Collections.emptyList();
        return Collections.unmodifiableList(requirementToTests.getOrDefault(reqId.trim(), Collections.emptyList()));
    }

    public List<String> getTestIdsForRequirement(String reqId) {
        return getTestsForRequirement(reqId);
    }

    public List<String> getTestsForCapability(String capability) {
        if (capability == null) return Collections.emptyList();
        return Collections.unmodifiableList(testsByCapability.getOrDefault(capability.trim(), Collections.emptyList()));
    }

    public Map<String, TestSpecMapping> getAllTestMappings() {
        return Collections.unmodifiableMap(testMappingsById);
    }

    public List<TestSpecMapping> getAllMappings() {
        return Collections.unmodifiableList(allMappings);
    }

    public int getTotalRequirementsCount() {
        return requirements.size();
    }

    public int getTotalTestsCount() {
        return testMappingsById.size();
    }
}
