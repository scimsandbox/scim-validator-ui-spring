package de.palsoftware.scim.validator.ui;

import de.palsoftware.scim.validator.ui.repo.ValidationMgmtUserRepository;
import de.palsoftware.scim.validator.ui.repo.ValidationRunPublicationRepository;
import de.palsoftware.scim.validator.ui.repo.ValidationRunRepository;
import de.palsoftware.scim.validator.ui.service.SpecCatalogService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:boot-context-test;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.datasource.username=sa",
                "spring.datasource.password=",
                "spring.datasource.hikari.maximum-pool-size=2",
                "spring.datasource.hikari.minimum-idle=1",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "management.server.port=0",
                "AUTH0_CLIENT_ID=test-client-id",
                "AUTH0_CLIENT_SECRET=test-client-secret",
                "AUTH0_ISSUER_URI=https://unused.example.test/",
                "AUTH0_REDIRECT_URI={baseUrl}/login/oauth2/code/{registrationId}",
                "spring.security.oauth2.client.registration.auth0.provider=test-auth0",
                "spring.security.oauth2.client.provider.test-auth0.authorization-uri=https://auth0.example.test/authorize",
                "spring.security.oauth2.client.provider.test-auth0.token-uri=https://auth0.example.test/oauth/token",
                "spring.security.oauth2.client.provider.test-auth0.jwk-set-uri=https://auth0.example.test/.well-known/jwks.json",
                "spring.security.oauth2.client.provider.test-auth0.user-info-uri=https://auth0.example.test/userinfo",
                "spring.security.oauth2.client.provider.test-auth0.user-name-attribute=sub",
                "app.compliance.public-base-url=https://val.example.test"
        }
)
class ApplicationContextBootTest {

    @LocalServerPort
    private int port;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ValidationRunRepository validationRunRepository;

    @Autowired
    private ValidationMgmtUserRepository validationMgmtUserRepository;

    @Autowired
    private ValidationRunPublicationRepository validationRunPublicationRepository;

    @Autowired
    private SpecCatalogService specCatalogService;

    @Test
    @DisplayName("Full Spring Boot 4.2 context boots with Jackson 3 ObjectMapper, Hibernate 7.4 JPA repositories, and SpecCatalogService")
    void contextBootsWithCoreBeansWired() {
        assertThat(objectMapper).isNotNull();
        String json = objectMapper.writeValueAsString(Map.of("ok", true));
        assertThat(objectMapper.readTree(json).path("ok").asBoolean()).isTrue();

        assertThat(validationRunRepository.count()).isZero();
        assertThat(validationMgmtUserRepository.count()).isZero();
        assertThat(validationRunPublicationRepository.count()).isZero();

        assertThat(specCatalogService.getTotalRequirementsCount()).isGreaterThan(0);
        assertThat(specCatalogService.getAllMappings()).isNotEmpty();
    }

    @Test
    @DisplayName("server.request.header.forwarded.strategy=framework honors X-Forwarded-Proto and X-Forwarded-Host")
    void forwardedHeadersStrategyHonorsXForwardedProtoAndHost() throws Exception {
        try (HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .build()) {
            HttpRequest rootRequest = HttpRequest.newBuilder()
                    .uri(URI.create("http://localhost:" + port + "/"))
                    .header("X-Forwarded-Proto", "https")
                    .header("X-Forwarded-Host", "val.example.test")
                    .GET()
                    .build();
            HttpResponse<String> rootResponse = client.send(rootRequest, HttpResponse.BodyHandlers.ofString());

            assertThat(rootResponse.statusCode()).isIn(302, 303);
            assertThat(rootResponse.headers().firstValue("Location"))
                    .contains("/oauth2/authorization/auth0");
            assertThat(rootResponse.headers().firstValue("Strict-Transport-Security")).isPresent();
            assertThat(rootResponse.headers().firstValue("X-Robots-Tag"))
                    .contains("noindex, nofollow");

            List<String> cookies = rootResponse.headers().allValues("Set-Cookie");
            assertThat(cookies)
                    .anySatisfy(cookie -> assertThat(cookie)
                            .startsWith("SCIM_VALIDATOR_UI_XSRF=")
                            .containsIgnoringCase("Secure"));

            HttpRequest oauthRequest = HttpRequest.newBuilder()
                    .uri(URI.create("http://localhost:" + port + "/oauth2/authorization/auth0"))
                    .header("X-Forwarded-Proto", "https")
                    .header("X-Forwarded-Host", "val.example.test")
                    .GET()
                    .build();
            HttpResponse<String> oauthResponse = client.send(oauthRequest, HttpResponse.BodyHandlers.ofString());

            assertThat(oauthResponse.statusCode()).isIn(302, 303);
            assertThat(oauthResponse.headers().firstValue("Location"))
                    .isPresent()
                    .get()
                    .asString()
                    .startsWith("https://auth0.example.test/authorize?")
                    .contains("redirect_uri=https://val.example.test/login/oauth2/code/auth0");
            assertThat(oauthResponse.headers().firstValue("Strict-Transport-Security")).isPresent();

            HttpRequest robotsHttpsRequest = HttpRequest.newBuilder()
                    .uri(URI.create("http://localhost:" + port + "/robots.txt"))
                    .header("X-Forwarded-Proto", "https")
                    .header("X-Forwarded-Host", "val.example.test")
                    .GET()
                    .build();
            HttpResponse<String> robotsHttpsResponse = client.send(robotsHttpsRequest, HttpResponse.BodyHandlers.ofString());

            assertThat(robotsHttpsResponse.statusCode()).isEqualTo(200);
            assertThat(robotsHttpsResponse.headers().firstValue("Strict-Transport-Security")).isPresent();
            assertThat(robotsHttpsResponse.headers().firstValue("X-Robots-Tag"))
                    .contains("noindex, nofollow");

            HttpRequest robotsHttpRequest = HttpRequest.newBuilder()
                    .uri(URI.create("http://localhost:" + port + "/robots.txt"))
                    .GET()
                    .build();
            HttpResponse<String> robotsHttpResponse = client.send(robotsHttpRequest, HttpResponse.BodyHandlers.ofString());

            assertThat(robotsHttpResponse.statusCode()).isEqualTo(200);
            assertThat(robotsHttpResponse.headers().firstValue("Strict-Transport-Security")).isEmpty();
        }
    }
}
