package com.example.authserver.handoff;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import com.example.authserver.audit.AuditService;
import com.example.authserver.grant.HandoffGrant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The hand-off a trusted backend (the eKYC API, client "ekyc-svc") asks for on behalf of a source client (a partner)
 * that called it with a client_credentials token.
 */
class HandoffServiceOnBehalfTest {

    private final OAuth2AuthorizationService authorizations = mock(OAuth2AuthorizationService.class);

    private final RegisteredClientRepository clients = mock(RegisteredClientRepository.class);

    private final HandoffRepository handoffs = mock(HandoffRepository.class);

    private final AuditService audit = mock(AuditService.class);

    private final HandoffService service = new HandoffService(this.authorizations, this.clients, this.handoffs,
            this.audit, Duration.ofSeconds(60), 2048, 3);

    private final RegisteredClient issuer = client("ekyc-svc", AuthorizationGrantType.CLIENT_CREDENTIALS);

    private final RegisteredClient partner = client("partner-acme", AuthorizationGrantType.CLIENT_CREDENTIALS);

    private final RegisteredClient target = client("ekyc", HandoffGrant.TYPE);

    @BeforeEach
    void everythingAllowed() {
        when(this.handoffs.isIssuerFor("ekyc-svc", "ekyc")).thenReturn(true);
        when(this.handoffs.isAllowed("partner-acme", "ekyc")).thenReturn(true);
        when(this.handoffs.rolesOf("partner-acme")).thenReturn(List.of("PARTNER_AGENT", "PARTNER_VIEWER"));
        when(this.handoffs.countIssuedSince(eq("partner-acme"), any())).thenReturn(0);
        when(this.clients.findByClientId("ekyc")).thenReturn(this.target);
        when(this.clients.findById(this.partner.getId())).thenReturn(this.partner);
        when(this.clients.findById(this.issuer.getId())).thenReturn(this.issuer);
        serviceToken("tok-partner", this.partner, "partner-acme", true);
    }

    @Test
    void issuesACodeForThePartnersUserWithTheRegisteredRoles() {
        HandoffService.Issued issued = this.service.issueOnBehalf(this.issuer, "tok-partner", "ekyc", "agent-77",
                null, "ctx", "10.0.0.1");

        assertThat(issued.code()).isNotBlank();
        assertThat(issued.expiresIn()).isEqualTo(60);
        verify(this.handoffs).insertCode(eq(issued.code()), eq("partner-acme"), eq("ekyc"), eq("partner-acme:agent-77"),
                eq(List.of("PARTNER_AGENT", "PARTNER_VIEWER")), eq("ctx"), any(Instant.class), any(Instant.class),
                eq("ekyc-svc"), eq(true));
        verify(this.audit).record(eq("HANDOFF_ISSUED_ON_BEHALF"), eq("ekyc-svc"), eq("partner-acme:agent-77"),
                eq("SUCCESS"), any(), any());
    }

    @Test
    void aSubsetOfTheRegisteredRolesIsAccepted() {
        this.service.issueOnBehalf(this.issuer, "tok-partner", "ekyc", "agent-77", List.of("PARTNER_VIEWER"), null,
                "10.0.0.1");
        verify(this.handoffs).insertCode(anyString(), eq("partner-acme"), eq("ekyc"), eq("partner-acme:agent-77"),
                eq(List.of("PARTNER_VIEWER")), any(), any(Instant.class), any(Instant.class), eq("ekyc-svc"),
                eq(true));
    }

    @Test
    void withoutAUserRefTheFixedDefaultIsUsed() {
        this.service.issueOnBehalf(this.issuer, "tok-partner", "ekyc", null, null, null, "10.0.0.1");
        verify(this.handoffs).insertCode(anyString(), eq("partner-acme"), eq("ekyc"), eq("partner-acme:service"),
                anyCollection(), any(), any(Instant.class), any(Instant.class), eq("ekyc-svc"), eq(true));
    }

    @Test
    void aRoleThatIsNotRegisteredForThePartnerIsRefused() {
        assertThatThrownBy(() -> this.service.issueOnBehalf(this.issuer, "tok-partner", "ekyc", "agent-77",
                List.of("ADMIN"), null, "10.0.0.1")).isInstanceOfSatisfying(HandoffService.HandoffException.class,
                        (ex) -> assertThat(ex.status()).isEqualTo(HttpStatus.FORBIDDEN));
        verifyNoCode();
    }

    @Test
    void aCallerThatIsNotAnIssuerForTheTargetIsRefused() {
        when(this.handoffs.isIssuerFor("ekyc-svc", "ekyc")).thenReturn(false);
        assertRefused(HttpStatus.FORBIDDEN, "tok-partner", "agent-77");
    }

    @Test
    void aMissingLinkIsRefused() {
        when(this.handoffs.isAllowed("partner-acme", "ekyc")).thenReturn(false);
        assertRefused(HttpStatus.FORBIDDEN, "tok-partner", "agent-77");
    }

    @Test
    void aTargetWithoutTheHandoffGrantIsRefused() {
        when(this.clients.findByClientId("ekyc")).thenReturn(client("ekyc", AuthorizationGrantType.CLIENT_CREDENTIALS));
        assertRefused(HttpStatus.FORBIDDEN, "tok-partner", "agent-77");
    }

    @Test
    void aUserTokenIsNotAcceptedAsTheSourcePass() {
        OAuth2Authorization user = authorization(this.partner, "partner-acme:agent-77",
                AuthorizationGrantType.AUTHORIZATION_CODE, "tok-user", true);
        when(this.authorizations.findByToken("tok-user", OAuth2TokenType.ACCESS_TOKEN)).thenReturn(user);
        assertRefused(HttpStatus.FORBIDDEN, "tok-user", "agent-77");
    }

    @Test
    void theIssuersOwnServiceTokenIsNotAcceptedAsTheSourcePass() {
        serviceToken("tok-issuer", this.issuer, "ekyc-svc", true);
        assertRefused(HttpStatus.FORBIDDEN, "tok-issuer", "agent-77");
    }

    @Test
    void anUnknownTokenIsRefused() {
        assertRefused(HttpStatus.UNAUTHORIZED, "nope", "agent-77");
    }

    @Test
    void anExpiredTokenIsRefused() {
        serviceToken("tok-old", this.partner, "partner-acme", false);
        assertRefused(HttpStatus.UNAUTHORIZED, "tok-old", "agent-77");
    }

    @Test
    void tooManyHandoffsForOneSourceAreRefusedWithTooManyRequests() {
        when(this.handoffs.countIssuedSince(eq("partner-acme"), any())).thenReturn(3);
        assertRefused(HttpStatus.TOO_MANY_REQUESTS, "tok-partner", "agent-77");
    }

    @Test
    void aUserRefThatCouldFakeAnotherNamespaceIsRefused() {
        assertRefused(HttpStatus.BAD_REQUEST, "tok-partner", "eapps:1001");
        assertRefused(HttpStatus.BAD_REQUEST, "tok-partner", "has space");
        assertRefused(HttpStatus.BAD_REQUEST, "tok-partner", "x".repeat(101));
    }

    @Test
    void aMissingSubjectTokenIsABadRequest() {
        assertThatThrownBy(() -> this.service.issueOnBehalf(this.issuer, " ", "ekyc", "agent-77", null, null, "ip"))
            .isInstanceOfSatisfying(HandoffService.HandoffException.class,
                    (ex) -> assertThat(ex.status()).isEqualTo(HttpStatus.BAD_REQUEST));
    }

    // ------------------------------------------------------------------ helpers

    private void assertRefused(HttpStatus status, String token, String userRef) {
        assertThatThrownBy(() -> this.service.issueOnBehalf(this.issuer, token, "ekyc", userRef, null, null, "ip"))
            .isInstanceOfSatisfying(HandoffService.HandoffException.class,
                    (ex) -> assertThat(ex.status()).isEqualTo(status));
        verifyNoCode();
    }

    private void verifyNoCode() {
        verify(this.handoffs, never()).insertCode(anyString(), anyString(), anyString(), anyString(), anyCollection(),
                any(), any(Instant.class), any(Instant.class), anyString(), anyBoolean());
    }

    private void serviceToken(String value, RegisteredClient owner, String principal, boolean active) {
        when(this.authorizations.findByToken(value, OAuth2TokenType.ACCESS_TOKEN))
            .thenReturn(authorization(owner, principal, AuthorizationGrantType.CLIENT_CREDENTIALS, value, active));
    }

    private static OAuth2Authorization authorization(RegisteredClient owner, String principal,
            AuthorizationGrantType grant, String tokenValue, boolean active) {
        Instant issued = active ? Instant.now().minusSeconds(10) : Instant.now().minus(Duration.ofHours(2));
        Instant expires = active ? issued.plus(Duration.ofMinutes(30)) : issued.plus(Duration.ofHours(1));
        return OAuth2Authorization.withRegisteredClient(owner)
            .principalName(principal)
            .authorizationGrantType(grant)
            .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, tokenValue, issued, expires))
            .build();
    }

    private static RegisteredClient client(String clientId, AuthorizationGrantType grant) {
        return RegisteredClient.withId("id-" + clientId).clientId(clientId).authorizationGrantType(grant).build();
    }

}
