package com.example.authserver.handoff;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.example.authserver.audit.AuditService;
import com.example.authserver.grant.AppLoginGrant;
import com.example.authserver.grant.HandoffGrant;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * Issues one-time hand-off codes. A source application backend proves who it is (client secret) and presents the access
 * token of a user it signed in itself; the server checks that source and target agreed to hand off, stores the opaque
 * context the source wants to carry, and returns a short-lived single-use code.
 */
@Service
public class HandoffService {

    /** What the caller gets back. */
    public record Issued(String code, long expiresIn, int maxUses) {
    }

    /** A refusal with the HTTP status and OAuth-style error to answer with. */
    public static class HandoffException extends RuntimeException {

        private final HttpStatus status;

        private final String error;

        public HandoffException(HttpStatus status, String error, String description) {
            super(description);
            this.status = status;
            this.error = error;
        }

        public HttpStatus status() {
            return this.status;
        }

        public String error() {
            return this.error;
        }
    }

    private static final Pattern CLIENT_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]{1,98}");

    /** Printable ASCII only: the context is opaque text such as Base64 of encrypted values. */
    private static final Pattern CONTEXT = Pattern.compile("[\\x20-\\x7E]*");

    private static final String NOT_ALLOWED = "This hand-off is not allowed";

    /** The part after "<clientId>:" for a hand-off asked for on behalf of a client. No ':' and no spaces. */
    private static final Pattern USER_REF = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.@=-]{0,99}");

    private static final Pattern ROLE = Pattern.compile("[A-Za-z0-9_.-]{1,50}");

    private static final String DEFAULT_USER_REF = "service";

    private static final int MAX_ROLES = 50;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final OAuth2AuthorizationService authorizations;

    private final RegisteredClientRepository clients;

    private final HandoffRepository handoffs;

    private final AuditService audit;

    private final Duration codeTtl;

    private final int maxContextLength;

    private final int maxIssuesPerMinute;

    public HandoffService(OAuth2AuthorizationService authorizations, RegisteredClientRepository clients,
            HandoffRepository handoffs, AuditService audit,
            @Value("${authserver.handoff.code-ttl:60s}") Duration codeTtl,
            @Value("${authserver.handoff.max-context-length:2048}") int maxContextLength,
            @Value("${authserver.handoff.max-issues-per-minute:60}") int maxIssuesPerMinute) {
        this.maxIssuesPerMinute = Math.max(1, maxIssuesPerMinute);
        this.authorizations = authorizations;
        this.clients = clients;
        this.handoffs = handoffs;
        this.audit = audit;
        this.codeTtl = clampTtl(codeTtl);
        this.maxContextLength = Math.min(maxContextLength, 2048);          // the column holds 2048
    }

    private static final Duration MIN_TTL = Duration.ofSeconds(5);

    /** Hard ceiling for any code lifetime, whatever is configured: 7 days. */
    private static final Duration ABSOLUTE_MAX_TTL = Duration.ofDays(7);

    /** The longest lifetime a caller may ask for per request (authserver.handoff.max-code-ttl). */
    @Value("${authserver.handoff.max-code-ttl:15m}")
    private Duration maxCodeTtl = Duration.ofMinutes(15);

    /** How many times a code works when the request does not say (authserver.handoff.code-max-uses). */
    @Value("${authserver.handoff.code-max-uses:1}")
    private int defaultMaxUses = 1;

    /** The most uses a request may ask for (authserver.handoff.max-code-uses), never above 10. */
    @Value("${authserver.handoff.max-code-uses:1}")
    private int maxUsesCap = 1;

    /** The default lifetime (authserver.handoff.code-ttl): kept between 5 seconds and 7 days. */
    private static Duration clampTtl(Duration configured) {
        if (configured == null) {
            return Duration.ofSeconds(60);
        }
        if (configured.compareTo(MIN_TTL) < 0) {
            return MIN_TTL;
        }
        return configured.compareTo(ABSOLUTE_MAX_TTL) > 0 ? ABSOLUTE_MAX_TTL : configured;
    }

    /**
     * The lifetime for one code: the caller's request ("expiresInSeconds") if there is one, else the default. A request is
     * limited to authserver.handoff.max-code-ttl (never above 7 days, never below 5 seconds).
     */
    Duration effectiveTtl(Long requestedSeconds) {
        if (requestedSeconds == null) {
            return this.codeTtl;
        }
        if (requestedSeconds < 1) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request", "expiresInSeconds must be positive");
        }
        Duration ceiling = this.maxCodeTtl == null ? this.codeTtl : this.maxCodeTtl;
        if (ceiling.compareTo(ABSOLUTE_MAX_TTL) > 0) {
            ceiling = ABSOLUTE_MAX_TTL;
        }
        Duration wanted = Duration.ofSeconds(requestedSeconds);
        if (wanted.compareTo(MIN_TTL) < 0) {
            wanted = MIN_TTL;
        }
        return wanted.compareTo(ceiling) > 0 ? ceiling : wanted;
    }

    /**
     * How many times one code may be redeemed: the request's "maxUses" if present, else the default, and never more than
     * authserver.handoff.max-code-uses (itself at most 10). 1 = one-time code.
     */
    int effectiveMaxUses(Integer requested) {
        if (requested != null && requested < 1) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request", "maxUses must be at least 1");
        }
        int cap = Math.max(1, Math.min(this.maxUsesCap, 10));
        int wanted = (requested != null) ? requested : this.defaultMaxUses;
        return Math.max(1, Math.min(wanted, cap));
    }

    public Issued issue(RegisteredClient source, String subjectToken, String targetClientId, String context, String ip) {
        return issue(source, subjectToken, targetClientId, context, ip, null, null);
    }

    public Issued issue(RegisteredClient source, String subjectToken, String targetClientId, String context, String ip,
            Long expiresInSeconds, Integer maxUses) {
        Duration ttl = effectiveTtl(expiresInSeconds);
        int uses = effectiveMaxUses(maxUses);
        if (!StringUtils.hasText(subjectToken)) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request", "subjectToken is required");
        }
        if (targetClientId == null || !CLIENT_ID.matcher(targetClientId).matches()) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request", "targetClientId is invalid");
        }
        if (context != null && (context.length() > this.maxContextLength || !CONTEXT.matcher(context).matches())) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request",
                    "context must be printable text of at most " + this.maxContextLength + " characters");
        }

        // 1. The user's pass: active, issued to the caller itself, for a user the caller signed in.
        OAuth2Authorization authorization = this.authorizations.findByToken(subjectToken, OAuth2TokenType.ACCESS_TOKEN);
        if (authorization == null) {
            return deny(source, null, targetClientId, HttpStatus.UNAUTHORIZED, "invalid_token",
                    "The subject token is not valid", "unknown token");
        }
        OAuth2Authorization.Token<OAuth2AccessToken> access = authorization.getAccessToken();
        if (access == null || !access.isActive()) {
            return deny(source, authorization.getPrincipalName(), targetClientId, HttpStatus.UNAUTHORIZED,
                    "invalid_token", "The subject token is not valid", "inactive token");
        }
        if (!source.getId().equals(authorization.getRegisteredClientId())) {
            return deny(source, authorization.getPrincipalName(), targetClientId, HttpStatus.FORBIDDEN, "access_denied",
                    "The subject token was not issued to this client", "token of another client");
        }
        AuthorizationGrantType grant = authorization.getAuthorizationGrantType();
        String subject = authorization.getPrincipalName();
        boolean signedInUser = (AuthorizationGrantType.AUTHORIZATION_CODE.equals(grant)
                || AppLoginGrant.TYPE.equals(grant))
                && subject != null && subject.startsWith(source.getClientId() + ":");
        if (!signedInUser) {
            // client_credentials tokens have no user; a token that came from a hand-off is not handed on again.
            return deny(source, subject, targetClientId, HttpStatus.FORBIDDEN, "access_denied",
                    "Only the token of a user signed in at this client can be handed off", "not a user token");
        }

        // 2. Both sides agreed. One answer for every reason, so the endpoint does not reveal which applications exist.
        RegisteredClient target = this.clients.findByClientId(targetClientId);
        boolean allowed = target != null && target.getAuthorizationGrantTypes().contains(HandoffGrant.TYPE)
                && this.handoffs.isAllowed(source.getClientId(), targetClientId);
        if (!allowed) {
            return deny(source, subject, targetClientId, HttpStatus.FORBIDDEN, "access_denied", NOT_ALLOWED,
                    "no agreed link");
        }

        // 3. Store the context and return the code.
        String code = newCode();
        Instant now = Instant.now();
        this.handoffs.insertCode(code, source.getClientId(), targetClientId, subject, rolesOf(access), context, now,
                now.plus(ttl), null, false, uses);
        this.audit.record("HANDOFF_ISSUED", source.getClientId(), subject, "SUCCESS", ip, "to " + targetClientId);
        return new Issued(code, ttl.toSeconds(), uses);
    }

    /** True when the client is registered to request hand-off codes on behalf of other clients. */
    public boolean isIssuer(RegisteredClient client) {
        return this.handoffs.isIssuer(client.getClientId());
    }

    /**
     * A hand-off requested by a trusted backend (the "issuer", for example the eKYC API) on behalf of a SOURCE client
     * (for example a partner) that called it with a client_credentials token. The issuer presents the source's token as
     * proof; this server checks it itself, so an issuer cannot invent a source. The person is named by the source
     * ("userRef"), and the roles must be a subset of the roles registered for that source ("handoffRoles").
     * The resulting principal is always "<source clientId>:<userRef>" and the code is marked as asserted.
     */
    public Issued issueOnBehalf(RegisteredClient issuer, String subjectToken, String targetClientId, String userRef,
            List<String> requestedRoles, String context, String ip) {
        return issueOnBehalf(issuer, subjectToken, targetClientId, userRef, requestedRoles, context, ip, null, null);
    }

    public Issued issueOnBehalf(RegisteredClient issuer, String subjectToken, String targetClientId, String userRef,
            List<String> requestedRoles, String context, String ip, Long expiresInSeconds, Integer maxUses) {
        Duration ttl = effectiveTtl(expiresInSeconds);
        int uses = effectiveMaxUses(maxUses);
        if (!StringUtils.hasText(subjectToken)) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request", "subjectToken is required");
        }
        if (targetClientId == null || !CLIENT_ID.matcher(targetClientId).matches()) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request", "targetClientId is invalid");
        }
        String reference = StringUtils.hasText(userRef) ? userRef : DEFAULT_USER_REF;
        if (!USER_REF.matcher(reference).matches()) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request",
                    "userRef must be 1-100 characters: letters, digits, '.', '_', '@', '=' or '-'");
        }
        if (requestedRoles != null && (requestedRoles.size() > MAX_ROLES
                || requestedRoles.stream().anyMatch((role) -> role == null || !ROLE.matcher(role).matches()))) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request",
                    "roles must be at most " + MAX_ROLES + " names of 1-50 letters, digits, '.', '_' or '-'");
        }
        if (context != null && (context.length() > this.maxContextLength || !CONTEXT.matcher(context).matches())) {
            throw new HandoffException(HttpStatus.BAD_REQUEST, "invalid_request",
                    "context must be printable text of at most " + this.maxContextLength + " characters");
        }

        // 1. The issuer may do this, and only for its own target.
        if (!this.handoffs.isIssuerFor(issuer.getClientId(), targetClientId)) {
            return deny(issuer, null, targetClientId, HttpStatus.FORBIDDEN, "access_denied", NOT_ALLOWED,
                    "caller is not an issuer for this target");
        }

        // 2. The source's pass: an active client_credentials token of a client other than the issuer.
        OAuth2Authorization authorization = this.authorizations.findByToken(subjectToken, OAuth2TokenType.ACCESS_TOKEN);
        if (authorization == null) {
            return deny(issuer, null, targetClientId, HttpStatus.UNAUTHORIZED, "invalid_token",
                    "The subject token is not valid", "unknown token");
        }
        OAuth2Authorization.Token<OAuth2AccessToken> access = authorization.getAccessToken();
        if (access == null || !access.isActive()) {
            return deny(issuer, authorization.getPrincipalName(), targetClientId, HttpStatus.UNAUTHORIZED,
                    "invalid_token", "The subject token is not valid", "inactive token");
        }
        RegisteredClient source = this.clients.findById(authorization.getRegisteredClientId());
        if (source == null || !AuthorizationGrantType.CLIENT_CREDENTIALS.equals(authorization.getAuthorizationGrantType())
                || !source.getClientId().equals(authorization.getPrincipalName())
                || source.getClientId().equals(issuer.getClientId())) {
            return deny(issuer, authorization.getPrincipalName(), targetClientId, HttpStatus.FORBIDDEN, "access_denied",
                    "The subject token must be a service token of another client", "not a source service token");
        }

        // 3. Both sides agreed (source lists the target, target accepts the source). One answer for every reason.
        RegisteredClient target = this.clients.findByClientId(targetClientId);
        boolean allowed = target != null && target.getAuthorizationGrantTypes().contains(HandoffGrant.TYPE)
                && this.handoffs.isAllowed(source.getClientId(), targetClientId);
        if (!allowed) {
            return deny(issuer, source.getClientId(), targetClientId, HttpStatus.FORBIDDEN, "access_denied",
                    NOT_ALLOWED, "no agreed link from " + source.getClientId());
        }

        // 4. Roles: the source's registered roles, or a subset of them. Nobody can ask for more.
        List<String> registered = this.handoffs.rolesOf(source.getClientId());
        List<String> roles = (requestedRoles == null || requestedRoles.isEmpty()) ? registered : requestedRoles;
        if (!registered.containsAll(roles)) {
            return deny(issuer, source.getClientId(), targetClientId, HttpStatus.FORBIDDEN, "access_denied",
                    "A requested role is not registered for this client", "role outside handoffRoles");
        }

        // 5. Rate limit per source, counted in the database so every node sees the same number.
        Instant now = Instant.now();
        if (this.handoffs.countIssuedSince(source.getClientId(), now.minusSeconds(60)) >= this.maxIssuesPerMinute) {
            this.audit.record("HANDOFF_DENIED", issuer.getClientId(), source.getClientId(), "FAILURE", ip,
                    "to " + targetClientId + ": rate limit");
            throw new HandoffException(HttpStatus.TOO_MANY_REQUESTS, "too_many_requests",
                    "Too many hand-offs for this client; try again in a minute");
        }

        // 6. Store the context and return the code.
        String subject = source.getClientId() + ":" + reference;
        String code = newCode();
        this.handoffs.insertCode(code, source.getClientId(), targetClientId, subject, roles, context, now,
                now.plus(ttl), issuer.getClientId(), true, uses);
        this.audit.record("HANDOFF_ISSUED_ON_BEHALF", issuer.getClientId(), subject, "SUCCESS", ip,
                "to " + targetClientId + " for " + source.getClientId());
        return new Issued(code, ttl.toSeconds(), uses);
    }

    private Issued deny(RegisteredClient source, String subject, String target, HttpStatus status, String error,
            String description, String reason) {
        this.audit.record("HANDOFF_DENIED", source.getClientId(), subject, "FAILURE", null,
                "to " + target + ": " + reason);
        throw new HandoffException(status, error, description);
    }

    /** The roles the source put in the user's token (they are the source directory's roles). */
    private static Collection<String> rolesOf(OAuth2Authorization.Token<OAuth2AccessToken> access) {
        List<String> roles = new ArrayList<>();
        Map<String, Object> claims = access.getClaims();
        if (claims != null && claims.get("roles") instanceof Collection<?> values) {
            for (Object value : values) {
                if (value != null) {
                    roles.add(value.toString());
                }
            }
        }
        return roles;
    }

    private static String newCode() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
