package com.example.authserver.handoff;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/** Hand-off links between applications and the one-time hand-off codes. */
@Repository
public class HandoffRepository {

    private static final int MAX_ROLES_LENGTH = 1000;

    /** What a successful redeem returns. */
    public record Redeemed(String sourceClientId, String subject, List<String> roles, String context,
            boolean asserted) {
    }

    private final JdbcClient jdbc;

    public HandoffRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    // ---------------------------------------------------------------- links

    /** Replaces the list of applications this source may send users to. */
    @Transactional
    public void replaceTargets(String sourceClientId, Collection<String> targets) {
        this.jdbc.sql("DELETE FROM client_handoff_target WHERE source_client_id = :c").param("c", sourceClientId).update();
        for (String target : new LinkedHashSet<>(targets)) {
            this.jdbc.sql("INSERT INTO client_handoff_target (source_client_id, target_client_id) VALUES (:s, :t)")
                .param("s", sourceClientId)
                .param("t", target)
                .update();
        }
    }

    /** Replaces the list of applications whose users this target accepts. */
    @Transactional
    public void replaceAccepts(String targetClientId, Collection<String> sources) {
        this.jdbc.sql("DELETE FROM client_handoff_accept WHERE target_client_id = :c").param("c", targetClientId).update();
        for (String source : new LinkedHashSet<>(sources)) {
            this.jdbc.sql("INSERT INTO client_handoff_accept (target_client_id, source_client_id) VALUES (:t, :s)")
                .param("t", targetClientId)
                .param("s", source)
                .update();
        }
    }

    public List<String> targetsOf(String sourceClientId) {
        return this.jdbc
            .sql("SELECT target_client_id FROM client_handoff_target WHERE source_client_id = :c ORDER BY target_client_id")
            .param("c", sourceClientId)
            .query(String.class)
            .list();
    }

    public List<String> acceptsOf(String targetClientId) {
        return this.jdbc
            .sql("SELECT source_client_id FROM client_handoff_accept WHERE target_client_id = :c ORDER BY source_client_id")
            .param("c", targetClientId)
            .query(String.class)
            .list();
    }

    /** True only when the source lists the target AND the target accepts the source. */
    public boolean isAllowed(String sourceClientId, String targetClientId) {
        Integer count = this.jdbc.sql("""
                SELECT COUNT(*) FROM client_handoff_target t
                JOIN client_handoff_accept a
                  ON a.target_client_id = t.target_client_id AND a.source_client_id = t.source_client_id
                WHERE t.source_client_id = :s AND t.target_client_id = :t
                """)
            .param("s", sourceClientId)
            .param("t", targetClientId)
            .query(Integer.class)
            .single();
        return count != null && count > 0;
    }

    // ------------------------------------------------- roles and issuers (hand-off on behalf of a client)

    /** Replaces the roles this source client may give to the users it hands off. */
    @Transactional
    public void replaceRoles(String sourceClientId, Collection<String> roles) {
        this.jdbc.sql("DELETE FROM client_handoff_role WHERE source_client_id = :c").param("c", sourceClientId).update();
        for (String role : new LinkedHashSet<>(roles)) {
            this.jdbc.sql("INSERT INTO client_handoff_role (source_client_id, role_name) VALUES (:s, :r)")
                .param("s", sourceClientId)
                .param("r", role)
                .update();
        }
    }

    public List<String> rolesOf(String sourceClientId) {
        return this.jdbc
            .sql("SELECT role_name FROM client_handoff_role WHERE source_client_id = :c ORDER BY role_name")
            .param("c", sourceClientId)
            .query(String.class)
            .list();
    }

    /** Replaces the targets this client may request hand-off codes for, on behalf of other clients. */
    @Transactional
    public void replaceIssuerTargets(String issuerClientId, Collection<String> targets) {
        this.jdbc.sql("DELETE FROM client_handoff_issuer WHERE issuer_client_id = :c")
            .param("c", issuerClientId)
            .update();
        for (String target : new LinkedHashSet<>(targets)) {
            this.jdbc.sql("INSERT INTO client_handoff_issuer (issuer_client_id, target_client_id) VALUES (:i, :t)")
                .param("i", issuerClientId)
                .param("t", target)
                .update();
        }
    }

    public List<String> issuerTargetsOf(String issuerClientId) {
        return this.jdbc
            .sql("SELECT target_client_id FROM client_handoff_issuer WHERE issuer_client_id = :c ORDER BY target_client_id")
            .param("c", issuerClientId)
            .query(String.class)
            .list();
    }

    /** True when this client is registered as a hand-off issuer for anything at all. */
    public boolean isIssuer(String clientId) {
        Integer count = this.jdbc.sql("SELECT COUNT(*) FROM client_handoff_issuer WHERE issuer_client_id = :c")
            .param("c", clientId)
            .query(Integer.class)
            .single();
        return count != null && count > 0;
    }

    public boolean isIssuerFor(String issuerClientId, String targetClientId) {
        Integer count = this.jdbc.sql("""
                SELECT COUNT(*) FROM client_handoff_issuer WHERE issuer_client_id = :i AND target_client_id = :t
                """)
            .param("i", issuerClientId)
            .param("t", targetClientId)
            .query(Integer.class)
            .single();
        return count != null && count > 0;
    }

    /** Codes issued for this source since the given moment (the rate limit, shared by all nodes). */
    public int countIssuedSince(String sourceClientId, Instant since) {
        Integer count = this.jdbc.sql("""
                SELECT COUNT(*) FROM handoff_code WHERE source_client_id = :s AND created_at > :since
                """)
            .param("s", sourceClientId)
            .param("since", Timestamp.from(since))
            .query(Integer.class)
            .single();
        return (count == null) ? 0 : count;
    }

    // ---------------------------------------------------------------- codes

    public void insertCode(String code, String sourceClientId, String targetClientId, String subject,
            Collection<String> roles, String context, Instant now, Instant expiresAt) {
        insertCode(code, sourceClientId, targetClientId, subject, roles, context, now, expiresAt, null, false, 1);
    }

    /** issuedBy and asserted are set when a trusted backend requested the code on behalf of the source client. */
    public void insertCode(String code, String sourceClientId, String targetClientId, String subject,
            Collection<String> roles, String context, Instant now, Instant expiresAt, String issuedBy,
            boolean asserted) {
        insertCode(code, sourceClientId, targetClientId, subject, roles, context, now, expiresAt, issuedBy, asserted, 1);
    }

    /** maxUses: how many times the code may be redeemed within its lifetime (1 = one-time code). */
    public void insertCode(String code, String sourceClientId, String targetClientId, String subject,
            Collection<String> roles, String context, Instant now, Instant expiresAt, String issuedBy,
            boolean asserted, int maxUses) {
        this.jdbc.sql("""
                INSERT INTO handoff_code
                    (code_hash, source_client_id, target_client_id, subject, roles, context_value, created_at, expires_at,
                     issued_by, asserted, max_uses, use_count)
                VALUES (:h, :s, :t, :subject, :roles, :ctx, :created, :expires, :issuedBy, :asserted, :maxUses, 0)
                """)
            .param("h", hash(code))
            .param("s", sourceClientId)
            .param("t", targetClientId)
            .param("subject", subject)
            .param("roles", joinRoles(roles))
            .param("ctx", StringUtils.hasText(context) ? context : null)
            .param("created", Timestamp.from(now))
            .param("expires", Timestamp.from(expiresAt))
            .param("issuedBy", StringUtils.hasText(issuedBy) ? issuedBy : null)
            .param("asserted", asserted ? 1 : 0)
            .param("maxUses", Math.max(1, Math.min(maxUses, 10)))
            .update();
    }

    /**
     * Uses a code: it must exist, belong to this target, be unexpired and have uses left. The update is conditional, so
     * two callers can never share the last use. The stored context and roles are wiped when the last allowed use is
     * taken (for the default of one use, straight away) and in any case when the expired row is deleted.
     */
    @Transactional
    public Optional<Redeemed> consume(String code, String targetClientId, Instant now) {
        String hash = hash(code);
        int updated = this.jdbc.sql("""
                UPDATE handoff_code SET used_at = :now, use_count = use_count + 1
                WHERE code_hash = :h AND target_client_id = :t AND use_count < max_uses AND expires_at > :now
                """)
            .param("now", Timestamp.from(now))
            .param("h", hash)
            .param("t", targetClientId)
            .update();
        if (updated != 1) {
            return Optional.empty();
        }
        Redeemed redeemed = this.jdbc
            .sql("SELECT source_client_id, subject, roles, context_value, asserted FROM handoff_code WHERE code_hash = :h")
            .param("h", hash)
            .query((rs, rowNum) -> new Redeemed(rs.getString(1), rs.getString(2), splitRoles(rs.getString(3)),
                    rs.getString(4), rs.getInt(5) == 1))
            .single();
        this.jdbc.sql("UPDATE handoff_code SET context_value = NULL, roles = NULL WHERE code_hash = :h AND use_count >= max_uses")
            .param("h", hash)
            .update();
        return Optional.of(redeemed);
    }

    public int deleteExpired(Instant cutoff) {
        return this.jdbc.sql("DELETE FROM handoff_code WHERE expires_at < :cutoff")
            .param("cutoff", Timestamp.from(cutoff))
            .update();
    }

    // ---------------------------------------------------------------- helpers

    static String hash(String code) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(code.getBytes(StandardCharsets.UTF_8)));
        }
        catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available", ex);
        }
    }

    /** Roles are comma separated; a role containing a comma is skipped, and the list is cut to fit the column. */
    private static String joinRoles(Collection<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return null;                                // Oracle stores '' as NULL anyway
        }
        StringBuilder joined = new StringBuilder();
        for (String role : roles) {
            if (!StringUtils.hasText(role) || role.contains(",")) {
                continue;
            }
            int extra = role.length() + (joined.isEmpty() ? 0 : 1);
            if (joined.length() + extra > MAX_ROLES_LENGTH) {
                break;
            }
            if (!joined.isEmpty()) {
                joined.append(',');
            }
            joined.append(role);
        }
        return joined.isEmpty() ? null : joined.toString();
    }

    private static List<String> splitRoles(String value) {
        List<String> roles = new ArrayList<>();
        if (StringUtils.hasText(value)) {
            for (String role : value.split(",")) {
                if (!role.isBlank()) {
                    roles.add(role);
                }
            }
        }
        return roles;
    }
}
