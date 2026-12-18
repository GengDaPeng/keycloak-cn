package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "cn_security_event_outbox")
public class SecurityEventOutboxEntity {
    @Id
    @Column(name = "event_id", length = 64, nullable = false)
    private String eventId;

    @Column(name = "realm_id", length = 36, nullable = false)
    private String realmId;

    @Column(name = "source_ref", length = 256, nullable = false)
    private String sourceRef;

    @Column(name = "issuer", length = 512, nullable = false)
    private String issuer;

    @Column(name = "subject", length = 255, nullable = false)
    private String subject;

    @Column(name = "event_type", length = 64, nullable = false)
    private String eventType;

    @Column(name = "occurred_at_sec", nullable = false)
    private long occurredAtSec;

    @Column(name = "account_status", length = 32, nullable = false)
    private String accountStatus;

    @Column(name = "state_version", nullable = false)
    private long stateVersion;

    @Column(name = "revocation_version", nullable = false)
    private long revocationVersion;

    @Column(name = "revoked_through_sec")
    private Long revokedThroughSec;

    @Column(name = "operation_key", length = 128)
    private String operationKey;

    @Column(name = "created_at", nullable = false)
    private long createdAt;

    public SecurityEventOutboxEntity() {}

    public String getEventId() { return eventId; }
    public void setEventId(String eventId) { this.eventId = eventId; }
    public String getRealmId() { return realmId; }
    public void setRealmId(String realmId) { this.realmId = realmId; }
    public String getSourceRef() { return sourceRef; }
    public void setSourceRef(String sourceRef) { this.sourceRef = sourceRef; }
    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }
    public long getOccurredAtSec() { return occurredAtSec; }
    public void setOccurredAtSec(long occurredAtSec) { this.occurredAtSec = occurredAtSec; }
    public String getAccountStatus() { return accountStatus; }
    public void setAccountStatus(String accountStatus) { this.accountStatus = accountStatus; }
    public long getStateVersion() { return stateVersion; }
    public void setStateVersion(long stateVersion) { this.stateVersion = stateVersion; }
    public long getRevocationVersion() { return revocationVersion; }
    public void setRevocationVersion(long revocationVersion) { this.revocationVersion = revocationVersion; }
    public Long getRevokedThroughSec() { return revokedThroughSec; }
    public void setRevokedThroughSec(Long revokedThroughSec) { this.revokedThroughSec = revokedThroughSec; }
    public String getOperationKey() { return operationKey; }
    public void setOperationKey(String operationKey) { this.operationKey = operationKey; }
    public long getCreatedAt() { return createdAt; }
    public void setCreatedAt(long createdAt) { this.createdAt = createdAt; }
}
