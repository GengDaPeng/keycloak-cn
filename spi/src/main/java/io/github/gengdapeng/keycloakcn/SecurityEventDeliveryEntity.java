package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "cn_security_event_delivery")
public class SecurityEventDeliveryEntity {
    @Id
    @Column(name = "delivery_id", length = 64, nullable = false)
    private String deliveryId;

    @Column(name = "event_id", length = 64, nullable = false)
    private String eventId;

    @Column(name = "target_id", length = 64, nullable = false)
    private String targetId;

    @Column(name = "endpoint_url", length = 512, nullable = false)
    private String endpointUrl;

    @Column(name = "audience_origin", length = 256, nullable = false)
    private String audienceOrigin;

    @Column(name = "status", length = 32, nullable = false)
    private String status;

    @Column(name = "attempt_count", nullable = false)
    private int attemptCount;

    @Column(name = "next_attempt_at", nullable = false)
    private long nextAttemptAt;

    @Column(name = "last_http_status")
    private Integer lastHttpStatus;

    @Column(name = "last_error_code", length = 128)
    private String lastErrorCode;

    @Column(name = "locked_until")
    private Long lockedUntil;

    @Column(name = "delivered_at")
    private Long deliveredAt;

    @Column(name = "receiver_audit_ref", length = 128)
    private String receiverAuditRef;

    @Column(name = "created_at", nullable = false)
    private long createdAt;

    @Column(name = "updated_at", nullable = false)
    private long updatedAt;

    public SecurityEventDeliveryEntity() {}

    public String getDeliveryId() { return deliveryId; }
    public void setDeliveryId(String deliveryId) { this.deliveryId = deliveryId; }
    public String getEventId() { return eventId; }
    public void setEventId(String eventId) { this.eventId = eventId; }
    public String getTargetId() { return targetId; }
    public void setTargetId(String targetId) { this.targetId = targetId; }
    public String getEndpointUrl() { return endpointUrl; }
    public void setEndpointUrl(String endpointUrl) { this.endpointUrl = endpointUrl; }
    public String getAudienceOrigin() { return audienceOrigin; }
    public void setAudienceOrigin(String audienceOrigin) { this.audienceOrigin = audienceOrigin; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public int getAttemptCount() { return attemptCount; }
    public void setAttemptCount(int attemptCount) { this.attemptCount = attemptCount; }
    public long getNextAttemptAt() { return nextAttemptAt; }
    public void setNextAttemptAt(long nextAttemptAt) { this.nextAttemptAt = nextAttemptAt; }
    public Integer getLastHttpStatus() { return lastHttpStatus; }
    public void setLastHttpStatus(Integer lastHttpStatus) { this.lastHttpStatus = lastHttpStatus; }
    public String getLastErrorCode() { return lastErrorCode; }
    public void setLastErrorCode(String lastErrorCode) { this.lastErrorCode = lastErrorCode; }
    public Long getLockedUntil() { return lockedUntil; }
    public void setLockedUntil(Long lockedUntil) { this.lockedUntil = lockedUntil; }
    public Long getDeliveredAt() { return deliveredAt; }
    public void setDeliveredAt(Long deliveredAt) { this.deliveredAt = deliveredAt; }
    public String getReceiverAuditRef() { return receiverAuditRef; }
    public void setReceiverAuditRef(String receiverAuditRef) { this.receiverAuditRef = receiverAuditRef; }
    public long getCreatedAt() { return createdAt; }
    public void setCreatedAt(long createdAt) { this.createdAt = createdAt; }
    public long getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(long updatedAt) { this.updatedAt = updatedAt; }
}
