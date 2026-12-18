package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;

@Entity
@Table(name = "cn_subject_security_state")
@IdClass(SubjectSecurityStateId.class)
public class SubjectSecurityStateEntity {
    @Id
    @Column(name = "realm_id", length = 36, nullable = false)
    private String realmId;

    @Id
    @Column(name = "subject", length = 255, nullable = false)
    private String subject;

    @Column(name = "account_status", length = 32, nullable = false)
    private String accountStatus;

    @Column(name = "state_version", nullable = false)
    private long stateVersion;

    @Column(name = "revocation_version", nullable = false)
    private long revocationVersion;

    @Column(name = "revoked_through_sec")
    private Long revokedThroughSec;

    @Column(name = "updated_at", nullable = false)
    private long updatedAt;

    public SubjectSecurityStateEntity() {}

    public String getRealmId() { return realmId; }
    public void setRealmId(String realmId) { this.realmId = realmId; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getAccountStatus() { return accountStatus; }
    public void setAccountStatus(String accountStatus) { this.accountStatus = accountStatus; }
    public long getStateVersion() { return stateVersion; }
    public void setStateVersion(long stateVersion) { this.stateVersion = stateVersion; }
    public long getRevocationVersion() { return revocationVersion; }
    public void setRevocationVersion(long revocationVersion) { this.revocationVersion = revocationVersion; }
    public Long getRevokedThroughSec() { return revokedThroughSec; }
    public void setRevokedThroughSec(Long revokedThroughSec) { this.revokedThroughSec = revokedThroughSec; }
    public long getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(long updatedAt) { this.updatedAt = updatedAt; }
}
