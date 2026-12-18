package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

@Entity
@Table(name = "cn_subject_security_state")
public class SubjectSecurityStateEntity {
    @EmbeddedId
    private SubjectSecurityStateId id;

    @Column(name = "account_status", length = 32, nullable = false)
    private String accountStatus;

    @Column(name = "state_version", nullable = false)
    private long stateVersion;

    @Column(name = "revocation_version", nullable = false)
    private long revocationVersion;

    @Column(name = "revoked_through_sec")
    private Long revokedThroughSec;

    @Column(name = "permanent_lockout", nullable = false)
    private boolean permanentLockout;

    @Column(name = "updated_at", nullable = false)
    private long updatedAt;

    public SubjectSecurityStateEntity() {}

    public SubjectSecurityStateEntity(SubjectSecurityStateId id) { this.id = id; }

    public SubjectSecurityStateId getId() { return id; }
    public String getAccountStatus() { return accountStatus; }
    public void setAccountStatus(String accountStatus) { this.accountStatus = accountStatus; }
    public long getStateVersion() { return stateVersion; }
    public void setStateVersion(long stateVersion) { this.stateVersion = stateVersion; }
    public long getRevocationVersion() { return revocationVersion; }
    public void setRevocationVersion(long revocationVersion) { this.revocationVersion = revocationVersion; }
    public Long getRevokedThroughSec() { return revokedThroughSec; }
    public void setRevokedThroughSec(Long revokedThroughSec) { this.revokedThroughSec = revokedThroughSec; }
    public boolean isPermanentLockout() { return permanentLockout; }
    public void setPermanentLockout(boolean permanentLockout) { this.permanentLockout = permanentLockout; }
    public long getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(long updatedAt) { this.updatedAt = updatedAt; }
}
