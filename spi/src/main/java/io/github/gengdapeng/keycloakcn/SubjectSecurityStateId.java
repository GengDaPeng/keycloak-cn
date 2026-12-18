package io.github.gengdapeng.keycloakcn;

import java.io.Serializable;
import java.util.Objects;

public class SubjectSecurityStateId implements Serializable {
    private static final long serialVersionUID = 1L;

    private String realmId;
    private String subject;

    public SubjectSecurityStateId() {}

    public SubjectSecurityStateId(String realmId, String subject) {
        this.realmId = realmId;
        this.subject = subject;
    }

    public String getRealmId() {
        return realmId;
    }

    public void setRealmId(String realmId) {
        this.realmId = realmId;
    }

    public String getSubject() {
        return subject;
    }

    public void setSubject(String subject) {
        this.subject = subject;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof SubjectSecurityStateId other)) return false;
        return Objects.equals(realmId, other.realmId) && Objects.equals(subject, other.subject);
    }

    @Override
    public int hashCode() {
        return Objects.hash(realmId, subject);
    }
}
