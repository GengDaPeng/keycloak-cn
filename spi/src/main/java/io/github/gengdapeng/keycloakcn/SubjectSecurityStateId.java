package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

@Embeddable
public class SubjectSecurityStateId implements Serializable {
    @Column(name = "realm_id", length = 36, nullable = false)
    private String realmId;

    @Column(name = "subject", length = 255, nullable = false)
    private String subject;

    public SubjectSecurityStateId() {}

    public SubjectSecurityStateId(String realmId, String subject) {
        this.realmId = realmId;
        this.subject = subject;
    }

    public String getRealmId() { return realmId; }
    public String getSubject() { return subject; }

    @Override
    public boolean equals(Object o) {
        return this == o || (o instanceof SubjectSecurityStateId other
                && Objects.equals(realmId, other.realmId)
                && Objects.equals(subject, other.subject));
    }

    @Override
    public int hashCode() { return Objects.hash(realmId, subject); }
}
