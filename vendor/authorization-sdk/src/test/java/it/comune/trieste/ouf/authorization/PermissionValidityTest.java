package it.comune.trieste.ouf.authorization;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import it.comune.trieste.ouf.authorization.AuthorizationPolicy.*;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PermissionValidityTest {
    private final ObjectMapper json = new ObjectMapper().registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    @Test void canonicalVectors() throws Exception {
        for (var vector : json.readTree(getClass().getResourceAsStream("/permission-validity-v1.json"))) {
            var canonical = vector.required("canonical").textValue();
            var bundle = json.readValue(canonical, PolicyBundle.class);
            assertEquals(canonical, json.writeValueAsString(bundle));
            assertEquals(vector.required("sha256").textValue(), HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(json.writeValueAsBytes(bundle))));
        }
    }

    @Test void samePolicyAfterNinetyDaysAndOneYearAndExplicitWithdrawal() throws Exception {
        var vectors = json.readTree(getClass().getResourceAsStream("/permission-validity-v1.json"));
        var human = new PrincipalContext("alice","tenant-a",PrincipalContext.ActorType.HUMAN,
                null,"ref","issuer","audience",Set.of("read"));
        var service = new PrincipalContext("svc","tenant-a",PrincipalContext.ActorType.SERVICE,
                "svc","ref","issuer","audience",Set.of("read"));
        for (var vector : vectors) {
            var bundle = json.readValue(vector.required("canonical").textValue(), PolicyBundle.class);
            var name = vector.required("name").textValue();
            for (int day : List.of(91,366)) {
                var at = bundle.publishedAt().plus(Duration.ofDays(day));
                var resource = new ResourceContext("source","new-" + day,"tenant-a","org-a",Map.of());
                for (var actor : List.of(human,service)) {
                    var before = AuthorizationPolicy.evaluateWithGrants(bundle,actor,resource,"read","READ",at);
                    assertEquals(name.equals("until-revoked") || name.equals("mixed") && actor == service,
                            before.decision().allowed());
                    var revoked = new PolicyBundle(bundle.bundleId(),bundle.version()+1,at,bundle.capabilities(),List.of());
                    assertFalse(AuthorizationPolicy.evaluate(revoked,actor,resource,"read","READ",at).allowed());
                }
            }
        }
    }

    @Test void onlyExactLiteralOrFiniteDate() throws Exception {
        var grant = json.createObjectNode().put("grantId","g").put("tenantId","t").put("subjectId","s")
                .put("capabilityId","read").put("validFrom","2026-01-01T00:00:00Z");
        assertThrows(JsonMappingException.class, () -> json.treeToValue(grant, Grant.class));
        for (String end : new String[]{null,""," UNTIL_REVOKED","forever","2026-01-01","2030-01-01T24:00:00Z",
                "2099-01-01T00:00:00Z","9999-12-31T23:59:59Z",Instant.MAX.toString()}) {
            grant.put("validUntil",end);
            assertThrows(JsonMappingException.class, () -> json.treeToValue(grant, Grant.class));
        }
        grant.put("validUntil",2000000000);
        assertThrows(JsonMappingException.class, () -> json.treeToValue(grant, Grant.class));
        grant.put("validUntil","2027-01-01T01:00:00+01:00");
        assertEquals(Instant.parse("2027-01-01T00:00:00Z"), json.treeToValue(grant, Grant.class).validUntil());
        grant.put("validUntil","UNTIL_REVOKED");
        assertEquals(PermissionValidity.UNTIL_REVOKED, json.treeToValue(grant, Grant.class).validUntil());
        grant.put("validFrom","UNTIL_REVOKED");
        assertThrows(JsonMappingException.class, () -> json.treeToValue(grant, Grant.class));
    }
}
