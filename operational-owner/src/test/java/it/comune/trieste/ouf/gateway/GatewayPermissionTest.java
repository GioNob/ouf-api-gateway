package it.comune.trieste.ouf.gateway;

import static org.junit.jupiter.api.Assertions.*;

import it.comune.trieste.ouf.authorization.LocalAuthorization;
import it.comune.trieste.ouf.authorization.PrincipalContext;
import it.comune.trieste.ouf.authorization.ResourceContext;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.*;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GatewayPermissionTest {
  private static final Clock CLOCK = Clock.fixed(Instant.parse("2028-01-01T00:00:00Z"), ZoneOffset.UTC);
  private static final Duration LIMIT = Duration.ofHours(24);
  private final LocalAuthorization engine = new LocalAuthorization(CLOCK, LIMIT);
  @TempDir Path temp;

  // Exercise the deployed JSON reader, including the bundle's content hash.
  private LocalAuthorization.BundleRefreshResult refresh(int version, String until) throws Exception {
    String grant = until == null ? "" : """
        {"grantId":"g","capabilityId":"ouf.gateway.operations.summary","tenantId":"tenant-a",
         "servicePrincipalId":"reader","validFrom":"2026-01-01T00:00:00Z","validUntil":"%s"}
        """.formatted(until);
    Path file = Files.writeString(temp.resolve("policy.json"), """
        {"bundleId":"gateway","version":%d,"publishedAt":"2026-01-01T00:00:00Z",
         "capabilities":[{"capabilityId":"ouf.gateway.operations.summary","operation":"READ",
           "requiredScope":"operations.status.read","allowedActors":["SERVICE"]}],
         "grants":[%s]}
        """.formatted(version, grant));
    String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
    return engine.refresh(new LocalAuthorization.BundleReference(file, "gateway", version, hash, 1));
  }

  private boolean allowed() {
    var reader = new PrincipalContext("reader", "tenant-a", PrincipalContext.ActorType.SERVICE,
        "reader", "ref", "issuer", "gateway", Set.of("operations.status.read"));
    var resource = new ResourceContext("capability", null, "tenant-a", null, Map.of());
    return engine.evaluate(reader, resource, "ouf.gateway.operations.summary", "READ").allowed();
  }

  @Test void removalTakesEffectOnTheNextReadWithoutAdvancingTime() throws Exception {
    assertTrue(refresh(1, "UNTIL_REVOKED").installed());
    assertTrue(allowed());
    assertTrue(refresh(2, null).installed());
    assertFalse(allowed());
    assertFalse(refresh(1, "UNTIL_REVOKED").installed());
    assertFalse(allowed());
  }

  @Test void temporaryGrantEndsAtTheExactInstant() throws Exception {
    assertTrue(refresh(1, "2028-01-01T01:00:01+01:00").installed());
    assertTrue(allowed());
    assertTrue(refresh(2, "2028-01-01T01:00:00+01:00").installed());
    assertFalse(allowed());
    assertTrue(refresh(3, "2027-12-31T23:59:59Z").installed());
    assertFalse(allowed());
  }

  @Test void unknownEndCannotInstallAPolicy() throws Exception {
    assertFalse(refresh(1, "FOREVER").installed());
    assertFalse(engine.health().ready());
    assertThrows(SecurityException.class, this::allowed);
  }

  @Test void unboundedGrantStillRequiresFreshEvidence() throws Exception {
    assertTrue(refresh(1, "UNTIL_REVOKED").installed());
    var snapshot = engine.currentSnapshot();
    new LocalAuthorization(Clock.offset(CLOCK, LIMIT.minusNanos(1)), LIMIT).requireFresh(snapshot);
    var atLimit = new LocalAuthorization(Clock.offset(CLOCK, LIMIT), LIMIT);
    assertThrows(SecurityException.class, () -> atLimit.requireFresh(snapshot));
    assertThrows(IllegalArgumentException.class, () -> new LocalAuthorization(CLOCK, LIMIT.plusNanos(1)));
  }
}
