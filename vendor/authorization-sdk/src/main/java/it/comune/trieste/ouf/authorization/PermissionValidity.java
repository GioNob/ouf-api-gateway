package it.comune.trieste.ouf.authorization;

import com.fasterxml.jackson.annotation.JacksonAnnotationsInside;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.core.*;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.annotation.*;
import java.io.IOException;
import java.lang.annotation.*;
import java.time.*;
import java.util.regex.Pattern;

/** D-244. Only the permission end can be unbounded. Never persist the internal value as a timestamp. */
public final class PermissionValidity {
    private PermissionValidity() {}
    public static final Instant UNTIL_REVOKED = Instant.MAX;
    private static final String LITERAL = "UNTIL_REVOKED";
    private static final Instant RESERVED = Instant.parse("2099-01-01T00:00:00Z");
    private static final Pattern DATE = Pattern.compile(
            "[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?([Zz]|[+-][0-9]{2}:[0-9]{2})");

    public static boolean valid(Instant start, Instant end) {
        return start != null && end != null && start.isBefore(end) && start.isBefore(RESERVED)
                && (end.equals(UNTIL_REVOKED) || end.isBefore(RESERVED));
    }

    @Retention(RetentionPolicy.RUNTIME)
    @JacksonAnnotationsInside
    @JsonFormat(shape = JsonFormat.Shape.STRING)
    @JsonDeserialize(using = StartReader.class)
    public @interface Start {}

    @Retention(RetentionPolicy.RUNTIME)
    @JacksonAnnotationsInside
    @JsonSerialize(using = EndWriter.class)
    @JsonDeserialize(using = EndReader.class)
    public @interface End {}

    public static class StartReader extends JsonDeserializer<Instant> {
        @Override public Instant deserialize(JsonParser input, DeserializationContext context) throws IOException {
            if (input.hasToken(JsonToken.VALUE_STRING) && DATE.matcher(input.getText()).matches()) {
                try {
                    return OffsetDateTime.parse(input.getText()).toInstant();
                } catch (DateTimeException invalid) {
                    // Same error for impossible calendar dates and malformed input.
                }
            }
            throw JsonMappingException.from(input, "Expected an RFC 3339 instant");
        }
    }

    public static final class EndReader extends StartReader {
        @Override public Instant deserialize(JsonParser input, DeserializationContext context) throws IOException {
            if (input.hasToken(JsonToken.VALUE_STRING) && LITERAL.equals(input.getText())) return UNTIL_REVOKED;
            return super.deserialize(input, context);
        }
    }

    public static final class EndWriter extends JsonSerializer<Instant> {
        @Override public void serialize(Instant value, JsonGenerator output, SerializerProvider provider) throws IOException {
            output.writeString(UNTIL_REVOKED.equals(value) ? LITERAL : value.toString());
        }
    }
}
