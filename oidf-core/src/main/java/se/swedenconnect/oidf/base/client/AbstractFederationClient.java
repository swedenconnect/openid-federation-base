/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.oidf.base.client;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * Base class for {@link FederationClient} implementations, holding all logic except the HTTP calls.
 * <p>
 * The class builds the request URLs, sends the requests through {@link #get(URI)} and {@link #postForm(URI, String)},
 * and parses the responses into the statement types. Failures are reported as a {@link FederationFetchException}
 * with a {@link FetchError}:
 * </p>
 * <ul>
 * <li>{@link FetchError.Type#HTTP_STATUS} for a status other than 200, with the {@code error} and
 * {@code error_description} of an error response (OpenID Federation 1.0, Section 8.9) in the message,</li>
 * <li>{@link FetchError.Type#TIMEOUT} and {@link FetchError.Type#CONNECTION_ERROR} for an {@link IOException} from
 * the HTTP call,</li>
 * <li>{@link FetchError.Type#INVALID_RESPONSE} for an empty response, a statement that cannot be parsed or has the
 * wrong {@code typ}, a listing that is not a JSON array of entity identifiers, or an Entity Configuration of another
 * entity.</li>
 * </ul>
 * <p>
 * A response with another {@code Content-Type} than the one given by the specification is used anyway, and a warning
 * is logged.
 * </p>
 *
 * @author Martin Lindström
 */
public abstract class AbstractFederationClient implements FederationClient {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(AbstractFederationClient.class);

  /** The path of the Entity Configuration under the entity identifier. */
  public static final String WELL_KNOWN_PATH = "/.well-known/openid-federation";

  /** The prefix of an {@code ec_location} data URL. */
  private static final String DATA_URL_PREFIX = "data:application/entity-statement+jwt,";

  /** The content type of Entity Statements. */
  private static final String ENTITY_STATEMENT_CONTENT_TYPE = "application/entity-statement+jwt";

  /** The content type of trust marks. */
  private static final String TRUST_MARK_CONTENT_TYPE = "application/trust-mark+jwt";

  /** The content type of trust mark status responses. */
  private static final String TRUST_MARK_STATUS_CONTENT_TYPE = "application/trust-mark-status-response+jwt";

  /** The content type of resolve responses. */
  private static final String RESOLVE_RESPONSE_CONTENT_TYPE = "application/resolve-response+jwt";

  /** The content type of listings. */
  private static final String JSON_CONTENT_TYPE = "application/json";

  /**
   * The response of an HTTP call.
   *
   * @param status the HTTP status code
   * @param contentType the {@code Content-Type} header, or {@code null} if there is none
   * @param body the response body, or {@code null} if there is none
   */
  public record HttpResult(int status, @Nullable String contentType, @Nullable String body) {
  }

  /**
   * Parses a response body.
   *
   * @param <T> the type of the result
   */
  @FunctionalInterface
  private interface BodyParser<T> {

    /**
     * Parses the body.
     *
     * @param body the body
     * @return the result
     * @throws FederationValidationException if the body is not valid
     */
    @NonNull T parse(@NonNull String body) throws FederationValidationException;
  }

  /**
   * Sends a GET request.
   *
   * @param uri the URL, with any query parameters
   * @return the response
   * @throws IOException if the request fails; a timeout is told by a {@link HttpTimeoutException} or
   *     {@link SocketTimeoutException}, also as a cause
   */
  protected abstract @NonNull HttpResult get(final @NonNull URI uri) throws IOException;

  /**
   * Sends a POST request with a body of the type {@code application/x-www-form-urlencoded}. The form is already
   * encoded, and is sent as it is.
   *
   * @param uri the URL
   * @param encodedForm the form parameters, encoded as {@code application/x-www-form-urlencoded}
   * @return the response
   * @throws IOException if the request fails; a timeout is told by a {@link HttpTimeoutException} or
   *     {@link SocketTimeoutException}, also as a cause
   */
  protected abstract @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm)
      throws IOException;

  /**
   * Encodes form parameters and sends them with {@link #postForm(URI, String)}.
   *
   * @param uri the URL
   * @param parameters the form parameters
   * @return the response
   * @throws IOException if the request fails
   */
  private @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull RequestParameters parameters)
      throws IOException {
    return this.postForm(uri, parameters.encode());
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId,
      final @Nullable String ecLocation) throws FederationFetchException {
    checkEntityId(entityId, "entityId");
    final EntityConfigurationJwt entityConfiguration;
    if (ecLocation == null) {
      final URI uri = wellKnownUri(entityId);
      entityConfiguration = this.parse(uri, this.call(uri, () -> this.get(uri), ENTITY_STATEMENT_CONTENT_TYPE),
          EntityConfigurationJwt::parse);
    }
    else if (ecLocation.regionMatches(true, 0, DATA_URL_PREFIX, 0, DATA_URL_PREFIX.length())) {
      log.debug("Reading the Entity Configuration of '{}' from an ec_location data URL", entityId);
      entityConfiguration = this.parse("ec_location data URL", ecLocation.substring(DATA_URL_PREFIX.length()),
          EntityConfigurationJwt::parse);
    }
    else {
      final URI uri = ecLocationUri(ecLocation);
      entityConfiguration = this.parse(uri, this.call(uri, () -> this.get(uri), ENTITY_STATEMENT_CONTENT_TYPE),
          EntityConfigurationJwt::parse);
    }
    if (!entityId.equals(entityConfiguration.getIssuer()) || !entityId.equals(entityConfiguration.getSubject())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected the Entity Configuration of %s but got one with iss %s and sub %s"
              .formatted(entityId, entityConfiguration.getIssuer(), entityConfiguration.getSubject())));
    }
    return entityConfiguration;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SubordinateStatementJwt fetch(final @NonNull URI endpoint, final @NonNull EntityID subject)
      throws FederationFetchException {
    checkEntityId(subject, "subject");
    final URI uri = withQuery(endpoint, new RequestParameters().add("sub", subject.getValue()));
    return this.parse(uri, this.call(uri, () -> this.get(uri), ENTITY_STATEMENT_CONTENT_TYPE),
        SubordinateStatementJwt::parse);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    Objects.requireNonNull(filter, "filter must not be null");
    final RequestParameters parameters = new RequestParameters();
    for (final EntityType entityType : filter.entityTypes()) {
      parameters.add("entity_type", entityType.getValue());
    }
    if (filter.trustMarked() != null) {
      parameters.add("trust_marked", filter.trustMarked().toString());
    }
    if (filter.trustMarkType() != null) {
      parameters.add("trust_mark_type", filter.trustMarkType());
    }
    if (filter.intermediate() != null) {
      parameters.add("intermediate", filter.intermediate().toString());
    }
    final URI uri = withQuery(endpoint, parameters);
    return this.parse(uri, this.call(uri, () -> this.get(uri), JSON_CONTENT_TYPE), EntityIdentifierUtils::parseList);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    checkEntityId(subject, "subject");
    final URI uri = withQuery(endpoint,
        new RequestParameters().add("trust_mark_type", trustMarkType).add("sub", subject.getValue()));
    return this.parse(uri, this.call(uri, () -> this.get(uri), TRUST_MARK_CONTENT_TYPE), TrustMarkJwt::parse);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @Nullable EntityID subject) throws FederationFetchException {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    final RequestParameters parameters = new RequestParameters().add("trust_mark_type", trustMarkType);
    if (subject != null) {
      checkEntityId(subject, "subject");
      parameters.add("sub", subject.getValue());
    }
    final URI uri = withQuery(endpoint, parameters);
    return this.parse(uri, this.call(uri, () -> this.get(uri), JSON_CONTENT_TYPE), EntityIdentifierUtils::parseList);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    Objects.requireNonNull(trustMark, "trustMark must not be null");
    final URI uri = checkEndpoint(endpoint);
    final RequestParameters form = new RequestParameters().add("trust_mark", trustMark.serialize());
    return this.parse(uri, this.call(uri, () -> this.postForm(uri, form), TRUST_MARK_STATUS_CONTENT_TYPE),
        TrustMarkStatusResponseJwt::parse);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
      throws FederationFetchException {
    checkEntityId(subject, "subject");
    if (Objects.requireNonNull(trustAnchors, "trustAnchors must not be null").isEmpty()) {
      throw new IllegalArgumentException("At least one Trust Anchor is required");
    }
    final RequestParameters parameters = new RequestParameters().add("sub", subject.getValue());
    for (final EntityID trustAnchor : trustAnchors) {
      checkEntityId(trustAnchor, "trustAnchors");
      parameters.add("trust_anchor", trustAnchor.getValue());
    }
    for (final EntityType entityType : Objects.requireNonNull(entityTypes, "entityTypes must not be null")) {
      parameters.add("entity_type", entityType.getValue());
    }
    final URI uri = withQuery(endpoint, parameters);
    return this.parse(uri, this.call(uri, () -> this.get(uri), RESOLVE_RESPONSE_CONTENT_TYPE),
        ResolveResponseJwt::parse);
  }

  /**
   * Gives the URL of the Entity Configuration of an entity: the entity identifier without a trailing {@code /}, plus
   * {@value #WELL_KNOWN_PATH} (OpenID Federation 1.0, Section 9).
   *
   * @param entityId the entity identifier
   * @return the URL
   */
  public static @NonNull URI wellKnownUri(final @NonNull EntityID entityId) {
    final String value = entityId.getValue();
    return URI.create((value.endsWith("/") ? value.substring(0, value.length() - 1) : value) + WELL_KNOWN_PATH);
  }

  /**
   * An HTTP call.
   */
  @FunctionalInterface
  private interface HttpCall {

    /**
     * Makes the call.
     *
     * @return the response
     * @throws IOException if the call fails
     */
    @NonNull HttpResult call() throws IOException;
  }

  /**
   * Makes an HTTP call and gives the body of a successful response.
   *
   * @param uri the URL, for messages
   * @param call the call
   * @param contentType the content type that the specification gives for the response
   * @return the body
   * @throws FederationFetchException if the call fails, the status is not 200 or the body is empty
   */
  private @NonNull String call(final @NonNull URI uri, final @NonNull HttpCall call, final @NonNull String contentType)
      throws FederationFetchException {
    log.debug("Calling {}", uri);
    final HttpResult result;
    try {
      result = call.call();
    }
    catch (final IOException e) {
      final String message = "Request to %s failed: %s".formatted(uri, e.getMessage());
      throw new FederationFetchException(
          isTimeout(e) ? FetchError.timeout(message) : FetchError.connectionError(message), e);
    }
    if (result.status() != 200) {
      throw new FederationFetchException(FetchError.httpStatus(result.status(), errorMessage(uri, result)));
    }
    if (!isMediaType(result.contentType(), contentType)) {
      log.warn("Response from {} has Content-Type {}, expected {}", uri, result.contentType(), contentType);
    }
    if (result.body() == null || result.body().isBlank()) {
      throw new FederationFetchException(FetchError.invalidResponse("Empty response from %s".formatted(uri)));
    }
    return result.body();
  }

  /**
   * Parses a response body.
   *
   * @param <T> the type of the result
   * @param source where the body came from, for messages
   * @param body the body
   * @param parser the parser
   * @return the result
   * @throws FederationFetchException if the body is not valid
   */
  private <T> @NonNull T parse(final @NonNull Object source, final @NonNull String body,
      final @NonNull BodyParser<T> parser) throws FederationFetchException {
    try {
      return parser.parse(body.strip());
    }
    catch (final FederationValidationException e) {
      throw new FederationFetchException(
          FetchError.invalidResponse("Invalid response from %s: %s".formatted(source, e.getMessage())), e);
    }
  }

  /**
   * Gives the message for an error response: the {@code error} and {@code error_description} of a JSON error
   * response, or the status.
   *
   * @param uri the URL
   * @param result the response
   * @return the message
   */
  private static @NonNull String errorMessage(final @NonNull URI uri, final @NonNull HttpResult result) {
    if (result.body() != null) {
      try {
        final Map<String, Object> error = JSONObjectUtils.parse(result.body());
        if (error.get("error") instanceof final String code) {
          return error.get("error_description") instanceof final String description
              ? "%s from %s: %s".formatted(code, uri, description)
              : "%s from %s".formatted(code, uri);
        }
      }
      catch (final ParseException e) {
        // Not a JSON error response
      }
    }
    return "HTTP status %d from %s".formatted(result.status(), uri);
  }

  /**
   * Tells whether an exception, or one of its causes, is a timeout.
   *
   * @param e the exception
   * @return whether it is a timeout
   */
  private static boolean isTimeout(final @NonNull Throwable e) {
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t instanceof HttpTimeoutException || t instanceof SocketTimeoutException) {
        return true;
      }
    }
    return false;
  }

  /**
   * Tells whether a {@code Content-Type} header has the given media type.
   *
   * @param contentType the header, or {@code null}
   * @param mediaType the media type
   * @return whether the media type matches, ignoring case and parameters
   */
  private static boolean isMediaType(final @Nullable String contentType, final @NonNull String mediaType) {
    if (contentType == null) {
      return false;
    }
    final int separator = contentType.indexOf(';');
    return (separator >= 0 ? contentType.substring(0, separator) : contentType).strip().equalsIgnoreCase(mediaType);
  }

  /**
   * Checks an entity identifier given by the caller.
   *
   * @param entityId the entity identifier
   * @param name the name of the parameter, for messages
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  private static void checkEntityId(final @NonNull EntityID entityId, final @NonNull String name) {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(entityId, name + " must not be null"));
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  /**
   * Checks an endpoint given by the caller: it must use the {@code https} scheme, have a host and have no fragment
   * (OpenID Federation 1.0, Section 5.1.1).
   *
   * @param endpoint the endpoint
   * @return the endpoint
   * @throws IllegalArgumentException if the endpoint is not valid
   */
  private static @NonNull URI checkEndpoint(final @NonNull URI endpoint) {
    Objects.requireNonNull(endpoint, "endpoint must not be null");
    if (!"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getHost() == null) {
      throw new IllegalArgumentException("Endpoint %s must be an https URL with a host".formatted(endpoint));
    }
    if (endpoint.getRawFragment() != null) {
      throw new IllegalArgumentException("Endpoint %s must not have a fragment".formatted(endpoint));
    }
    return endpoint;
  }

  /**
   * Gives the URL of an {@code ec_location} that is not a data URL.
   *
   * @param ecLocation the {@code ec_location}
   * @return the URL
   * @throws FederationFetchException if the value is not an {@code https} URL with a host
   */
  private static @NonNull URI ecLocationUri(final @NonNull String ecLocation) throws FederationFetchException {
    final String message = ("ec_location '%s' is not an https URL or a data URL with the media type "
        + "application/entity-statement+jwt").formatted(ecLocation);
    final URI uri;
    try {
      uri = new URI(ecLocation);
    }
    catch (final URISyntaxException e) {
      throw new FederationFetchException(FetchError.invalidResponse(message), e);
    }
    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
      throw new FederationFetchException(FetchError.invalidResponse(message));
    }
    return uri;
  }

  /**
   * Adds query parameters to an endpoint, after any query it already has.
   *
   * @param endpoint the endpoint
   * @param parameters the parameters
   * @return the URL
   * @throws IllegalArgumentException if the endpoint is not valid
   */
  private static @NonNull URI withQuery(final @NonNull URI endpoint, final @NonNull RequestParameters parameters) {
    checkEndpoint(endpoint);
    if (parameters.isEmpty()) {
      return endpoint;
    }
    final String query = endpoint.getRawQuery();
    final String separator = query == null ? "?" : query.isEmpty() ? "" : "&";
    return URI.create(endpoint + separator + parameters.encode());
  }

  /**
   * The parameters of a request, in the order they are added. A name may be added more than once, as for
   * {@code entity_type} and {@code trust_anchor}.
   */
  private static final class RequestParameters {

    /** The parameters. */
    private final List<Parameter> parameters = new ArrayList<>();

    /**
     * A parameter.
     *
     * @param name the name
     * @param value the value
     */
    private record Parameter(@NonNull String name, @NonNull String value) {
    }

    /**
     * Adds a parameter.
     *
     * @param name the name
     * @param value the value
     * @return these parameters
     */
    @NonNull RequestParameters add(final @NonNull String name, final @NonNull String value) {
      this.parameters.add(new Parameter(name, Objects.requireNonNull(value, name + " must not be null")));
      return this;
    }

    /**
     * Tells whether there are no parameters.
     *
     * @return whether there are no parameters
     */
    boolean isEmpty() {
      return this.parameters.isEmpty();
    }

    /**
     * Encodes the parameters as {@code application/x-www-form-urlencoded}, the encoding that OpenID Federation 1.0,
     * Section 8, uses for both query parameters and form bodies. Names and values are encoded as UTF-8, and a space
     * becomes {@code +}.
     *
     * @return the encoded parameters
     */
    @NonNull String encode() {
      return this.parameters.stream()
          .map(p -> URLEncoder.encode(p.name(), StandardCharsets.UTF_8) + "="
              + URLEncoder.encode(p.value(), StandardCharsets.UTF_8))
          .collect(Collectors.joining("&"));
    }
  }

}
