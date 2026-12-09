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
package se.swedenconnect.oidf.base.trust.peer;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Writes a {@link PeerRecord} as a JSON object and reads it back, for stores that save their records outside the
 * memory. The statements and trust marks are written as compact JWTs, times in seconds since the epoch, the keys with
 * {@link EntityJwks#toJson()}, and the application's data with its {@link PeerDataCodec}.
 * <p>
 * A peer resolved through a federation resolver is written with its resolve response, which holds its trust chain,
 * metadata and trust marks. A peer resolved locally is written with its trust chain, resolved metadata and trust
 * marks. Nothing is validated when a record is read back.
 * </p>
 *
 * @author Martin Lindström
 */
public class PeerRecordSerializer {

  private static final String ENTITY_ID = "entity_id";
  private static final String STATE = "state";
  private static final String SOURCE = "source";
  private static final String METADATA = "metadata";
  private static final String KEYS = "keys";
  private static final String ASSIGNED_TRUST_MARK_TYPES = "assigned_trust_mark_types";
  private static final String RESOLVED = "resolved";
  private static final String RESOLVE_RESPONSE = "resolve_response";
  private static final String TRUST_CHAIN = "trust_chain";
  private static final String TRUST_MARKS = "trust_marks";
  private static final String TRUST_MARK = "trust_mark";
  private static final String FETCHED = "fetched";
  private static final String STATUS_TIME = "status_time";
  private static final String MISSING_TRUST_MARK_TYPES = "missing_trust_mark_types";
  private static final String RESOLVED_AT = "resolved_at";
  private static final String EXPIRATION_TIME = "expiration_time";
  private static final String REMOVAL_TIME = "removal_time";
  private static final String REASON = "reason";
  private static final String ERROR_CODE = "error_code";
  private static final String RECHECK_TIME = "recheck_time";
  private static final String RETAINED_SINCE = "retained_since";
  private static final String DATA = "data";

  /** The codec for the application's data, or {@code null} if there is no data. */
  private final @Nullable PeerDataCodec codec;

  /**
   * Constructor.
   *
   * @param codec the codec for the application's data, or {@code null} if the records have no data
   */
  public PeerRecordSerializer(final @Nullable PeerDataCodec codec) {
    this.codec = codec;
  }

  /**
   * Writes a record as a JSON string.
   *
   * @param peer the record
   * @return the JSON string
   * @throws IllegalStateException if the record has data but the serializer has no codec
   */
  public @NonNull String serialize(final @NonNull PeerRecord peer) {
    return JSONObjectUtils.toJSONString(this.toJson(peer));
  }

  /**
   * Reads a record written by {@link #serialize(PeerRecord)}.
   *
   * @param json the JSON string
   * @return the record
   * @throws ParseException if the string is not a record
   */
  public @NonNull PeerRecord parse(final @NonNull String json) throws ParseException {
    return this.fromJson(JSONObjectUtils.parse(json));
  }

  /**
   * Writes a record as a JSON object.
   *
   * @param peer the record
   * @return the JSON object
   * @throws IllegalStateException if the record has data but the serializer has no codec
   */
  public @NonNull Map<String, Object> toJson(final @NonNull PeerRecord peer) {
    final Map<String, Object> json = new LinkedHashMap<>();
    json.put(ENTITY_ID, peer.getEntityId().getValue());
    json.put(STATE, peer.getState().name());
    json.put(SOURCE, peer.getSource());
    if (peer.getMetadata() != null) {
      json.put(METADATA, peer.getMetadata().getMetadata());
    }
    if (peer.getKeys() != null) {
      json.put(KEYS, peer.getKeys().toJson());
    }
    if (!peer.getAssignedTrustMarkTypes().isEmpty()) {
      json.put(ASSIGNED_TRUST_MARK_TYPES, new ArrayList<>(peer.getAssignedTrustMarkTypes()));
    }
    final ResolvedEntity resolved = peer.getResolvedEntity();
    if (resolved != null) {
      json.put(RESOLVED, resolvedToJson(resolved));
    }
    if (!peer.getTrustMarks().isEmpty()) {
      final List<Object> trustMarks = new ArrayList<>();
      for (final HeldTrustMark held : peer.getTrustMarks()) {
        final Map<String, Object> trustMark = new LinkedHashMap<>();
        trustMark.put(TRUST_MARK, held.getTrustMark().serialize());
        trustMark.put(FETCHED, held.isFetched());
        putTime(trustMark, STATUS_TIME, held.getStatusTime());
        trustMarks.add(trustMark);
      }
      json.put(TRUST_MARKS, trustMarks);
    }
    if (!peer.getMissingTrustMarkTypes().isEmpty()) {
      final Map<String, Object> missing = new LinkedHashMap<>();
      peer.getMissingTrustMarkTypes().forEach((type, time) -> missing.put(type, time.getEpochSecond()));
      json.put(MISSING_TRUST_MARK_TYPES, missing);
    }
    putTime(json, RESOLVED_AT, peer.getResolvedAt());
    putTime(json, EXPIRATION_TIME, peer.getExpirationTime());
    putTime(json, REMOVAL_TIME, peer.getRemovalTime());
    if (peer.getReason() != null) {
      json.put(REASON, peer.getReason());
    }
    if (peer.getErrorCode() != null) {
      json.put(ERROR_CODE, peer.getErrorCode());
    }
    putTime(json, RECHECK_TIME, peer.getRecheckTime());
    putTime(json, RETAINED_SINCE, peer.getRetainedSince());
    final PeerData data = peer.getData();
    if (data != null) {
      if (this.codec == null) {
        throw new IllegalStateException("The record of %s has data, but no codec is given"
            .formatted(peer.getEntityId()));
      }
      json.put(DATA, this.codec.encode(data));
    }
    return json;
  }

  /**
   * Reads a record from a JSON object written by {@link #toJson(PeerRecord)}.
   *
   * @param json the JSON object
   * @return the record
   * @throws ParseException if the object is not a record
   */
  public @NonNull PeerRecord fromJson(final @NonNull Map<String, Object> json) throws ParseException {
    try {
      final String entityId = required(JSONObjectUtils.getString(json, ENTITY_ID), ENTITY_ID);
      final PeerState state = PeerState.valueOf(required(JSONObjectUtils.getString(json, STATE), STATE));
      final Map<String, Object> metadata = JSONObjectUtils.getJSONObject(json, METADATA);
      final Map<String, Object> resolved = JSONObjectUtils.getJSONObject(json, RESOLVED);
      final List<String> assigned = JSONObjectUtils.getStringList(json, ASSIGNED_TRUST_MARK_TYPES);
      final Map<String, Object> missingJson = JSONObjectUtils.getJSONObject(json, MISSING_TRUST_MARK_TYPES);
      final Map<String, Instant> missing = new LinkedHashMap<>();
      if (missingJson != null) {
        for (final String type : missingJson.keySet()) {
          missing.put(type, Instant.ofEpochSecond(JSONObjectUtils.getLong(missingJson, type)));
        }
      }
      final String keys = JSONObjectUtils.getString(json, KEYS);
      final String encodedData = JSONObjectUtils.getString(json, DATA);
      PeerData data = null;
      if (encodedData != null) {
        if (this.codec == null) {
          throw new ParseException("The record of %s has data, but no codec is given".formatted(entityId), 0);
        }
        data = this.codec.decode(encodedData);
      }
      return new PeerRecord(new EntityID(entityId), state,
          required(JSONObjectUtils.getString(json, SOURCE), SOURCE),
          metadata != null ? ResolvedMetadata.of(toMetadata(metadata)) : null,
          keys != null ? EntityJwks.parse(keys) : null,
          assigned != null ? new LinkedHashSet<>(assigned) : Set.of(),
          resolved != null ? resolvedFromJson(resolved) : null,
          trustMarksFromJson(json), missing, time(json, RESOLVED_AT), time(json, EXPIRATION_TIME),
          time(json, REMOVAL_TIME), JSONObjectUtils.getString(json, REASON), JSONObjectUtils.getString(json,
          ERROR_CODE),
          time(json, RECHECK_TIME),
          time(json, RETAINED_SINCE), data);
    }
    catch (final IllegalArgumentException e) {
      throw new ParseException("Invalid peer record: " + e.getMessage(), 0);
    }
  }

  /**
   * Writes the resolved data.
   *
   * @param resolved the resolved entity
   * @return the JSON object
   */
  private static @NonNull Map<String, Object> resolvedToJson(final @NonNull ResolvedEntity resolved) {
    final Map<String, Object> json = new LinkedHashMap<>();
    final ResolveResponseJwt response = resolved.getResolveResponse();
    if (response != null) {
      json.put(RESOLVE_RESPONSE, response.serialize());
      return json;
    }
    json.put(TRUST_CHAIN,
        resolved.getTrustChain().getStatements().stream().map(EntityStatementJwt::serialize).toList());
    json.put(METADATA, resolved.getMetadata().getMetadata());
    json.put(TRUST_MARKS, resolved.getTrustMarks().stream().map(TrustMarkJwt::serialize).toList());
    return json;
  }

  /**
   * Reads the resolved data.
   *
   * @param json the JSON object
   * @return the resolved entity
   * @throws ParseException if the data cannot be read
   */
  private static @NonNull ResolvedEntity resolvedFromJson(final @NonNull Map<String, Object> json)
      throws ParseException {
    try {
      final String response = JSONObjectUtils.getString(json, RESOLVE_RESPONSE);
      if (response != null) {
        return ResolvedEntity.of(ResolveResponseJwt.parse(response));
      }
      final List<EntityStatementJwt> statements = new ArrayList<>();
      for (final String statement : required(JSONObjectUtils.getStringList(json, TRUST_CHAIN), TRUST_CHAIN)) {
        statements.add(EntityStatementJwt.parse(statement));
      }
      final List<TrustMarkJwt> trustMarks = new ArrayList<>();
      final List<String> trustMarkList = JSONObjectUtils.getStringList(json, TRUST_MARKS);
      if (trustMarkList != null) {
        for (final String trustMark : trustMarkList) {
          trustMarks.add(TrustMarkJwt.parse(trustMark));
        }
      }
      return ResolvedEntity.restore(TrustChain.of(statements),
          ResolvedMetadata.of(toMetadata(required(JSONObjectUtils.getJSONObject(json, METADATA), METADATA))),
          trustMarks, null);
    }
    catch (final FederationValidationException e) {
      throw new ParseException("Invalid resolved data: " + e.getMessage(), 0);
    }
  }

  /**
   * Reads the held trust marks.
   *
   * @param json the JSON object of the record
   * @return the held trust marks
   * @throws ParseException if they cannot be read
   */
  private static @NonNull List<HeldTrustMark> trustMarksFromJson(final @NonNull Map<String, Object> json)
      throws ParseException {
    final Map<String, Object>[] array = JSONObjectUtils.getJSONObjectArray(json, TRUST_MARKS);
    final List<HeldTrustMark> trustMarks = new ArrayList<>();
    if (array == null) {
      return trustMarks;
    }
    for (final Map<String, Object> trustMark : array) {
      try {
        trustMarks.add(new HeldTrustMark(
            TrustMarkJwt.parse(required(JSONObjectUtils.getString(trustMark, TRUST_MARK), TRUST_MARK)),
            JSONObjectUtils.getBoolean(trustMark, FETCHED), time(trustMark, STATUS_TIME)));
      }
      catch (final FederationValidationException e) {
        throw new ParseException("Invalid trust mark: " + e.getMessage(), 0);
      }
    }
    return trustMarks;
  }

  /**
   * Turns a JSON object into metadata by Entity Type Identifier.
   *
   * @param json the JSON object
   * @return the metadata
   * @throws ParseException if a member is not a JSON object
   */
  private static @NonNull Map<String, Map<String, Object>> toMetadata(final @NonNull Map<String, Object> json)
      throws ParseException {
    final Map<String, Map<String, Object>> metadata = new LinkedHashMap<>();
    for (final String type : json.keySet()) {
      metadata.put(type, required(JSONObjectUtils.getJSONObject(json, type), type));
    }
    return metadata;
  }

  /**
   * Adds a time in seconds since the epoch, if there is one.
   *
   * @param json the JSON object
   * @param name the member name
   * @param time the time, or {@code null}
   */
  private static void putTime(final @NonNull Map<String, Object> json, final @NonNull String name,
      final @Nullable Instant time) {
    if (time != null) {
      json.put(name, time.getEpochSecond());
    }
  }

  /**
   * Reads a time in seconds since the epoch.
   *
   * @param json the JSON object
   * @param name the member name
   * @return the time, or {@code null} if there is none
   * @throws ParseException if the member is not a number
   */
  private static @Nullable Instant time(final @NonNull Map<String, Object> json, final @NonNull String name)
      throws ParseException {
    return json.get(name) != null ? Instant.ofEpochSecond(JSONObjectUtils.getLong(json, name)) : null;
  }

  /**
   * Checks that a required member is present.
   *
   * @param value the value
   * @param name the member name
   * @param <T> the type of the value
   * @return the value
   * @throws ParseException if the value is missing
   */
  private static <T> @NonNull T required(final @Nullable T value, final @NonNull String name) throws ParseException {
    if (value == null) {
      throw new ParseException("Missing " + name, 0);
    }
    return value;
  }

}
