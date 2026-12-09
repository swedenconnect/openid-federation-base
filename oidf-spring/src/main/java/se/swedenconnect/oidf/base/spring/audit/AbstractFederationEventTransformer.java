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
package se.swedenconnect.oidf.base.spring.audit;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.context.ApplicationEvent;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.spring.event.FederationApplicationEvent;
import se.swedenconnect.spring.audit.AuditEvent;
import se.swedenconnect.spring.audit.AuditEventBuilder;
import se.swedenconnect.spring.audit.AuditEventContext;
import se.swedenconnect.spring.audit.transform.EventTransformer;
import se.swedenconnect.spring.audit.value.MapAuditValue;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Base class of the transformers of federation events. A federation event reaches Spring as a
 * {@link FederationApplicationEvent}, and a transformer supports it when the federation event it holds is of one of
 * the transformer's types. The audit event has the system principal and the time of the federation event.
 *
 * @author Martin Lindström
 */
public abstract class AbstractFederationEventTransformer implements EventTransformer {

  /** The types of the federation events that are transformed. */
  private final List<Class<? extends FederationEvent>> types;

  /**
   * Constructor.
   *
   * @param types the types of the federation events that are transformed
   */
  protected AbstractFederationEventTransformer(final @NonNull List<Class<? extends FederationEvent>> types) {
    this.types = List.copyOf(Objects.requireNonNull(types, "types must not be null"));
  }

  /** {@inheritDoc} */
  @Override
  public boolean supports(final @NonNull ApplicationEvent event) {
    return event instanceof final FederationApplicationEvent<?> applicationEvent
        && this.types.stream().anyMatch(type -> type.isInstance(applicationEvent.getEvent()));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull AuditEvent transform(final @NonNull ApplicationEvent event, final @NonNull AuditEventContext context)
      throws UnsupportedOperationException {
    if (!this.supports(event)) {
      throw new UnsupportedOperationException("Unsupported event: " + event.getClass().getName());
    }
    final FederationEvent federationEvent = ((FederationApplicationEvent<?>) event).getEvent();
    final AuditEventBuilder builder = AuditEventBuilder.builder(context)
        .timestamp(federationEvent.getTime())
        .principal(AuditEvent.SYSTEM_PRINCIPAL);
    this.transform(federationEvent, builder);
    return builder.build();
  }

  /**
   * Completes the audit event of a federation event: sets the audit type and adds the data.
   *
   * @param event the federation event, of one of the transformer's types
   * @param builder the builder, with the time and principal set
   */
  protected abstract void transform(final @NonNull FederationEvent event, final @NonNull AuditEventBuilder builder);

  /**
   * Creates an object of the audit data. Members whose value is {@code null} are left out.
   *
   * @param name the name of the object
   * @param members the members, as pairs of a name and a value
   * @return the object
   * @throws IllegalArgumentException if the members are not pairs
   */
  protected static @NonNull MapAuditValue object(final @NonNull String name, final @Nullable Object... members)
      throws IllegalArgumentException {
    if (members.length % 2 != 0) {
      throw new IllegalArgumentException("members must be pairs of a name and a value");
    }
    final LinkedHashMap<String, Serializable> map = new LinkedHashMap<>();
    for (int i = 0; i < members.length; i += 2) {
      final Serializable value = value(members[i + 1]);
      if (value != null) {
        map.put((String) Objects.requireNonNull(members[i]), value);
      }
    }
    return new MapAuditValue(name, map);
  }

  /**
   * Gives the {@code error} object: the error code and the message.
   *
   * @param errorCode the error code
   * @param message the message
   * @return the object
   */
  protected static @NonNull MapAuditValue error(final @NonNull String errorCode, final @NonNull String message) {
    return object("error", "code", errorCode, "message", message);
  }

  /**
   * Gives a value as it is written in the audit data: an entity identifier as its string, and a collection as a list.
   *
   * @param value the value, or {@code null}
   * @return the value, or {@code null}
   */
  private static @Nullable Serializable value(final @Nullable Object value) {
    return switch (value) {
      case null -> null;
      case final EntityID entityId -> entityId.getValue();
      case final Map<?, ?> map -> new LinkedHashMap<>(map);
      case final Collection<?> collection ->
          new ArrayList<>(collection.stream().map(AbstractFederationEventTransformer::value).toList());
      case final Serializable serializable -> serializable;
      default -> value.toString();
    };
  }

}
