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
package se.swedenconnect.oidf.base.spring.autoconfigure.actuate;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationContextManager;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.ResolverProperties;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerSource;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;
import se.swedenconnect.oidf.base.trust.peer.PeerState;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Contributes {@code oidf} to the info endpoint: for each of the application's entities its entity identifier,
 * authority hints, published key identifiers and trust marks; the trust contexts with their trusted entities; the
 * federation resolvers; and for each peer registry its Entity Type and number of valid peers.
 *
 * @author Martin Lindström
 */
public class OidfInfoContributor implements InfoContributor {

  /** The key of the contribution. */
  public static final String KEY = "oidf";

  /** The context manager. */
  private final FederationContextManager manager;

  /** The resolver settings. */
  private final ResolverProperties resolvers;

  /**
   * Constructor.
   *
   * @param manager the context manager
   * @param resolvers the resolver settings
   */
  public OidfInfoContributor(final @NonNull FederationContextManager manager,
      final @NonNull ResolverProperties resolvers) {
    this.manager = Objects.requireNonNull(manager, "manager must not be null");
    this.resolvers = Objects.requireNonNull(resolvers, "resolvers must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public void contribute(final Info.@NonNull Builder builder) {
    final Map<String, Object> info = new LinkedHashMap<>();

    final Map<String, Object> entities = new LinkedHashMap<>();
    this.manager.getEntities().forEach((name, entity) -> entities.put(name, entity(entity)));
    if (!entities.isEmpty()) {
      info.put("entities", entities);
    }

    final Map<String, Object> contexts = new LinkedHashMap<>();
    this.manager.getTrustContexts().forEach((name, trust) -> contexts.put(name, trust.getTrustedEntities().stream()
        .map(TrustedEntity::getEntityId).map(EntityID::getValue).toList()));
    if (!contexts.isEmpty()) {
      info.put("trust-contexts", contexts);
    }

    final List<String> resolverIds = this.resolvers.getResolvers().stream()
        .map(ResolverProperties.Resolver::getEntityId)
        .filter(Objects::nonNull)
        .toList();
    if (!resolverIds.isEmpty()) {
      info.put("resolvers", resolverIds);
    }

    final Map<String, Object> registries = new LinkedHashMap<>();
    this.manager.getPeerRegistries().forEach((name, registry) -> registries.put(name, registry(registry)));
    if (!registries.isEmpty()) {
      info.put("peer-registries", registries);
    }
    builder.withDetail(KEY, info);
  }

  /**
   * Gives the info of an entity.
   *
   * @param entity the entity
   * @return the info
   */
  private static @NonNull Map<String, Object> entity(final @NonNull FederationEntity entity) {
    final Map<String, Object> info = new LinkedHashMap<>();
    info.put("entity-id", entity.getEntityId().getValue());
    final List<EntityID> authorityHints = entity.getTemplate().getAuthorityHints();
    if (authorityHints != null && !authorityHints.isEmpty()) {
      info.put("authority-hints", authorityHints.stream().map(EntityID::getValue).toList());
    }
    info.put("key-ids", Details.keyIds(entity.getKeys().getJwkSet()));
    final EntityConfigurationProvider provider = entity.getProvider();
    if (provider != null) {
      info.put("trust-marks", provider.getStatus().trustMarks().stream()
          .map(t -> {
            final Map<String, Object> trustMark = new LinkedHashMap<>();
            trustMark.put("type", t.trustMarkType());
            if (t.trustMark() != null) {
              Details.putIfSet(trustMark, "expires-at", Details.time(t.trustMark().getExpirationTime()));
            }
            return trustMark;
          })
          .toList());
    }
    return info;
  }

  /**
   * Gives the info of a peer registry.
   *
   * @param registry the registry
   * @return the info
   */
  private static @NonNull Map<String, Object> registry(final @NonNull PeerRegistry registry) {
    final Map<String, Object> info = new LinkedHashMap<>();
    final FederationPeerSource federation = registry.getFederationSource();
    if (federation != null) {
      info.put("entity-type", federation.getEntityType().getValue());
    }
    info.put("valid-peers", registry.getAll().stream().filter(p -> p.getState() == PeerState.VALID).count());
    return info;
  }

}
